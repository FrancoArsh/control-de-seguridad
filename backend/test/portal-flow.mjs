import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { mkdir, readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { unzipSync, strFromU8 } from 'fflate';

process.env.RUN_PORTAL_BROWSER = '1';

export async function verifyExceptionJourney({ baseUrl, adminEmail, guardEmail, memberEmail, password, db }) {
  assert.equal(new URL(baseUrl).hostname, '127.0.0.1');
  const require = createRequire(import.meta.url);
  const playwright = require(require.resolve('playwright', { paths: [process.env.PLAYWRIGHT_MODULES || process.cwd()] }));
  const browser = await playwright.chromium.launch({ headless: true });
  const folder = join(import.meta.dirname, '..', 'output', 'portal-rut');
  const errors = [];
  try {
    await mkdir(folder, { recursive: true });
    const context = await browser.newContext({ viewport: { width: 1640, height: 900 } });
    // Only block external images. All application requests go to the real local API.
    await context.route('**/*', route => new URL(route.request().url()).origin === baseUrl ? route.continue() : route.abort());
    const login = async email => {
      const page = await context.newPage();
      page.on('pageerror', error => errors.push(error.message));
      page.setDefaultTimeout(12000);
      await page.goto(baseUrl);
      await page.locator('#email').fill(email);
      await page.locator('#password').fill(password);
      await page.locator('#login-button').click();
      await page.locator('#workspace').waitFor();
      return page;
    };
    const recovery = await context.newPage();
    await recovery.goto(baseUrl);
    await recovery.locator('#reset-password').click();
    await recovery.locator('#reset-email').fill('correo-incompleto');
    await recovery.locator('#reset-send').click();
    assert.equal(await recovery.locator('#reset-email').evaluate(input => input.validity.valid), false);
    await recovery.locator('#reset-email').fill(adminEmail);
    await recovery.locator('#reset-send').click();
    await recovery.locator('#reset-status').getByText(/Modo local/).waitFor();
    assert.equal(await recovery.locator('#reset-send').isDisabled(), true);
    await recovery.locator('#reset-close').click();
    assert.equal(await recovery.locator('#email').inputValue(), adminEmail);
    await recovery.close();
    const admin = await login(adminEmail);
    await admin.locator('#nav a[href="#users"]').click();
    await admin.locator('#user-name').fill('Docente de prueba');
    await admin.locator('#user-rut').fill('22.222.222-2');
    await admin.locator('#user-email').fill(memberEmail);
    await admin.locator('#user-password').fill(password);
    await admin.locator('#user-role').selectOption('teacher');
    await admin.locator('#user-form button[type=submit]').click();
    await admin.locator('#user-rows').getByText('Docente de prueba').waitFor();
    await admin.locator('#user-rows').getByText('22.222.222-2', { exact: true }).waitFor();
    const teacherRow = admin.locator('#user-rows tr').filter({hasText:'Docente de prueba'});
    await teacherRow.getByRole('button', {name:'Editar'}).click();
    assert.equal(await admin.locator('#edit-type').inputValue(), 'Docente');
    await admin.locator('#edit-sede').fill('Chillán');
    await admin.locator('#edit-form button[type=submit]').click();
    await admin.locator('#edit-dialog').waitFor({state:'hidden'});
    const guard = await login(guardEmail);
    await guard.locator('#shift-title').getByText(/Turno activo|Turno cerrado/).waitFor();
    if (await guard.locator('#start-shift').isEnabled()) await guard.locator('#start-shift').click();
    await guard.locator('#shift-title').getByText('Turno activo').waitFor();
    for (const [name, rut, reason, label] of [
      ['Docente de prueba', '22.222.222-2', 'Teléfono sin conexión', 'En padrón · Docente'],
      ['Visita de prueba', '33.333.333-3', 'Consulta de admisión', 'Sin coincidencia en el padrón']
    ]) {
      await guard.locator('#exception-name').fill(name);
      await guard.locator('#exception-rut').fill(rut);
      await guard.locator('#exception-reason').fill(reason);
      await guard.locator('#exception-form button').click();
      await guard.locator('#exception-status').getByText(label, { exact: false }).waitFor();
      assert.equal(await guard.locator('#exception-rut').inputValue(), '');
    }
    for (const [page, profile] of [[guard, 'guardia'], [admin, 'administrador']]) {
      await page.locator('#nav a[href="#history"]').click();
      await page.locator('#history-mode').selectOption('manual');
      await page.locator('#history-rows').getByText('En padrón · Docente').waitFor();
      await page.locator('#history-rows').getByText('Sin coincidencia en el padrón').waitFor();
      await page.waitForFunction(() => !document.getElementById('download-xlsx').disabled);
      const rows = page.locator('#history-rows tr');
      assert.equal(await rows.count(), 2);
      assert.match(await rows.first().innerText(), /Consulta de admisión/);
      assert.match(await rows.last().innerText(), /Teléfono sin conexión/);
      assert.equal(await page.locator('#history-rows .badge').first().evaluate(el => getComputedStyle(el).whiteSpace), 'nowrap');
      await page.screenshot({ path: join(folder, profile + '.png'), fullPage: true });
      await page.setViewportSize({ width: 390, height: 844 });
      await page.locator('#history-mobile summary').getByText(/Excepción · En padrón · Docente/).waitFor();
      await page.locator('#history-mobile summary').first().click();
      assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1));
      await page.screenshot({ path: join(folder, profile + '-movil.png'), fullPage: true });
      await page.setViewportSize({ width: 1640, height: 900 });
      for (const [registry, match] of [['matched', 'Docente de prueba'], ['unmatched', 'Visita de prueba']]) {
        const response = page.waitForResponse(r => new URL(r.url()).searchParams.get('registry') === registry);
        await page.locator('#history-registry').selectOption(registry);
        assert.equal((await response).status(), 200);
        await page.waitForFunction(() => document.querySelectorAll('#history-rows tr').length === 1);
        await rows.first().getByText(match, { exact: false }).waitFor();
      }
      for (const ext of ['xlsx', 'pdf']) {
        const download = page.waitForEvent('download');
        await page.locator('#download-' + ext).click();
        const file = await download;
        assert.equal(await file.failure(), null);
        assert.ok(file.suggestedFilename().endsWith('.' + ext));
        const bytes = await readFile(await file.path());
        if (ext === 'xlsx') {
          const sheet = strFromU8(unzipSync(bytes)['xl/worksheets/sheet1.xml']);
          assert.match(sheet, /Visita de prueba/);
          assert.match(sheet, /Sin coincidencia en el padrón/);
          assert.doesNotMatch(sheet, /Docente de prueba|33333333-3|33\.333\.333-3/);
        } else assert.equal(bytes.subarray(0, 5).toString(), '%PDF-');
      }
    }
    // Validate a genuine signed student QR through the guard reader input.
    const member = await login(memberEmail);
    await member.locator('#my-qr').waitFor();
    assert.equal(await member.locator('#nav a').count(), 1);
    await admin.locator('#nav a[href="#users"]').click();
    admin.once('dialog', dialog => dialog.accept('Reposición de prueba'));
    const issued = admin.waitForResponse(response => response.url().includes('/portal/student-qr/'));
    await admin.locator('#user-rows tr').filter({ hasText: 'Docente de prueba' }).locator('[data-qr-id]').click();
    const { token, id } = await (await issued).json();
    assert.ok(token);
    await admin.locator('#admin-qr-close').click();
    // Wait out the actual cooldown without altering the recorded entry.
    const manualAt = (await db.ref(`accessState/${id}/lastManualTimestamp`).get()).val();
    assert.ok(Number.isSafeInteger(manualAt));
    const { ACCESS_COOLDOWN_MS } = await import('../dist/access-transaction.js');
    await new Promise(resolve => setTimeout(resolve, Math.max(0, manualAt + ACCESS_COOLDOWN_MS + 100 - Date.now())));
    await guard.locator('#nav a[href="#scan"]').click();
    assert.ok(!await guard.locator('#qr-value').isVisible());
    await guard.locator('#external-reader summary').click();
    assert.ok(await guard.locator('#qr-value').isVisible());
    await guard.locator('#qr-value').fill(token);
    await guard.locator('#validate-button').click();
    await guard.locator('#scan-result').getByText(/Entrada autorizada/).waitFor();
    await guard.locator('#qr-value').fill(token);
    await guard.locator('#validate-button').click();
    await guard.locator('#scan-result').getByText(/ya se utilizó/).waitFor();
    await guard.locator('#nav a[href="#inicio"]').click();
    await guard.locator('#end-shift').click();
    await guard.locator('#shift-title').getByText('Turno cerrado').waitFor();
    assert.ok(await guard.locator('#exception-form button').isDisabled());
    await guard.locator('#logout').click();
    await guard.locator('#login').waitFor();
    assert.equal(await guard.locator('#history-rows tr').count(), 0);
    assert.equal(await guard.locator('#history-registry').inputValue(), 'all');
    await admin.locator('#nav a[href="#history"]').click();
    await admin.reload();
    await admin.locator('#history-rows').getByText('Docente de prueba', { exact: false }).first().waitFor();
    const entries = Object.values((await db.ref('accessHistory').get()).val() || {});
    assert.equal(entries.filter(row => row.validationMode === 'manual' && row.authorized).length, 2);
    assert.equal(entries.filter(row => row.validationMode === 'dynamic' && row.authorized).length, 1);
    assert.equal(entries.filter(row => row.reason === 'qr already used').length, 1);
    assert.deepEqual(errors, []);
  } finally {
    await browser.close();
  }
}
