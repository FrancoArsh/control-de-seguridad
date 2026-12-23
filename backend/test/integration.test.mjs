import test, { before, after } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import path from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import bcrypt from "bcrypt";
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import { initializeApp, deleteApp } from "firebase-admin/app";
import { getAuth } from "firebase-admin/auth";
import { getDatabase } from "firebase-admin/database";

const root = path.resolve(import.meta.dirname, "..");
// Password login uses the CLI's Auth project. Isolate the database by
// namespace and the Auth fixtures by per-run email suffix.
const projectId = process.env.GCLOUD_PROJECT;
assert.match(projectId || '', /^demo-[a-z0-9-]+$/);
const runId = crypto.randomUUID().slice(0, 12);
const databaseId = 'demo-integration-' + runId;
const createdEmails = new Set();
function testEmail(name) {
  const address = `${name}.${runId}@example.test`;
  createdEmails.add(address);
  return address;
}
const emulatorHost = process.env.FIREBASE_DATABASE_EMULATOR_HOST;
assert.match(emulatorHost || '', /^(127\.0\.0\.1|localhost):\d+$/, 'Se requiere Firebase Emulator local.');
const databaseUrl = `http://${emulatorHost}?ns=${databaseId}`;
const port = Number(process.env.INTEGRATION_PORT || 3101);
const baseUrl = `http://127.0.0.1:${port}`;
let server;
let serverErrors = '';
let seedApp;
let portalCookie = "";

async function waitForHealth() {
  for (let attempt = 0; attempt < 40; attempt += 1) {
    try {
      const response = await fetch(`${baseUrl}/health`, { signal: AbortSignal.timeout(2000) });
      if (response.ok) return;
    } catch (_) {
      // El proceso todavía puede estar iniciando.
    }
    await delay(250);
  }
  throw new Error("El backend no respondió /health. ¿Está activo Firebase Emulator?");
}

async function request(pathname, options = {}) {
  const response = await fetch(`${baseUrl}${pathname}`, {
    signal: AbortSignal.timeout(15000),
    ...options,
    headers: { "content-type": "application/json", ...(options.headers || {}) }
  });
  const body = await response.json();
  if (response.status >= 500) console.error('Emulator backend diagnostic:', serverErrors);
  return { response, body };
}

async function portalRequest(pathname, options = {}) {
  const result = await request(pathname, {
    ...options,
    headers: { ...(options.headers || {}), "x-portal-request": "1", ...(portalCookie ? { cookie: portalCookie } : {}) }
  });
  const setCookie = result.response.headers.get("set-cookie");
  if (setCookie) portalCookie = setCookie.split(";")[0];
  return result;
}

before(async () => {
  assert.match(process.env.FIREBASE_AUTH_EMULATOR_HOST || '', /^(127\.0\.0\.1|localhost):\d+$/);

  const rules = await fetch(`http://${emulatorHost}/.settings/rules.json?ns=${databaseId}`, {
    method: 'PUT', headers: { Authorization: 'Bearer owner', 'Content-Type': 'application/json' },
    body: await fs.readFile(path.join(root, 'database.rules.json'), 'utf8')
  });
  assert.equal(rules.status, 200);

  seedApp = initializeApp({ projectId, databaseURL: databaseUrl }, "integration-seed");
  const seedDb = getDatabase(seedApp);
  const seedAuth = getAuth(seedApp);
  const guardAuth = await seedAuth.createUser({ email: testEmail('guard.integration'), password: "IntegrationPass123!" });
  const adminAuth = await seedAuth.createUser({ email: testEmail('admin.integration'), password: "IntegrationPass123!" });
  const guardPinHash = await bcrypt.hash("1234", 4);
  await seedDb.ref().set({
    students: {
      "stu-001": { name: "Estudiante de Integración", role: "estudiante" }
    },
    accessTokens: {
      "stu-001": { token: "integration-static-token", createdAt: Date.now() }
    },
    guards: {
      "guard-001": { name: "Guardia de Integración", pinHash: guardPinHash, authUid: guardAuth.uid, active: true, rut: "99999999-9" }
    },
    admins: {
      [adminAuth.uid]: { name: "Administrador de Integración", email: testEmail('admin.integration'), role: "admin", authUid: adminAuth.uid, active: true }
    },
    portalProfiles: {
      [adminAuth.uid]: { id: adminAuth.uid, role: 'admin', active: true },
      [guardAuth.uid]: { id: "guard-001", role: "guard", active: true }
    }
  });

  server = spawn(process.execPath, [path.join(root, "dist", "server.js")], {
    cwd: root,
    env: {
      ...process.env,
      ENV_FILE: path.join(root, 'test', 'nonexistent-test.env'),
      FIREBASE_SERVICE_ACCOUNT: '', SERVICE_ACCOUNT_JSON: '', SERVICE_ACCOUNT_JSON_BASE64: '',
      APP_ENV: 'test',
      NODE_ENV: "test",
      ALLOW_LEGACY_STATIC_QR: 'true',
      PORT: String(port),
      JWT_SECRET: "integration-jwt-secret",
      QR_SECRET: "integration-qr-secret",
      FIREBASE_DATABASE_URL: databaseUrl,
      FIREBASE_DATABASE_EMULATOR_HOST: emulatorHost,
      FIREBASE_AUTH_EMULATOR_HOST: process.env.FIREBASE_AUTH_EMULATOR_HOST,
      GCLOUD_PROJECT: projectId,
      GOOGLE_CLOUD_PROJECT: projectId
    },
    stdio: "pipe"
  });
  server.stderr.on('data', chunk => { serverErrors = (serverErrors + chunk.toString()).slice(-8000); });
  server.stdout.resume();
  await waitForHealth();
});

after(async () => {
  if (server) server.kill();
  if (seedApp) {
    try {
      await getDatabase(seedApp).ref().remove();
      if (createdEmails.size) {
        const auth = getAuth(seedApp);
        const { users } = await auth.getUsers([...createdEmails].map(email => ({ email })));
        if (users.length) {
          const cleanup = await auth.deleteUsers(users.map(user => user.uid));
          assert.equal(cleanup.failureCount, 0);
        }
      }
    } finally { await deleteApp(seedApp); }
  }
});

async function loginAs(email) {
  const result = await request('/portal/login', { method: 'POST', headers: { 'x-portal-request': '1' }, body: JSON.stringify({ email, password: 'IntegrationPass123!' }) });
  assert.equal(result.response.status, 200, JSON.stringify(result.body));
  return { cookie: result.response.headers.get('set-cookie').split(';')[0], 'x-portal-request': '1' };
}

function signedQr(id, options = {}) {
  // Keep fixture issuance slightly behind the sibling Node server clock.
  const issuedAt = Date.now() - 250;
  const payload = { v: 2, purpose: 'access', sub: id, iat: issuedAt, exp: issuedAt + 60000, nonce: crypto.randomBytes(16).toString('hex'), ...options };
  const encoded = Buffer.from(JSON.stringify(payload)).toString('base64url');
  return `${encoded}.${crypto.createHmac('sha256', 'integration-qr-secret').update(encoded).digest('base64url')}`;
}

async function validate(headers, qr, type = 'entry') {
  return request('/validate', { method: 'POST', headers, body: JSON.stringify({ qr, type }) });
}

test('QR dinámico: concurrencia, replay, rechazo de salida y auditoría', async () => {
  const db = getDatabase(seedApp);
  await db.ref('students/dynamic-person').set({ name: 'Persona QR', active: true });
  const headers = await loginAs(testEmail('guard.integration'));
  await request('/portal/guard/shift/start', { method: 'POST', headers, body: '{}' });
  const qr = signedQr('dynamic-person');
  const results = await Promise.all(Array.from({ length: 6 }, () => validate(headers, qr)));
  assert.equal(results.filter(r => r.body.ok === true).length, 1);
  assert.equal(results.filter(r => r.body.reason === 'qr already used').length, 5, JSON.stringify(results.map(r => r.body)));
  assert.equal((await db.ref('accessState/dynamic-person').get()).val().inside, true);
  const replay = await validate(headers, qr);
  assert.equal(replay.response.status, 409);
  for (let attempt = 0; attempt < 10; attempt++) {
    assert.equal((await validate(headers, qr)).response.status, 409, serverErrors);
  }
  await db.ref('accessState/dynamic-person/lastTimestamp').set(0);
  await db.ref('students/dynamic-person/lastAccessTimestamp').set(0);
  const exits = await Promise.all(Array.from({ length: 6 }, () => validate(headers, signedQr('dynamic-person'), 'exit')));
  assert.ok(exits.every(r => r.response.status === 400));
  assert.equal((await validate(headers, signedQr('dynamic-person'), 'auto')).body.accessType, 'entry');
  assert.equal((await db.ref('accessState/dynamic-person').get()).val().inside, true);
  const history = Object.values((await db.ref('accessHistory').get()).val() || {}).filter(row => row.id === 'dynamic-person');
  assert.equal(history.filter(row => row.authorized).length, 2);
  for (const row of history) {
    assert.ok(row.validatedById);
    assert.equal(row.validatedByRole, 'guard');
    assert.ok(row.timestamp && row.reason);
    assert.equal(row.token, undefined);
  }
});

test('rechaza QR vencido, adulterado, futuro, desactivado y peticion sin token', async () => {
  const headers = await loginAs(testEmail('guard.integration'));
  const now = Date.now();
  const expired = signedQr('dynamic-person', { iat: now - 60001, exp: now - 1 });
  assert.equal((await validate(headers, expired)).body.reason, 'qr expired');
  assert.equal((await validate(headers, signedQr('dynamic-person') + 'x')).body.reason, 'invalid qr signature');
  assert.equal((await validate(headers, signedQr('dynamic-person', { iat: now + 30000, exp: now + 60000 }))).body.reason, 'invalid qr lifetime');
  assert.equal((await validate(headers, '')).response.status, 400);
  const db = getDatabase(seedApp);
  await db.ref('students/dynamic-person/active').set(false);
  assert.equal((await validate(headers, signedQr('dynamic-person'))).response.status, 403, serverErrors);
  await db.ref('students/dynamic-person/active').set(true);
  const rows = Object.values((await db.ref('accessHistory').get()).val() || {});
  for (const reason of ['qr expired', 'invalid qr signature', 'invalid qr lifetime', 'token required', 'user disabled']) {
    const row = rows.find(r => r.reason === reason);
    assert.ok(row, reason);
    assert.ok(row.validatedById, reason);
    assert.equal(row.authorized, false);
  }
});

test('inicio de turno unico incluso mezclando portal y JWT; fuera de turno y desactivacion', async () => {
  const db = getDatabase(seedApp);
  const headers = await loginAs(testEmail('guard.integration'));
  const jwtLogin = await request('/guard/login', { method: 'POST', body: JSON.stringify({ guardId: 'guard-001', pin: '1234' }) });
  assert.equal(jwtLogin.body.ok, true);
  const bearer = { authorization: `Bearer ${jwtLogin.body.token}` };
  await request('/portal/guard/shift/end', { method: 'POST', headers, body: '{}' });
  for (const h of [headers, bearer]) assert.equal((await validate(h, signedQr('dynamic-person'))).body.reason, 'GUARD_NOT_ON_SHIFT');
  const results = await Promise.all(Array.from({ length: 8 }, (_, i) => request(i % 2 ? '/portal/guard/shift/start' : '/guard/shift/start', { method: 'POST', headers: i % 2 ? headers : bearer, body: '{}' })));
  assert.equal(results.filter(r => r.body.ok === true).length, 1);
  const shifts = Object.values((await db.ref('guardShifts').get()).val() || {});
  assert.equal(shifts.filter(s => s.guardId === 'guard-001' && s.active !== false && !s.endTimestamp).length, 1);
  assert.equal((await request('/guard/authorize', { method: 'POST', headers: bearer, body: '{}' })).response.status, 410);
  await db.ref('guards/guard-001/active').set(false);
  for (const h of [headers, bearer]) assert.ok([401, 403].includes((await validate(h, signedQr('dynamic-person'))).response.status));
  assert.equal((await request('/guard/login', { method: 'POST', body: JSON.stringify({ guardId: 'guard-001', pin: '1234' }) })).response.status, 403);
  await db.ref('guards/guard-001/active').set(true);
  const uid = (await db.ref('guards/guard-001/authUid').get()).val();
  await getAuth(seedApp).updateUser(uid, { disabled: true });
  assert.equal((await validate(bearer, signedQr('dynamic-person'))).response.status, 403);
  await getAuth(seedApp).updateUser(uid, { disabled: false });
});

test('OBJ-02: rol administrativo explícito, revocación y auditoría', async () => {
  const db = getDatabase(seedApp), auth = getAuth(seedApp);
  const email = testEmail('roles.explicit');
  const password = 'IntegrationPass123!';
  const { uid } = await auth.createUser({ email, password });
  const headers = { 'x-portal-request': '1' };
  const signin = () => request('/portal/login', { method: 'POST', headers, body: JSON.stringify({email,password}) });
  await auth.setCustomUserClaims(uid, { admin: true });
  await db.ref(`admins/${uid}`).set({ name: 'Prueba OBJ-02', role: 'admin', active: true });
  assert.equal((await signin()).response.status, 403, 'ficha o claim sin vínculo');
  await db.ref(`portalProfiles/${uid}`).set({ id: uid, role: 'admin', active: true });
  assert.equal((await signin()).response.status, 403, 'falta vínculo inverso');
  await db.ref(`admins/${uid}/authUid`).set('otra-identidad-sintetica');
  assert.equal((await signin()).response.status, 403, 'vínculo inverso no coincide');
  await db.ref(`admins/${uid}/authUid`).set(uid);
  const authenticated = await loginAs(email);
  assert.equal((await request('/portal/users', { headers: authenticated })).response.status, 200);
  const admin = await loginAs(testEmail('admin.integration'));
  const change = await request('/portal/users/' + uid, {method:'PATCH',headers:admin,body:JSON.stringify({active:false})});
  assert.equal(change.response.status, 200);
  assert.equal((await request('/portal/users', {headers:authenticated})).response.status, 401);
  assert.equal((await request('/portal/me', {headers:admin})).response.status, 200, 'el administrador que revoca conserva acceso');
  assert.equal((await auth.getUser(uid)).disabled, true);
  assert.equal((await db.ref(`portalActiveSessions/${uid}`).get()).exists(), false);
  const events = (await db.ref('adminAuditLog').orderByChild('entityId').equalTo(uid).get()).val() || {};
  assert.ok(Object.values(events).some(event => event.action === 'portal.user.deactivate' && event.entityType === 'admin'));
});

test('credenciales personales de guardias y administradores', async () => {
  const db = getDatabase(seedApp);
  const auth = getAuth(seedApp);
  const operator = await loginAs(testEmail('guard.integration'));
  const shift = await request('/portal/guard/shift', { headers: operator });
  if (!shift.body.active) {
    assert.equal((await request('/portal/guard/shift/start', { method: 'POST', headers: operator, body: '{}' })).response.status, 201);
  }
  const operatorQr = await request('/portal/qr', { headers: operator });
  assert.equal(operatorQr.response.status, 200);
  assert.equal((await validate(operator, operatorQr.body.token)).body.reason, 'SELF_VALIDATION');
  for (const role of ['guard', 'admin']) {
    const email = testEmail('personal.' + role);
    const { uid } = await auth.createUser({ email, password: 'IntegrationPass123!' });
    await db.ref(`${role === 'guard' ? 'guards' : 'admins'}/${uid}`).set({ name: 'Personal de prueba', authUid: uid, active: true, role });
    await db.ref(`portalProfiles/${uid}`).set({id:uid,role,active:true});
    const holder = await loginAs(email);
    const issued = await request('/portal/qr', { headers: holder });
    assert.equal(issued.response.status, 200);
    const payload = JSON.parse(Buffer.from(issued.body.token.split('.')[0], 'base64url'));
    assert.equal(payload.exp - payload.iat, 60_000);
    assert.equal(payload.subjectRole, role);
    assert.equal((await validate(holder, issued.body.token)).response.status, 403);
    // Even with a member record bearing the same ID, the authenticated role is retained.
    await db.ref(`students/${uid}`).set({ name: 'Otro perfil', active: true });
    const validated = await validate(operator, issued.body.token);
    assert.equal(validated.response.status, 200);
    assert.equal(validated.body.name, 'Personal de prueba');
    assert.equal(validated.body.subjectRole, role);
    assert.equal((await validate(operator, issued.body.token)).body.reason, 'qr already used');
    const qrStatus = await request('/portal/qr/status', { method: 'POST', headers: holder, body: JSON.stringify({ token: issued.body.token }) });
    assert.equal(qrStatus.body.renew, true);
    assert.equal((await db.ref(`accessState/${uid}`).get()).exists(), false);
    const next = await request('/portal/qr', { headers: holder });
    await db.ref(`staffAccessState/${role}/${uid}/accessDisabled`).set(true);
    assert.equal((await validate(operator, next.body.token)).body.reason, 'user disabled');
  }
});

test('estudiante y profesor: aislamiento de QR, historial, administracion y renovacion', async () => {
  const db = getDatabase(seedApp);
  for (const kind of ['student', 'teacher']) {
    const email = testEmail(kind + '.roles');
    const user = await getAuth(seedApp).createUser({ email, password: 'IntegrationPass123!' });
    await db.ref(`students/${user.uid}`).set({ name: kind, active: true, tipoUsuario: kind });
    const headers = await loginAs(email);
    for (const route of ['/portal/users', '/portal/guards', '/presence', '/portal/student-qr/stu-001']) {
      assert.equal((await request(route, { headers })).response.status, 403, route);
    }
    assert.equal((await request(`/portal/users/member/${user.uid}/profile`, { method: 'PATCH', headers, body: JSON.stringify({ name: 'Forbidden' }) })).response.status, 403);
    assert.equal((await validate(headers, signedQr(user.uid))).response.status, 403);
    const qr = await request('/portal/qr', { headers });
    assert.equal(qr.response.status, 200);
    const issued = JSON.parse(Buffer.from(qr.body.token.split('.')[0], 'base64url'));
    assert.equal(issued.sub, user.uid);
    assert.equal(issued.exp - issued.iat, 60_000);
    assert.equal(qr.body.expiresAt, issued.exp);
    const guard = await loginAs(testEmail('guard.integration'));
    const shift = await request('/portal/guard/shift', { headers: guard });
    if (!shift.body.active) {
      const started = await request('/portal/guard/shift/start', { method: 'POST', headers: guard, body: '{}' });
      assert.equal(started.response.status, 201);
    }
    assert.equal((await validate(guard, qr.body.token)).response.status, 200);
    const status = await request('/portal/qr/status', { method: 'POST', headers, body: JSON.stringify({ token: qr.body.token }) });
    assert.equal(status.body.renew, true);
    const renewed = await request('/portal/qr', { headers });
    assert.notEqual(renewed.body.token, qr.body.token);
    const history = await request('/portal/history', { headers });
    assert.equal(history.response.status, 403);
    await getAuth(seedApp).updateUser(user.uid, { disabled: true });
    assert.equal((await request('/portal/qr', { headers })).response.status, 401);
  }
});

test("valida concurrencia y deja una sola persona dentro", async () => {
  const login = await request("/guard/login", {
    method: "POST",
    body: JSON.stringify({ guardId: "guard-001", pin: "1234" })
  });
  assert.equal(login.body.ok, true);
  await request('/guard/shift/start', { method: 'POST', headers: { authorization: `Bearer ${login.body.token}` }, body: '{}' });
  const authorization = { authorization: `Bearer ${login.body.token}` };
  const results = await Promise.all([
    request("/validate", {
      method: "POST",
      headers: authorization,
      body: JSON.stringify({ qr: "integration-static-token", type: "auto", sessionId: "integration" })
    }),
    request("/validate", {
      method: "POST",
      headers: authorization,
      body: JSON.stringify({ qr: "integration-static-token", type: "auto", sessionId: "integration" })
    })
  ]);

  assert.equal(results.filter(({ body }) => body.ok === true).length, 1);
  assert.equal(results.filter(({ body }) => body.ok !== true).length, 1);
  assert.ok(results.some(({ response }) => [403, 409].includes(response.status)));

  const seedDb = getDatabase(seedApp);
  const state = (await seedDb.ref("accessState/stu-001").once("value")).val();
  assert.equal(state.inside, true);
  assert.equal(state.lastAccessType, "entry");
});

test('acepta la entrada y rechaza la salida simultánea con nonces distintos', async () => {
  const db = getDatabase(seedApp);
  await db.ref('accessState/stu-001').set({ inside: false, lastTimestamp: 0, lastAccessType: null });
  await db.ref('students/stu-001/lastAccessTimestamp').set(0);
  const headers = await loginAs(testEmail('guard.integration'));
  const startedAt = Date.now();
  const [entry, exit] = await Promise.all([
    validate(headers, signedQr('stu-001'), 'entry'),
    validate(headers, signedQr('stu-001'), 'exit')
  ]);
  assert.equal(entry.response.status, 200);
  assert.equal(exit.response.status, 400);
  assert.equal([entry, exit].filter(result => result.body.ok !== true).length, 1);
  assert.equal((await db.ref('accessState/stu-001/inside').get()).val(), true);
  const events = Object.values((await db.ref('accessHistory').get()).val() || {})
    .filter(row => row.studentUid === 'stu-001' && row.authorized === true && row.timestamp >= startedAt);
  assert.equal(events.length, 1);
});

test("impide consultar presencia a un guardia autenticado", async () => {
  const login = await request("/guard/login", {
    method: "POST",
    body: JSON.stringify({ guardId: "guard-001", pin: "1234" })
  });
  assert.equal(login.body.ok, true);

  const presence = await request("/presence", {
    headers: { authorization: `Bearer ${login.body.token}` }
  });
  assert.ok([401, 403].includes(presence.response.status));
});

test('aísla las operaciones del portal por rol y revoca una sesión desactivada', async () => {
  const db = getDatabase(seedApp);
  const auth = getAuth(seedApp);
  const member = await auth.createUser({ email: testEmail('member.permissions'), password: 'IntegrationPass123!' });
  await db.ref(`students/${member.uid}`).set({ name: 'Miembro de permisos', active: true, tipoUsuario: 'estudiante' });

  const guard = await loginAs(testEmail('guard.integration'));
  const memberHeaders = await loginAs(testEmail('member.permissions'));
  const guardDenied = ['/portal/users', '/portal/guards', '/portal/guard-report', '/portal/student-qr/stu-001', '/presence'];
  for (const route of guardDenied) assert.equal((await request(route, { headers: guard })).response.status, 403, `guard denied ${route}`);
  for (const route of ['/portal/summary', '/portal/history', '/portal/guard/shift']) {
    assert.equal((await request(route, { headers: guard })).response.status, 200, `guard allowed ${route}`);
  }

  const memberDenied = ['/portal/users', '/portal/guards', '/portal/guard-report', '/portal/student-qr/stu-001', '/presence', '/portal/guard/shift'];
  for (const route of memberDenied) assert.equal((await request(route, { headers: memberHeaders })).response.status, 403, `member denied ${route}`);
  for (const route of ['/portal/summary', '/portal/qr']) {
    assert.equal((await request(route, { headers: memberHeaders })).response.status, 200, `member allowed ${route}`);
  }
  assert.equal((await request('/portal/history', { headers: memberHeaders })).response.status, 403, 'member history denied');

  const guardUid = (await db.ref('guards/guard-001/authUid').get()).val();
  await auth.updateUser(guardUid, { disabled: true });
  assert.equal((await request('/portal/me', { headers: guard })).response.status, 401);
  await auth.updateUser(guardUid, { disabled: false });
});

test('mantiene sesiones independientes entre pestañas del portal', async () => {
  const adminLogin = await request('/portal/login', {
    method: 'POST', headers: { 'x-portal-request': '1', 'x-portal-tab': 'tab-admin' },
    body: JSON.stringify({ email: testEmail('admin.integration'), password: 'IntegrationPass123!' })
  });
  const guardLogin = await request('/portal/login', {
    method: 'POST', headers: { 'x-portal-request': '1', 'x-portal-tab': 'tab-guard' },
    body: JSON.stringify({ email: testEmail('guard.integration'), password: 'IntegrationPass123!' })
  });
  assert.equal(adminLogin.response.status, 200);
  assert.equal(guardLogin.response.status, 200);
  const student = await getAuth(seedApp).createUser({ email: testEmail('student.tabs'), password: 'IntegrationPass123!' });
  await getDatabase(seedApp).ref('students/' + student.uid).set({ name: 'Estudiante de prueba', active: true, tipoUsuario: 'estudiante' });
  const studentLogin = await request('/portal/login', {
    method: 'POST', headers: { 'x-portal-request': '1', 'x-portal-tab': 'tab-student' },
    body: JSON.stringify({ email: student.email, password: 'IntegrationPass123!' })
  });
  assert.equal(studentLogin.response.status, 200);
  const cookies = [adminLogin, guardLogin, studentLogin].map(login => {
    const cookie = login.response.headers.get('set-cookie');
    assert.match(cookie, /; HttpOnly/i);
    assert.equal(login.body.sessionToken, undefined);
    return cookie.split(';')[0];
  }).join('; ');
  const adminHeaders = { cookie: cookies, 'x-portal-request': '1', 'x-portal-tab': 'tab-admin' };
  const guardHeaders = { ...adminHeaders, 'x-portal-tab': 'tab-guard' };
  assert.equal((await request('/portal/me', { headers: { ...guardHeaders, 'x-portal-tab': 'tab-new' } })).response.status, 401);
  assert.equal((await request('/portal/me', { headers: adminHeaders })).body.user.role, 'admin');
  assert.equal((await request('/portal/me', { headers: guardHeaders })).body.user.role, 'guard');
  assert.equal((await request('/portal/users', { headers: adminHeaders })).response.status, 200);
  assert.equal((await request('/portal/users', { headers: guardHeaders })).response.status, 403);
  assert.equal((await validate(adminHeaders, signedQr('stu-001'))).response.status, 403);
  assert.equal((await request('/user/stu-001', { headers: guardHeaders })).response.status, 403);
  assert.equal((await request('/portal/student-qr/stu-001', { headers: guardHeaders })).response.status, 403);
  assert.equal((await request('/user/missing-profile', { headers: adminHeaders })).response.status, 404);
  const users = await request('/users', { headers: adminHeaders });
  assert.equal(users.response.status, 200);
  assert.ok(users.body.data.every(row => !row.token && !row.qrDataUrl));
  const studentHeaders = { ...adminHeaders, 'x-portal-tab': 'tab-student' };
  assert.equal((await request('/portal/users', { headers: studentHeaders })).response.status, 403);
  const guardShift = await request('/portal/guard/shift', { headers: guardHeaders });
  if (guardShift.body.active) {
    const blockedLogout = await request('/portal/logout', { method: 'POST', headers: guardHeaders, body: '{}' });
    assert.equal(blockedLogout.response.status, 409);
    assert.equal(blockedLogout.body.reason, 'SHIFT_ACTIVE');
    assert.equal((await request('/portal/guard/shift/end', { method: 'POST', headers: guardHeaders, body: '{}' })).response.status, 200);
  }
  const logout = await request('/portal/logout', { method: 'POST', headers: guardHeaders, body: '{}' });
  assert.equal(logout.response.status, 200);
  assert.match(logout.response.headers.get('set-cookie'), /^control_session_tab-guard=;/);
  assert.equal((await request('/portal/me', { headers: guardHeaders })).response.status, 401);
  const qr = await request('/portal/qr', { headers: studentHeaders });
  assert.equal(qr.response.status, 200);
  assert.equal(JSON.parse(Buffer.from(qr.body.token.split('.')[0], 'base64url')).sub, student.uid);
  assert.equal((await request('/portal/users', { headers: adminHeaders })).response.status, 200);
});

test('solo el último inicio de sesión válido queda activo para cada cuenta', async () => {
  const email = testEmail('single.session');
  const password = 'IntegrationPass123!';
  const student = await getAuth(seedApp).createUser({ email, password });
  await getDatabase(seedApp).ref('students/' + student.uid).set({ name: 'Sesión de prueba', active: true, tipoUsuario: 'estudiante' });

  const login = (tab, input = password) => request('/portal/login', {
    method: 'POST', headers: { 'x-portal-request': '1', 'x-portal-tab': tab },
    body: JSON.stringify({ email, password: input })
  });
  const headersFor = (tab, result) => {
    assert.equal(result.response.status, 200);
    return { 'x-portal-request': '1', 'x-portal-tab': tab, cookie: result.response.headers.get('set-cookie').split(';')[0] };
  };
  const me = headers => request('/portal/me', { headers });
  const first = headersFor('first-device', await login('first-device'));
  assert.equal((await me(first)).response.status, 200);
  assert.equal((await login('rejected-device', 'incorrect-password')).response.status, 401);
  assert.equal((await me(first)).response.status, 200);

  const second = headersFor('second-device', await login('second-device'));
  const stale = await me(first);
  assert.equal(stale.response.status, 401);
  assert.equal(stale.body.reason, 'SESSION_REPLACED');
  assert.equal((await me(second)).body.user.uid, student.uid);
  assert.equal((await request('/portal/logout', { method: 'POST', headers: first, body: '{}' })).response.status, 200);
  assert.equal((await me(second)).response.status, 200);

  const tabs = ['parallel-a', 'parallel-b'];
  const results = await Promise.all(tabs.map(tab => login(tab)));
  const checks = await Promise.all(results.map((r, i) => me(headersFor(tabs[i], r))));
  assert.deepEqual(checks.map(result => result.response.status).sort(), [200, 401]);
  assert.equal(checks.find(result => result.response.status === 401).body.reason, 'SESSION_REPLACED');
  assert.equal((await me(second)).response.status, 401);
});

test('registra excepciones manuales solo en turno y deja auditoria', async () => {
  const db = getDatabase(seedApp);
  const guard = await loginAs(testEmail('guard.integration'));
  const id = `manual-person-${Date.now()}`;
  await db.ref(`students/${id}`).set({ name: 'Persona manual', active: true, tipoUsuario: 'visitante' });
  await db.ref('guardShifts/manual-exception-shift').set({ guardId: 'guard-001', active: true, startTimestamp: Date.now() });

  const visit = { name: 'Visita sintética', rut: '12.345.678-5', reason: 'Reunión de prueba' };
  const register = body => request('/portal/guard/exception', { method: 'POST', headers: guard, body: JSON.stringify(body) });
  assert.equal((await register({ ...visit, rut: '12.345.678-4' })).response.status, 400);
  for (const sessionId of ['bad\u0001key', 'á'.repeat(385)]) {
    assert.equal((await register({ ...visit, sessionId })).response.status, 400);
    const invalidSession = await request('/validate', { method: 'POST', headers: guard,
      body: JSON.stringify({ qr: signedQr(id), sessionId }) });
    assert.equal(invalidSession.response.status, 400);
  }
  for (const malformed of [{ reason: { reason: 'test' } }, { type: ['entry'] }, { sessionId: ['trial'] }]) {
    assert.equal((await register({ ...visit, ...malformed })).response.status, 400);
  }
  for (const malformed of [{ qr: [signedQr(id)] }, { type: ['entry'] }, { sessionId: ['trial'] }]) {
    const invalid = await request('/validate', { method: 'POST', headers: guard,
      body: JSON.stringify({ qr: signedQr(id), ...malformed }) });
    assert.equal(invalid.response.status, 400);
  }
  assert.equal((await register(visit)).response.status, 201);
  const admin = await loginAs(testEmail('admin.integration'));
  for (const headers of [guard, admin]) {
    const page = await request('/portal/history', { headers });
    assert.equal(page.response.status, 200);
    const event = page.body.data.find(row => row.name === visit.name);
    assert.equal(event?.rut, headers === admin ? '12345678-5' : '');
    assert.equal(event?.name, visit.name);
    assert.equal(event?.reason, visit.reason);
    assert.equal(event?.validationMode, 'manual');
    assert.equal(event?.accessType, 'entry');
    assert.equal(event?.registryStatus, 'unmatched');
    const filtered = await request('/portal/history?mode=manual&registry=unmatched&search=12.345.678-5', { headers });
    assert.deepEqual(filtered.body.data.map(item => item.key), headers === admin ? [event.key] : []);
    const pdf = await fetch(baseUrl + '/portal/history.pdf?mode=manual&registry=unmatched', { headers });
    assert.equal(pdf.status, 200);
    assert.equal(Buffer.from(await pdf.arrayBuffer()).subarray(0, 5).toString(), '%PDF-');
  }

  const metrics = await request('/admin/metrics', { headers: admin });
  assert.equal(metrics.response.status, 200);
  const k = metrics.body.kpis;
  assert.ok(k.manualUnmatched24h >= 1);
  assert.equal(k.manualEntries24h, k.manualMatched24h + k.manualUnmatched24h + k.manualUnclassified24h);
  const invalid = await request('/portal/guard/exception', {
    method: 'POST', headers: guard, body: JSON.stringify({ userId: id, type: 'entry', reason: '' })
  });
  assert.equal(invalid.response.status, 400);

  const entry = await request('/portal/guard/exception', {
    method: 'POST', headers: guard, body: JSON.stringify({ userId: id, type: 'entry', reason: 'Visitante sin QR vigente' })
  });
  assert.equal(entry.response.status, 201, JSON.stringify(entry.body));
  assert.equal(entry.body.accessType, 'entry');
  assert.equal((await db.ref(`accessState/${id}/inside`).get()).val(), true);
  const history = Object.values((await db.ref('accessHistory').get()).val() || {}).find(row => row.studentUid === id);
  assert.equal(history.validationMode, 'manual');
  assert.equal(history.reason, 'Visitante sin QR vigente');
  assert.equal(history.token, undefined);
  assert.equal(history.guardId, 'guard-001');
  const audit = Object.values((await db.ref('adminAuditLog').get()).val() || {}).find(row => row.entityId === id);
  assert.equal(audit.action, 'guard.manual_exception');

  const duplicate = await request('/portal/guard/exception', {
    method: 'POST', headers: guard, body: JSON.stringify({ userId: id, type: 'entry', reason: 'Segundo intento' })
  });
  assert.equal(duplicate.response.status, 409);
});

test("rechaza dos solicitudes de salida y conserva el estado de ingreso", async () => {
  const seedDb = getDatabase(seedApp);
  await seedDb.ref("accessState/stu-001").set({ inside: true, lastTimestamp: 0, lastAccessType: "entry" });
  await seedDb.ref("students/stu-001").update({ lastAccessTimestamp: 0 });
  const login = await request("/guard/login", { method: "POST", body: JSON.stringify({ guardId: "guard-001", pin: "1234" }) });
  const authorization = { authorization: `Bearer ${login.body.token}` };
  const results = await Promise.all([1, 2].map(() => request("/validate", {
    method: "POST", headers: authorization,
    body: JSON.stringify({ qr: "integration-static-token", type: "exit", sessionId: "integration-exit" })
  })));
  assert.ok(results.every(r => r.response.status === 400));
  const state = (await seedDb.ref("accessState/stu-001").once("value")).val();
  assert.equal(state.inside, true);
});

test("autentica el portal y aplica la sesion y el rol de administrador", async () => {
  const login = await portalRequest("/portal/login", {
    method: "POST",
    body: JSON.stringify({ email: testEmail('admin.integration'), password: "IntegrationPass123!" })
  });
  assert.equal(login.response.status, 200);
  assert.equal(login.body.user.role, "admin");

  const me = await portalRequest("/portal/me");
  assert.equal(me.response.status, 200);
  assert.equal(me.body.user.role, "admin");
  const presence = await portalRequest('/presence');
  assert.equal(presence.response.status, 410);

  const users = await portalRequest("/portal/users");
  assert.equal(users.response.status, 200);
  assert.ok(users.body.data.some(user => user.role === "guard"));

  assert.equal((await portalRequest('/portal/users', { method: 'POST', body: JSON.stringify({
    name: 'Rut incorrecto', email: testEmail('invalid-rut'), role: 'member', password: 'IntegrationPass123!', rut: '12.345.678-4'
  }) })).response.status, 400);
  assert.equal(users.body.data.find(row => row.id === 'guard-001')?.email, testEmail('guard.integration'));
  const created = await portalRequest("/portal/users", {
    method: "POST",
    body: JSON.stringify({ name: "Miembro de Integración", rut: "11.111.111-1", tipoUsuario: "Docente", email: testEmail('member.integration'), password: "IntegrationPass123!", role: "member" })
  });
  assert.equal(created.response.status, 201);
  assert.equal(created.body.user.role, "member");
  const teacher = (await portalRequest('/portal/users')).body.data.find(row => row.id === created.body.user.id);
  assert.equal(teacher.rut, '11111111-1');
  assert.equal(teacher.tipoUsuario, 'Docente');
  const newStudent = await loginAs(testEmail('member.integration'));
  const credential = await request('/portal/qr', { headers: newStudent });
  assert.equal(credential.response.status, 200);
  const payload = JSON.parse(Buffer.from(credential.body.token.split('.')[0], 'base64url'));
  assert.equal(payload.sub, created.body.user.id);
  const auditRows = (await getDatabase(seedApp).ref('adminAuditLog').get()).val() || {};
  const creation = Object.values(auditRows).filter(row => row.entityId === payload.sub && row.action === 'portal.user.create');
  assert.equal(creation.length, 1);
  assert.equal(creation[0].actorId, me.body.user.uid);


  const disabled = await portalRequest(`/portal/users/${created.body.user.uid}`, {
    method: "PATCH",
    body: JSON.stringify({ active: false })
  });
  assert.equal(disabled.response.status, 200);
  assert.equal(disabled.body.active, false);
  for (const prefix of ['/user/', '/portal/student-qr/']) {
    assert.equal((await portalRequest(prefix + created.body.user.id)).response.status, 403);
  }

  const db = getDatabase(seedApp);
  const stateRef = db.ref(`accessState/${created.body.user.id}/accessDisabled`);
  assert.equal((await stateRef.get()).val(), true);
  const enabled = await portalRequest(`/portal/users/${created.body.user.uid}`, {
    method: 'PATCH', body: JSON.stringify({ active: true })
  });
  assert.equal(enabled.response.status, 200);
  assert.equal((await stateRef.get()).val(), false);
  assert.equal((await request('/portal/me', { headers: newStudent })).response.status, 401);
  const fresh = await loginAs(testEmail('member.integration'));
  const renewedProfile = await request('/portal/me', { headers: fresh });
  assert.equal(renewedProfile.response.status, 200);
  assert.equal(renewedProfile.body.user.sessionVersion, undefined);
  const regenerated = await portalRequest('/portal/student-qr/' + created.body.user.id);
  assert.equal(regenerated.response.status, 200);
  assert.ok(regenerated.body.expiresAt > regenerated.body.serverTime);
  await db.ref('guardShifts/admin-race').set({ guardId: 'guard-001', active: true, startTimestamp: Date.now() });
  const closures = await Promise.all(Array.from({ length: 6 }, (_, i) => portalRequest('/admin/guard/shift/end', {
    method: 'POST', body: JSON.stringify({ shiftId: 'admin-race', notes: `winner-${i}` })
  })));
  assert.equal(closures.filter(r => r.response.status === 200).length, 1);
  const closedShift = (await db.ref('guardShifts/admin-race').get()).val();
  assert.equal(closedShift.endedBy, login.body.user.uid);
  const winner = closures.findIndex(r => r.response.status === 200);
  assert.equal(closedShift.notes, `winner-${winner}`);
  const originalGuard = (await db.ref('guards/guard-001').get()).val();
  const overwrite = await portalRequest('/guards/create', {
    method: 'POST', body: JSON.stringify({ id: 'guard-001', name: 'Must not replace', pin: '987654' })
  });
  assert.equal(overwrite.response.status, 410);
  assert.equal((await portalRequest('/api/guards/guard-001/pin')).response.status, 410);
  assert.equal((await portalRequest('/admin/guards/guard-001/reset-pin', { method: 'POST', body: '{}' })).response.status, 410);
  for (const url of ['/guards', '/admin/guards']) {
    const listing = await portalRequest(url);
    assert.equal(listing.response.status, 200);
    const guard = listing.body.data.find(row => row.id === 'guard-001');
    assert.deepEqual(Object.keys(guard).sort(), url === '/guards' ? ['id', 'name'] : ['createdAt', 'id', 'lastLogin', 'name']);
  }
  for (const url of ['/admins', '/users', '/teachers']) {
    assert.equal((await portalRequest(url, { method: 'POST', body: '{}' })).response.status, 410);
  }
  assert.deepEqual((await db.ref('guards/guard-001').get()).val(), originalGuard);

  const logout = await portalRequest("/portal/logout", { method: "POST", body: "{}" });
  assert.equal(logout.response.status, 200);
  const afterLogout = await portalRequest("/portal/me");
  assert.equal(afterLogout.response.status, 401);
});
test('QR de un solo uso en cinco cuentas aisladas con renovación y turno activo', async () => {
  const db = getDatabase(seedApp);
  const guard = await loginAs(testEmail('guard.integration'));
  const shift = await request('/portal/guard/shift', { headers: guard });
  if (!shift.body.active) {
    const start = await request('/portal/guard/shift/start', { method: 'POST', headers: guard, body: '{}' });
    assert.equal(start.response.status, 201);
  }
  for (let index = 1; index <= 5; index++) {
    const email = testEmail('synthetic-' + index);
    const { uid } = await getAuth(seedApp).createUser({ email, password: 'IntegrationPass123!' });
    await db.ref(`students/${uid}`).set({ name: `Persona ${index}`, role: 'estudiante', active: true, authUid: uid });
    const headers = await loginAs(email);
    const issue = async () => {
      const qr = await request('/portal/qr', { headers });
      assert.equal(qr.response.status, 200);
      assert.match(qr.body.qrDataUrl, /^data:image\/png;base64,/);
      return qr.body.token;
    };
    const status = async token => (await request('/portal/qr/status', { method: 'POST', headers, body: JSON.stringify({ token }) })).body.renew;
    const first = await issue();
    assert.equal(await status(first), false);
    assert.equal((await validate(guard, first)).response.status, 200);
    assert.equal(await status(first), true);
    assert.equal((await validate(guard, first)).body.reason, 'qr already used');
    const next = await issue();
    assert.notEqual(first, next);
    assert.equal((await validate(guard, next, 'exit')).response.status, 400);
    assert.equal((await validate(guard, next)).body.reason, 'COOLDOWN_ACTIVE');
    assert.equal(await status(next), false);
    // Move only the synthetic person's previous entry outside the cooldown.
    await db.ref(`accessState/${uid}/lastTimestamp`).set(Date.now() - 16000);
    assert.equal((await validate(guard, first)).body.reason, 'qr already used');
    assert.equal((await validate(guard, next)).response.status, 200);
    assert.equal(await status(next), true);
    const history = await db.ref('accessHistory').orderByChild('studentUid').equalTo(uid).get();
    assert.equal(Object.values(history.val() || {}).filter(row => row.authorized).length, 2);
  }
});

test('el portal impide duplicados RUT y QR en ambos sentidos y admite a otra persona inmediatamente', async () => {
  const db = getDatabase(seedApp), guard = await loginAs(testEmail('guard.integration'));
  if (!(await request('/portal/guard/shift', { headers: guard })).body.active) {
    assert.equal((await request('/portal/guard/shift/start', { method: 'POST', headers: guard, body: '{}' })).response.status, 201);
  }
  const rut = '66.666.666-6';
  await db.ref('students/linked').set({ active: true, rut: '66666666-6', role: 'estudiante', name: 'Perfil de prueba' });
  await db.ref('students/independent').set({ active: true, name: 'Persona independiente' });
  const register = () => request('/portal/guard/exception', { method: 'POST', headers: guard,
    body: JSON.stringify({ name: 'Persona de prueba', rut, reason: 'Sin conexión' }) });
  const visit = await register();
  assert.equal(visit.response.status, 201);
  assert.equal(visit.body.tipoUsuario, 'En padrón · Estudiante');
  const token = signedQr('linked');
  const blocked = await validate(guard, token);
  assert.equal(blocked.response.status, 403);
  assert.equal(blocked.body.reason, 'COOLDOWN_ACTIVE');
  assert.equal((await validate(guard, signedQr('independent'))).response.status, 200);
  await db.ref('accessState/linked/lastManualTimestamp').set(Date.now() - 16000);
  assert.equal((await validate(guard, token)).response.status, 200);
  assert.equal((await register()).body.reason, 'cooldown active');
  assert.equal((await validate(guard, token)).body.reason, 'qr already used');
  await db.ref('students/linked-duplicate').set({ active: true, rut, role: 'docente' });
  const ambiguous = await register();
  assert.equal(ambiguous.response.status, 409);
  assert.equal(ambiguous.body.reason, 'ambiguous registry');
  const page = await request('/portal/history?mode=manual&registry=matched&search=Persona%20de%20prueba', { headers: guard });
  assert.equal(page.body.data.length, 1);
  assert.equal(page.body.data[0].name, 'Persona de prueba');
  assert.equal(page.body.data[0].rut, '');
});

test('historial paginado por turno excluye otros guardias y oculta datos de autenticación', async () => {
  const db = getDatabase(seedApp);
  const headers = await loginAs(testEmail('admin.integration'));
  await db.ref().update({
    'guardShifts/a': { guardId: 'g1', startTimestamp: 100, endTimestamp: 300, active: false },
    'guardShifts/b': { guardId: 'g2', startTimestamp: 100, endTimestamp: 300, active: false },
    'accessHistory/first': { timestamp: 101, guardId: 'g1', authorized: true, name: 'A', token: 'private' },
    'accessHistory/second': { timestamp: 102, guardId: 'g2', authorized: true, name: 'B' },
    'accessHistory/third': { timestamp: 103, guardId: 'g1', shiftId: 'a', authorized: true, name: 'C' },
    'accessHistory/fourth': { timestamp: 104, authorized: true, name: 'D' }
  });
  const page = await request('/shift/a/history?limit=1', { headers });
  assert.equal(page.response.status, 200);
  assert.deepEqual(page.body.data.map(row => row.key), ['third']);
  const next = await request('/shift/a/history?limit=1&cursor=' + page.body.nextCursor, { headers });
  assert.deepEqual(next.body.data.map(row => row.key), ['first']);
  assert.equal(next.body.data[0].token, undefined);
  const legacy = await request('/history?guardId=g1', { headers });
  assert.equal(legacy.body.data.find(row => row.key === 'first').token, undefined);
});

test('las rutas del portal devuelven errores JSON y rechazan entradas mal formadas', async () => {
  const headers = await loginAs(testEmail('admin.integration'));
  for (const [body, status] of [['{', 400], [JSON.stringify({ value: 'x'.repeat(270000) }), 413]]) {
    const result = await request('/portal/users', { method: 'POST', headers, body });
    assert.equal(result.response.status, status);
    assert.equal(result.body.ok, false);
    assert.equal(result.response.headers.get('x-content-type-options'), 'nosniff');
  }
  assert.equal((await request('/portal/unknown', { headers })).response.status, 404);
  const actor = (await request('/portal/me', { headers })).body.user;
  assert.equal((await request('/api/admins/' + actor.uid, { method: 'PUT', headers,
    body: JSON.stringify({ name: 'Inválido', active: false }) })).response.status, 400);
  assert.equal((await request('/portal/me', { headers })).response.status, 200);
  assert.equal((await request('/admin/guard/shift/end', { method: 'POST', headers,
    body: JSON.stringify({ shiftId: 'mal/formado' }) })).response.status, 400);
});

test('KPI de decisión HTTP en portería con credenciales sintéticas', async () => {
  const db = getDatabase(seedApp);
  const headers = await loginAs(testEmail('guard.integration'));
  await db.ref('guardShifts/kpi').set({ guardId: 'guard-001', active: true, startTimestamp: Date.now() });
  const ids = Array.from({ length: 30 }, (_, i) => 'kpi-student-' + i);
  await db.ref().update(Object.fromEntries(ids.map(id => ['students/' + id, { active: true, role: 'estudiante' }])));
  const samples = { aprobado: [], rechazado: [] };
  for (const id of ids) {
    const qr = signedQr(id);
    for (const [outcome, expected] of [['aprobado', 200], ['rechazado', 409]]) {
      const start = performance.now();
      const result = await validate(headers, qr);
      samples[outcome].push(performance.now() - start);
      assert.equal(result.response.status, expected, result.body.reason || result.body.error);
    }
  }
  for (const [outcome, values] of Object.entries(samples)) {
    values.sort((a, b) => a - b);
    console.log('KPI', outcome, JSON.stringify({ n: values.length, p95Ms: Math.ceil(values[Math.ceil(values.length * .95) - 1]), maxMs: Math.ceil(values.at(-1)), bajoUnSegundo: values.filter(v => v < 1000).length }));
  }
});

test('carga mixta con dos guardias y un administrador', { skip: process.env.RUN_PEAK_TEST !== '1' }, async () => {
  const db = getDatabase(seedApp);
  // Reported reference: 396 movements per hour at two entrances. The distribution
  // within that hour is unknown. Model simultaneous pairs, each handled by its own guard.
  const referenceVolume = 396;
  const laneCount = 2;
  const sampleSize = Number(process.env.PEAK_SAMPLE_MOVEMENTS || referenceVolume);
  const speedup = Number(process.env.PEAK_SPEEDUP || 1);
  assert.ok(Number.isInteger(sampleSize) && sampleSize > 0 && sampleSize <= referenceVolume);
  assert.ok(Number.isFinite(speedup) && speedup >= 1 && speedup <= 60);
  const rounds = Math.ceil(sampleSize / laneCount);
  const intervalMs = 3600000 * laneCount / referenceVolume / speedup;
  const guards = [];
  const updates = {};
  for (let lane = 0; lane < laneCount; lane++) {
    const id = 'peak-guard-' + lane;
    const email = testEmail(id);
    const auth = await getAuth(seedApp).createUser({ email, password: 'IntegrationPass123!' });
    await db.ref().update({
      ['guards/' + id]: { name: id, authUid: auth.uid, active: true },
      ['portalProfiles/' + auth.uid]: { role: 'guard', id, active: true },
      ['guardShifts/' + id]: { guardId: id, active: true, startTimestamp: Date.now() }
    });
    guards.push(await loginAs(email));
    for (let round = 0; round < rounds; round++) {
      if (round * laneCount + lane >= sampleSize) break;
      updates['students/peak-' + lane + '-' + round] = { name: 'Visita sintética', active: true, sede: 'Prueba', tipoUsuario: 'estudiante' };
    }
  }
  const admin = await loginAs(testEmail('admin.integration'));
  await db.ref().update(updates);
  const historyFixtureCount = 8401;
  const fixtureStart = Date.now() - 86400000;
  for (let offset = 0; offset < historyFixtureCount; offset += 500) {
    const batch = {};
    for (let i = offset; i < Math.min(offset + 500, historyFixtureCount); i++) {
      batch['seed-' + i] = { id: 'fixture-' + i, name: 'Persona sintética', timestamp: fixtureStart + i * 1000,
        sede: 'Prueba', tipoUsuario: 'estudiante', authorized: true, accessType: 'entry' };
    }
    await db.ref('accessHistory').update(batch);
  }
  const measurements = { validation: [], history: [] };
  const statuses = {};
  async function timed(kind, call) {
    const start = performance.now();
    const response = await call();
    measurements[kind].push(performance.now() - start);
    if (kind === 'history' && response.response.ok) {
      assert.equal(response.body.data.length, 25);
      assert.ok(response.body.nextCursor);
    }
    const key = kind + '-' + response.response.status;
    statuses[key] = (statuses[key] || 0) + 1;
  }
  const start = performance.now();
  for (let round = 0; round < rounds; round++) {
    await delay(Math.max(0, start + intervalMs * round - performance.now()));
    await Promise.all([
      ...guards.slice(0, Math.min(laneCount, sampleSize - round * laneCount)).map((headers, lane) => timed('validation', () => validate(headers, signedQr('peak-' + lane + '-' + round)))),
      timed('history', () => request('/portal/history?limit=25', { headers: admin }))
    ]);
  }
  await delay(Math.max(0, start + sampleSize * 3600000 / referenceVolume / speedup - performance.now()));
  const elapsedMs = Math.round(performance.now() - start);
  const events = Object.values((await db.ref('accessHistory').get()).val() || {}).filter(e => e.studentUid?.startsWith('peak-'));
  const timings = Object.fromEntries(Object.entries(measurements).map(([kind, values]) => {
    values.sort((a,b) => a-b);
    return [kind, { n: values.length, p95Ms: Math.ceil(values[Math.ceil(values.length * .95)-1]), maxMs: Math.ceil(values.at(-1)) }];
  }));
  console.log('PEAK', JSON.stringify({ referenceVolume, laneCount, sampleSize, speedup, historyFixtureCount, elapsedMs, statuses, timings, auditEvents: events.length }));
  assert.deepEqual(statuses, { 'validation-200': sampleSize, 'history-200': rounds });
  assert.equal(events.length, sampleSize);
  const expected = new Set(Object.keys(updates).map(key => key.split('/')[1]));
  for (const e of events) {
    assert.ok(expected.delete(e.studentUid));
    assert.equal(e.guardId, 'peak-guard-' + e.studentUid.split('-')[1]);
    assert.equal(e.authorized, true);
    assert.equal(e.accessType, 'entry');
  }
  assert.equal(expected.size, 0);
});

// Optional browser journey against this server and the same disposable fixtures.
if (process.env.RUN_PORTAL_BROWSER === '1') {
  test('Portal completo de excepciones por RUT con Auth y RTDB locales', { timeout: 120000 }, async () => {
    const { verifyExceptionJourney } = await import('./portal-flow.mjs');
    await verifyExceptionJourney({ baseUrl, adminEmail: testEmail('admin.integration'),
      guardEmail: testEmail('guard.integration'), memberEmail: testEmail('teacher.browser'),
      password: 'IntegrationPass123!', db: getDatabase(seedApp) });
  });
}

test('el padrón exige y muestra RUT por rol, admite corrección y bloquea duplicados concurrentes', async () => {
  const headers = await loginAs(testEmail('admin.integration'));
  const submit = (role, rut, name, tipoUsuario = 'Estudiante') => request('/portal/users', {
    method: 'POST', headers, body: JSON.stringify({ role, name, email: testEmail(name), rut, tipoUsuario, password: 'IntegrationPass123!' })
  });
  const db = getDatabase(seedApp);
  const ids = [];
  for (const [role, rut, name, kind] of [['guard', '17.648.239-7', 'paula'], ['member','15873624-1','vicente','Docente'],
      ['admin','20739461-0','andrea'], ['member','13957248-3','nicolas']]) {
    assert.equal((await submit(role, '', name, kind)).response.status, 400);
    const created = await submit(role, rut, name, kind);
    assert.equal(created.response.status, 201);
    ids.push(created.body.user.id);
    const user = (await request('/portal/users', {headers})).body.data.find(v => v.id === created.body.user.id);
    assert.equal(user.rut, rut.replaceAll('.', ''));
    assert.equal(user.role, role);
    assert.equal(user.recoverable, false);
  }
  const update = rut => request('/portal/users/guard/' + ids[0] + '/profile', { method: 'PATCH', headers,
    body: JSON.stringify({ name: 'Paula Vargas', sede: 'Chillán', rut }) });
  assert.equal((await update('')).response.status, 400);
  assert.equal((await update('15.873.624-1')).response.status, 409);
  assert.equal((await update('17.648.239-7')).response.status, 200);
  assert.equal((await update('18.469.325-9')).response.status, 200);
  assert.equal((await db.ref('guards/' + ids[0] + '/rut').get()).val(), '18469325-9');
  const pair = await Promise.all([submit('member','19.264.831-9','alicia'),submit('admin','192648319','pedro')]);
  assert.deepEqual(pair.map(x => x.response.status).sort(), [201,409]);
  const rejected = pair[0].response.status === 409 ? 'alicia' : 'pedro';
  await assert.rejects(getAuth(seedApp).getUserByEmail(testEmail(rejected)), {code:'auth/user-not-found'});
  assert.equal((await db.ref('directoryLocks/profiles').get()).exists(), false);
});

test('recuperación mediante Firebase Auth, cambio real, enlace de un uso y cierre de sesiones previas', async () => {
  const email = testEmail('camila.torres');
  const password = 'IntegrationPass123!';
  const {uid} = await getAuth(seedApp).createUser({email, password});
  await getDatabase(seedApp).ref('students/' + uid).set({name:'Camila Torres', role:'estudiante',active:true});
  const previous = await loginAs(email);
  const headers = {'x-portal-request':'1'};
  const reset = address => request('/portal/password-reset', {method:'POST',headers,body:JSON.stringify({email:address})});
  assert.equal((await request('/portal/password-reset', {method:'POST',body:'{}'})).response.status, 403);
  assert.equal((await reset('sin-arroba')).response.status, 400);
  const disabledEmail = testEmail('disabled.recovery');
  await getAuth(seedApp).createUser({ email: disabledEmail, password, disabled: true });
  const disabled = await reset(disabledEmail);
  const unknown = await reset(testEmail('desconocida'));
  const known = await reset(' ' + email.toUpperCase() + ' ');
  assert.equal(known.response.status, 200);
  assert.equal(unknown.response.status, 200);
  assert.equal(disabled.response.status, 200);
  assert.deepEqual(unknown.body, known.body);
  assert.deepEqual(disabled.body, known.body);
  assert.equal(known.response.headers.get('cache-control'), 'no-store');
  assert.doesNotMatch(JSON.stringify(known.body), /oobCode|https?:|@/);
  const authBase = 'http://' + process.env.FIREBASE_AUTH_EMULATOR_HOST;
  const inbox = await (await fetch(authBase + '/emulator/v1/projects/' + projectId + '/oobCodes')).json();
  const code = inbox.oobCodes.find(row => row.email === email && row.requestType === 'PASSWORD_RESET');
  assert.ok(code);
  const newPassword = crypto.randomUUID();
  const confirm = () => fetch(authBase + '/identitytoolkit.googleapis.com/v1/accounts:resetPassword?key=emulator', {
    method: 'POST', headers: {'Content-Type':'application/json'}, body: JSON.stringify({oobCode:code.oobCode,newPassword})
  });
  // Firebase tokensValidAfterTime has one-second resolution.
  await delay(1100);
  assert.equal((await confirm()).status, 200);
  assert.equal((await confirm()).status, 400);
  assert.equal((await request('/portal/me',{headers:previous})).response.status, 401);
  const login = value => request('/portal/login',{method:'POST',headers,body:JSON.stringify({email,password:value})});
  assert.equal((await login(password)).response.status, 401);
  assert.equal((await login(newPassword)).response.status, 200);
  for (let i=0;i<2;i++) assert.equal((await reset(email)).response.status, 200);
  assert.equal((await reset(email)).response.status, 429);
});

test('OBJ-05: el portal ignora la identidad de guardia enviada en el cuerpo', async () => {
  const guard = await loginAs(testEmail('guard.integration'));
  const db=getDatabase(seedApp);
  if (!(await request('/portal/guard/shift', {headers:guard})).body.active) {
    assert.equal((await request('/portal/guard/shift/start',{method:'POST',headers:guard,body:'{}'})).response.status,201);
  }
  const register=body=>request('/portal/guard/exception',{method:'POST',headers:guard,
    body:JSON.stringify({reason:'Verificación presencial',...body})});
  const uid=(await db.ref('guards/guard-001/authUid').get()).val();
  for(const body of [{name:'Otra persona',rut:'99.999.999-9',guardId:'otro',uid:'otro'},{userId:'guard-001'},{userId:uid}]){
    const denied=await register(body);
    assert.equal(denied.response.status,403);
    assert.equal(denied.body.reason,'SELF_VALIDATION');
    assert.equal(denied.body.error,'Otro guardia en turno debe autorizar tu ingreso.');
  }
  const audit=(await db.ref('adminAuditLog').orderByChild('entityId').equalTo('guard-001').get()).val()||{};
  const all=Object.values(audit).filter(a=>a.metadata?.reason==='SELF_VALIDATION'&&a.metadata.validationMode==='manual');
  assert.equal(all.length,3);
  assert.ok(all.every(a=>a.actorId===uid&&a.authorized===false));
  assert.equal(JSON.stringify(all).includes('99999999'),false);
});

test('OBJ-10: QR vinculado a sesión, reemplazo auditado y revocación explícita',async()=>{
 const guard=await loginAs(testEmail('guard.integration'));
 const memberEmail=testEmail('member.integration');
 const first=await loginAs(memberEmail);
 const one=await request('/portal/qr',{headers:first});
 assert.equal(one.response.status,200);
 const payload=JSON.parse(Buffer.from(one.body.token.split('.')[0],'base64url'));
 assert.equal(payload.exp-payload.iat,60000);
 assert.equal(typeof payload.binding.grant,'string');
 assert.equal(JSON.stringify(payload).includes(first.cookie.split('=')[1]),false);
 const fresh=await loginAs(memberEmail);
 assert.equal((await validate(guard,one.body.token)).body.reason,'QR_REVOKED');
 const two=await request('/portal/qr',{headers:fresh});
 assert.equal(two.response.status,200);
 const revoke=await request('/portal/qr/revoke',{ method:'POST',headers:fresh,body:'{}' });
 assert.equal(revoke.response.status,200);
 assert.equal((await validate(guard,two.body.token)).body.reason,'QR_REVOKED');
 const three=await request('/portal/qr',{headers:fresh});
 assert.equal(three.response.status,200);
 assert.equal((await request('/portal/logout',{ method:'POST',headers:fresh,body:'{}' })).response.status,200);
 assert.equal((await validate(guard,three.body.token)).body.reason,'QR_REVOKED');
 const actor=await loginAs(testEmail('admin.integration'));
 const issued=await request('/portal/student-qr/'+payload.sub,{method:'POST',headers:actor,body:JSON.stringify({reason:'Reposición de demostración'})});
 assert.equal(issued.response.status,200);
 const audits=(await getDatabase(seedApp).ref('adminAuditLog').orderByChild('entityId').equalTo(payload.sub).get()).val()||{};
 assert.ok(Object.values(audits).some(a=>a.action==='portal.qr.replacement'&&a.metadata.reason==='Reposición de demostración'));
 assert.doesNotMatch(JSON.stringify(audits),new RegExp(issued.body.token.split('.')[1]));
 await request('/portal/logout',{method:'POST',headers:actor,body:'{}'});
 assert.equal((await validate(guard,issued.body.token)).body.reason,'QR_REVOKED');
});
