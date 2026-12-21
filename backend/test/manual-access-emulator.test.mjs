import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { initializeApp, deleteApp } from 'firebase-admin/app';
import { getDatabase } from 'firebase-admin/database';
import { readHistoryPage } from '../dist/history.js';
import { commitManualAccess } from '../dist/manual-access.js';
import { commitDynamicAccess, AccessPublicationPending, flushPendingAccess } from '../dist/access-transaction.js';

test('manual exceptions preserve pending QR events and recover audit atomically', { timeout: 30000 }, async () => {
  const host = process.env.FIREBASE_DATABASE_EMULATOR_HOST;
  assert.match(host || '', /^127\.0\.0\.1:\d+$/);
  const project = `demo-manual-${Date.now()}`;
  const app = initializeApp({ projectId: project, databaseURL: `http://${host}?ns=${project}` }, project);
  const db = getDatabase(app);
  let failPublication = false;
  const controlled = { ref(path) {
    if (path) return db.ref(path);
    return { update(values) { if (failPublication) throw new Error('Injected publication outage'); return db.ref().update(values); } };
  } };
  const manual = (eventId, type, guardId = 'g1') => ({ userId: 'person', eventId, type, sessionId: 'test', reason: 'Verified exception',
    audit: { guardId, shiftId: guardId, validatedById: guardId, validatedByName: 'Synthetic guard' } });
  try {
    const rules = await fetch(`http://${host}/.settings/rules.json?ns=${project}`, { method: 'PUT',
      headers: { Authorization: 'Bearer owner', 'Content-Type': 'application/json' },
      body: await readFile(new URL('../database.rules.json', import.meta.url), 'utf8') });
    assert.equal(rules.status, 200);
    await db.ref().set({ students: { person: { name: 'Synthetic person', active: true } },
      guards: { g1: { active: true }, g2: { active: true } },
      guardShifts: { g1: { guardId: 'g1', active: true }, g2: { guardId: 'g2', active: true } } });
    failPublication = true;
    await assert.rejects(commitDynamicAccess(controlled, { ...manual('qr-entry', 'entry'), nonce: 'pending-qr', cooldownMs: 0,
      issuedAt: Date.now(), expiresAt: Date.now() + 60000 }), AccessPublicationPending);
    const pendingQr = (await db.ref('accessState/person/_pendingAccess').get()).val();
    await assert.rejects(commitManualAccess(controlled, manual('must-not-overwrite', 'exit')), /Injected publication outage/);
    assert.deepEqual((await db.ref('accessState/person/_pendingAccess').get()).val(), pendingQr);
    assert.equal((await db.ref('accessState/person/inside').get()).val(), true);
    failPublication = false;
    await db.ref('accessState/person/lastTimestamp').set(0);
    assert.equal((await commitManualAccess(controlled, manual('manual-repeat', 'entry'))).ok, true);
    assert.equal((await db.ref('accessHistory/qr-entry/validationMode').get()).val(), 'dynamic');
    assert.equal((await db.ref('dynamicQrNonces/pending-qr').get()).exists(), true);
    assert.equal((await db.ref('accessHistory/manual-repeat/validationMode').get()).val(), 'manual');
    assert.equal((await db.ref('adminAuditLog/manual-repeat/metadata/reason').get()).val(), 'Verified exception');
    await db.ref('accessState/person/lastTimestamp').set(0);
    failPublication = true;
    await assert.rejects(commitManualAccess(controlled, manual('manual-pending', 'entry')), AccessPublicationPending);
    assert.equal((await db.ref('accessState/person/inside').get()).val(), true);
    assert.equal((await db.ref('accessState/person/_pendingAccess/adminAudit').get()).exists(), true);
    assert.equal((await db.ref('adminAuditLog/manual-pending').get()).exists(), false);
    failPublication = false;
    await flushPendingAccess(db, 'person');
    assert.equal((await db.ref('accessHistory/manual-pending').get()).exists(), true);
    assert.equal((await db.ref('adminAuditLog/manual-pending').get()).exists(), true);
    assert.equal((await db.ref('adminAuditLog').get()).numChildren(), 2);
    assert.equal((await db.ref('accessState/person/_pendingAccess').get()).exists(), false);
    await db.ref('accessState/person/lastTimestamp').set(0);
    const races = await Promise.all(Array.from({ length: 8 }, (_, i) => commitManualAccess(controlled,
      manual(`race-${i}`, 'entry', i % 2 ? 'g1' : 'g2'))));
    assert.equal(races.filter(result => result.ok).length, 1);
    assert.equal((await db.ref('accessState/person/inside').get()).val(), true);
    const entries = Object.values((await db.ref('accessHistory').get()).val()).filter(row => row.validationMode === 'manual');
    assert.equal(entries.length, 3);
    await db.ref('accessState/person/accessDisabled').set(true);
    assert.equal((await commitManualAccess(controlled, manual('disabled', 'exit'))).reason, 'user disabled');
    assert.equal((await db.ref('accessHistory/disabled').get()).exists(), false);
    await db.ref('students/member').set({ rut: '12345678-5', tipoUsuario: 'Docente' });
    await db.ref('students/teacher').set({ rut: '22222222-2', role: 'profesor' });
    await db.ref('guards/g2/rut').set('33333333-3');
    await db.ref('admins/operator').set({ rut: '44444444-4', role: 'admin' });
    await db.ref('students/revoked').set({ rut: '55555555-5', active: false });
    const disabled = { ...manual('revoked', 'entry'), userId: 'visitor-disabled',
      visitor: { name: 'Inactivo', rut: '55555555-5' } };
    assert.equal((await commitManualAccess(db, disabled)).reason, 'user disabled');
    assert.equal((await db.ref('accessHistory/revoked').get()).exists(), false);
    for (const [key, rut, expected] of [
      ['teacher', '22222222-2', 'En padrón · Docente'],
      ['security', '33333333-3', 'En padrón · Guardia'],
      ['admin', '44444444-4', 'En padrón · Administrador'],
      ['known', '12345678-5', 'En padrón · Docente'],
      ['unknown', '11111111-1', 'Sin coincidencia en el padrón']
    ]) {
      const command = { ...manual(key, 'entry'), userId: key, visitor: { name: 'Persona sintética', rut } };
      assert.equal((await commitManualAccess(db, command)).ok, true);
      for (const role of ['guard', 'admin']) {
        const page = await readHistoryPage(db, { uid: 'g1', id: 'g1', role }, {});
        assert.equal(page.data.find(row => row.key === key)?.tipoUsuario, expected);
      }
    }
  } finally { await db.ref().remove(); await deleteApp(app); }
});

test('QR y excepción por RUT comparten la espera entre dos guardias sin mezclar identidades', { timeout: 30000 }, async () => {
  const host = process.env.FIREBASE_DATABASE_EMULATOR_HOST;
  assert.match(host || '', /^127\.0\.0\.1:\d+$/);
  const projectId = `demo-mixed-${Date.now()}`;
  const options = { projectId, databaseURL: `http://${host}?ns=${projectId}` };
  const first = initializeApp(options, projectId + '-a'), second = initializeApp(options, projectId + '-b');
  const db = getDatabase(first), other = getDatabase(second);
  const exception = eventId => ({ eventId, userId: 'manual-' + 'a'.repeat(64), visitor: { name: 'Persona de prueba', rut: '12345678-5' },
    sessionId: 'trial', type: 'entry', reason: 'Falla de conexión', audit: { guardId: 'g1', shiftId: 's1', validatedById: 'g1' } });
  const qr = eventId => ({ eventId, userId: 'student', nonce: eventId, cooldownMs: 15000, issuedAt: Date.now(), expiresAt: Date.now() + 60000,
    sessionId: 'trial', type: 'entry', audit: { guardId: 'g2', shiftId: 's2', validatedById: 'g2' } });
  try {
    const rules = await fetch(`http://${host}/.settings/rules.json?ns=${projectId}`, { method: 'PUT',
      headers: { Authorization: 'Bearer owner', 'Content-Type': 'application/json' },
      body: await readFile(new URL('../database.rules.json', import.meta.url), 'utf8') });
    assert.equal(rules.status, 200);
    await db.ref().set({ students: { student: { rut: '12345678-5', active: true, name: 'Alumno de prueba' } },
      guards: { g1: { active: true }, g2: { active: true } },
      guardShifts: { s1: { guardId: 'g1', active: true }, s2: { guardId: 'g2', active: true } } });
    const manual = exception('first');
    assert.equal((await commitManualAccess(db, manual)).ok, true);
    const credential = qr('second');
    assert.equal((await commitDynamicAccess(other, credential)).reason, 'cooldown active');
    assert.equal((await db.ref('dynamicQrNonces/second').get()).exists(), false);
    assert.equal((await db.ref(`attendance/trial/${manual.userId}/first`).get()).exists(), true);
    assert.equal((await db.ref('attendance/trial/student/first').get()).exists(), false);
    assert.equal((await db.ref('accessHistory/first/id').get()).val(), manual.userId);
    assert.equal((await db.ref('accessHistory/first/studentUid').get()).exists(), false);
    await db.ref('accessState/student/lastManualTimestamp').set(Date.now() - 16000);
    assert.equal((await commitDynamicAccess(other, credential)).ok, true);
    assert.equal((await commitManualAccess(db, exception('third'))).reason, 'cooldown active');
    assert.equal((await db.ref('accessHistory/third').get()).exists(), false);
    await db.ref('accessState/student/lastTimestamp').set(Date.now() - 16000);
    const race = await Promise.all([commitManualAccess(db, exception('race-manual')), commitDynamicAccess(other, qr('race-qr'))]);
    assert.equal(race.filter(r => r.ok).length, 1, JSON.stringify(race));
    assert.equal(race.find(r => !r.ok).reason, 'cooldown active');
    assert.equal((await db.ref('accessHistory').get()).numChildren(), 3);
    assert.equal((await db.ref('accessState/student/_pendingAccess').get()).exists(), false);
    assert.equal((await commitDynamicAccess(other, credential)).reason, 'qr already used');
    await db.ref('students/duplicate').set({ rut: '12.345.678-5', active: true });
    assert.equal((await commitManualAccess(db, exception('ambiguous'))).reason, 'ambiguous registry');
    assert.equal((await db.ref('accessHistory/ambiguous').get()).exists(), false);
    await db.ref('students/student').remove();
    const legacy = await commitManualAccess(db, exception('legacy'));
    assert.equal(legacy.tipoUsuario, 'En padrón · Estudiante');
    assert.equal((await commitDynamicAccess(other, { ...qr('legacy-qr'), userId: 'duplicate' })).reason, 'cooldown active');
    await db.ref('accessState/duplicate/lastManualTimestamp').set(0);
    const unavailable = { ref(path) {
      return path ? db.ref(path) : { update() { throw new Error('Injected audit outage'); } };
    } };
    await assert.rejects(commitManualAccess(unavailable, exception('delayed')), AccessPublicationPending);
    assert.equal((await db.ref('accessState/duplicate/_pendingAccess/event/id').get()).val(), manual.userId);
    await flushPendingAccess(other, 'duplicate');
    assert.equal((await db.ref(`attendance/trial/${manual.userId}/delayed`).get()).exists(), true);
    assert.equal((await db.ref('accessHistory/delayed/registryStatus').get()).val(), 'matched');
  } finally { await db.ref().remove(); await Promise.all([deleteApp(first), deleteApp(second)]); }
});
