import test from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { initializeApp, deleteApp } from 'firebase-admin/app';
import { getAuth } from 'firebase-admin/auth';
import { assertApiOnly, rulesSha } from '../scripts/rules-policy.mjs';

const projectId = process.env.GCLOUD_PROJECT;
const authHost = process.env.FIREBASE_AUTH_EMULATOR_HOST;
const dbHost = process.env.FIREBASE_DATABASE_EMULATOR_HOST;
assert.match(projectId || '', /^demo-[a-z0-9-]+$/);
for (const host of [authHost, dbHost]) assert.match(host || '', /^(localhost|127\.0\.0\.1):\d+$/);
const rules = JSON.parse(await readFile(new URL('../database.rules.json', import.meta.url), 'utf8'));
const seed = randomUUID().slice(0, 12);
const namespace = 'demo-rules-' + seed;
const password = randomUUID();
const owner = { Authorization: 'Bearer owner' };

function req(ns, path, { method = 'GET', headers, body, token, query = {} } = {}) {
  const url = new URL(path + '.json', 'http://' + dbHost);
  url.searchParams.set('ns', ns);
  if (token) url.searchParams.set('auth', token);
  for (const [key, value] of Object.entries(query)) url.searchParams.set(key, JSON.stringify(value));
  return fetch(url, {
    method, headers: { 'Content-Type': 'application/json', ...headers },
    body: body === undefined ? undefined : JSON.stringify(body),
    redirect: 'error', signal: AbortSignal.timeout(6000)
  });
}

async function install(ns, content) {
  const result = await req(ns, '/.settings/rules', { method: 'PUT', headers: owner, body: content });
  assert.equal(result.status, 200, 'reglas válidas para el emulador');
}

test('denegación para clientes anónimos y los cuatro roles con tokens Firebase', async () => {
  assertApiOnly(rules);
  const app = initializeApp({ projectId }, 'rules-fixtures-' + seed);
  const auth = getAuth(app), users = [];
  try {
    const controlNs = namespace + '-control';
    const control = { rules: { credentials: { '$uid': { '.read': 'auth != null && auth.uid === $uid' } } } };
    await install(controlNs, control);
    await install(namespace, rules);
    for (const role of ['estudiante', 'profesor', 'guardia', 'administrador']) {
      const email = role + '.' + seed + '@example.test';
      const row = await auth.createUser({ email, password });
      users.push(row.uid);
      if (role === 'administrador') await auth.setCustomUserClaims(row.uid, { admin: true });
      const login = await fetch('http://' + authHost + '/identitytoolkit.googleapis.com/v1/accounts:signInWithPassword?key=emulator', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email, password, returnSecureToken: true }),
        signal: AbortSignal.timeout(6000)
      });
      assert.equal(login.status, 200);
      const { idToken } = await login.json();
      assert.equal(typeof idToken, 'string');
      const expectedRead = await req(controlNs, '/credentials/' + row.uid, { token: idToken });
      assert.equal(expectedRead.status, 200, role + ': el token debe funcionar como cliente cuando una regla lo permite');
      assert.ok([401, 403].includes((await req(controlNs, '/credentials/' + row.uid)).status));
      for (const path of [
        '/admins/' + row.uid, '/portalProfiles/' + row.uid, '/portalActiveSessions/' + row.uid,
        '/students/' + row.uid, '/guards/' + row.uid, '/portalSessions/fixture', '/accessHistory/fixture',
        '/staffAccessState/guard/' + row.uid, '/accessState/' + row.uid, '/guardShifts/fixture',
        '/adminAuditLog/fixture', '/dynamicQrNonces/fixture', '/accessTokens/fixture'
      ]) {
        for (const method of ['GET', 'PUT']) {
          const response = await req(namespace, path, { method, token: idToken, body: method === 'PUT' ? { test: 'fixture' } : undefined });
          assert.ok([401, 403].includes(response.status), role + ' ' + method + ' ' + path);
        }
      }
    }
    for (const leaf of ['admins/fixture', 'portalProfiles/fixture','portalSessions/fixture','accessHistory/fixture','staffAccessState/admin/fixture']) {
      for (const method of ['GET','PUT']) {
        const response = await req(namespace, '/' + leaf, { method, body: method === 'PUT' ? { test: 'fixture' } : undefined });
        assert.ok([401, 403].includes(response.status), 'anónimo ' + method + ' ' + leaf);
      }
    }
  } finally {
    if (users.length) await auth.deleteUsers(users);
    await deleteApp(app);
  }
});

test('consultas indexadas de operación y limpieza funcionan con el servidor', async () => {
  await install(namespace, rules);
  const cases = [
    ['students','rut','12-demo'],['guards','rut','12-demo'],['admins','rut','12-demo'],
    ['accessHistory','timestamp',1],['accessHistory','id','demo'],['accessHistory','studentUid','demo'],
    ['guardShifts','guardId','demo'],['guardShifts','startTimestamp',1],['guardAuthorizations','guardId','demo'],
    ['adminAuditLog','timestamp',1],['adminAuditLog','entityId','demo'],
    ['portalSessions','expiresAt',1],['dynamicQrNonces','expiresAt',1],
    ['accessState','_pendingAccess/status','pending'],['accessState','_pendingAccess/event/id','demo'],
    ['staffAccessState/guard','_pendingAccess/status','pending'],['staffAccessState/admin','_pendingAccess/status','pending']
  ];
  for (const [collection, key, value] of cases) {
    const row = key.split('/').reduceRight((object, item) => ({ [item]: object }), value);
    assert.equal((await req(namespace, '/' + collection + '/fixture', { method: 'PUT', body: row, headers: owner })).status, 200);
    const q = await req(namespace, '/' + collection, { headers: owner, query: { orderBy: key, equalTo: value } });
    assert.equal(q.status, 200, collection + '/' + key);
    assert.ok((await q.json()).fixture, collection + '/' + key);
  }
});

test('el respaldo privado exacto compila y restaura en un namespace aislado', {
  skip: !process.env.OBJ01_ROLLBACK_FIXTURE
}, async () => {
  const saved = JSON.parse(await readFile(process.env.OBJ01_ROLLBACK_FIXTURE, 'utf8'));
  const ns = namespace + '-rollback';
  await install(ns, rules);
  await install(ns, saved);
  const result = await req(ns, '/.settings/rules', { headers: owner });
  assert.equal(result.status, 200);
  assert.equal(rulesSha(await result.json()), rulesSha(saved));
});
