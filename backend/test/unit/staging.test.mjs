import test from 'node:test';
import assert from 'node:assert/strict';
import { validateStaging, validateServerIsolation } from '../../dist/environment.js';

const env = { NODE_ENV: 'staging', GCLOUD_PROJECT: 'control-seguridad-staging', FIREBASE_DATABASE_URL: 'https://control-seguridad-staging-default-rtdb.firebaseio.com/', QR_SECRET: 'qr', JWT_SECRET: 'jwt' };
const account = { project_id: 'control-seguridad-staging' };
test('staging acepta exclusivamente su proyecto y secretos independientes', () => {
  assert.doesNotThrow(() => validateStaging(env, account));
  for (const change of [{ GCLOUD_PROJECT: 'production' }, { FIREBASE_PROJECT_ID: 'other' }, { GOOGLE_CLOUD_PROJECT: 'other' }, { FIREBASE_DATABASE_URL: 'https://control-de-seguridad-b4fa7-default-rtdb.firebaseio.com/' }, { QR_SECRET: 'jwt' }, { FIREBASE_AUTH_EMULATOR_HOST: 'localhost:9099' }, { FIREBASE_DATABASE_URL: '' }]) {
    assert.throws(() => validateStaging({ ...env, ...change }, account));
  }
  assert.throws(() => validateStaging(env, { project_id: 'control-de-seguridad-b4fa7' }));
  assert.throws(() => validateStaging(env, null));
});

test('la API de pruebas rechaza Firebase remoto, emuladores parciales y entornos mezclados', () => {
  const local = { NODE_ENV: 'test', GCLOUD_PROJECT: 'demo-test', FIREBASE_DATABASE_EMULATOR_HOST: '127.0.0.1:9000',
    FIREBASE_AUTH_EMULATOR_HOST: '127.0.0.1:9099', FIREBASE_DATABASE_URL: 'http://127.0.0.1:9000/?ns=demo-isolated' };
  assert.doesNotThrow(() => validateServerIsolation(local));
  assert.doesNotThrow(() => validateServerIsolation(env));
  assert.doesNotThrow(() => validateServerIsolation({ NODE_ENV: 'development' }));
  assert.throws(() => validateServerIsolation({ NODE_ENV: 'test' }));
  for (const change of [{ NODE_ENV: 'production' }, { NODE_ENV: 'staging' }, { GCLOUD_PROJECT: 'live' },
    { FIREBASE_AUTH_EMULATOR_HOST: '' }, { FIREBASE_DATABASE_EMULATOR_HOST: '' },
    { FIREBASE_AUTH_EMULATOR_HOST: 'external.example:9099' }, { FIREBASE_DATABASE_URL: env.FIREBASE_DATABASE_URL },
    { FIREBASE_DATABASE_URL: 'http://127.0.0.1:9000/?ns=live' }, { GOOGLE_CLOUD_PROJECT: 'live' },
    { FIREBASE_DATABASE_URL: 'http://127.0.0.1:9000/?ns=demo-test&ns=live' }]) {
    assert.throws(() => validateServerIsolation({ ...local, ...change }));
  }
});
