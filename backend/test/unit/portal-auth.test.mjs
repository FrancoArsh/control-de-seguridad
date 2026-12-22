import test from 'node:test';
import assert from 'node:assert/strict';
import { authEndpoint, localMailbox, resetResult, validEmail } from '../../dist/portal-auth.js';
import { normalizeRut, rutVariants } from '../../dist/registry.js';

test('registro canónico y formatos históricos de RUT', () => {
  for (const rut of ['17648239-7', '15873624-1', '20739461-0', '13957248-3', '1000005-K']) {
    for (const variant of rutVariants(rut)) assert.equal(normalizeRut(variant), rut);
  }
  for (const bad of [true, undefined, '', '15.873.624-2', '1.5873624-1', '015873624-1']) assert.equal(normalizeRut(bad), null);
});
test('se distingue un buzón de demostración y se admiten alias', () => {
  assert.ok(validEmail('nombre+guardia@dominio.cl'));
  for (const bad of ['', 'a@', 'a@b', ' a@b.cl', '@nombre.cl', 'a@@b.cl', ['a@b.cl']]) assert.equal(validEmail(bad), false);
  for (const x of ['a@dominio.test', 'a@example.org', 'a@DEMO.INVALID']) assert.ok(localMailbox(x));
  assert.equal(localMailbox('nombre+test@dominio.cl'), false);
});
test('recuperación distingue servicio caído de cuenta desconocida y no redirige a Auth real desde el emulador', () => {
  assert.equal(resetResult('EMAIL_NOT_FOUND', 400), 'accepted');
  assert.equal(resetResult('USER_DISABLED', 400), 'accepted');
  assert.equal(resetResult('INVALID_API_KEY', 400), 'unavailable');
  assert.equal(resetResult('RESET_PASSWORD_EXCEED_LIMIT', 400), 'accepted');
  assert.equal(resetResult(), 'unavailable');
  assert.equal(resetResult(undefined, 429), 'accepted');
  assert.equal(resetResult(undefined, 503), 'unavailable');
  assert.equal(resetResult('TOO_MANY_ATTEMPTS_TRY_LATER', 400), 'accepted');
  assert.equal(authEndpoint('sendOobCode', {}), null);
  assert.equal(authEndpoint('sendOobCode', { FIREBASE_AUTH_EMULATOR_HOST: 'remote:9099' }), null);
  assert.equal(authEndpoint('sendOobCode', { NODE_ENV: 'staging', FIREBASE_AUTH_EMULATOR_HOST: 'localhost:9099' }), null);
  assert.match(authEndpoint('sendOobCode', { NODE_ENV: 'test', FIREBASE_AUTH_EMULATOR_HOST: 'localhost:9099' }), /^http:\/\/localhost:9099\//);
});
