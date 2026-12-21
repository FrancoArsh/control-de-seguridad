// Keep the historical command usable without opening serviceAccountKey.json or
// changing any account outside an isolated, disposable emulator namespace.
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('../', import.meta.url));
const local = /^(127\.0\.0\.1|localhost):\d+$/;
if (!local.test(process.env.FIREBASE_DATABASE_EMULATOR_HOST || '') ||
    !local.test(process.env.FIREBASE_AUTH_EMULATOR_HOST || '')) {
  throw new Error('La prueba QR requiere emuladores locales de Auth y RTDB. Ejecuta npm run emulator:qr.');
}
const result = spawnSync(process.execPath, ['--test', '--test-name-pattern=^QR de un solo uso', 'test/integration.test.mjs'],
  { cwd: root, stdio: 'inherit' });
if (result.error) throw result.error;
process.exitCode = result.status ?? 1;
