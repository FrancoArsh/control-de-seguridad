import { readFile, writeFile, mkdir } from 'node:fs/promises';
import { dirname, resolve, basename } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parse } from 'dotenv';
import { cert, initializeApp, deleteApp } from 'firebase-admin/app';
import { getDatabase } from 'firebase-admin/database';
import { assertApiOnly, rulesSha, mergeIndexes } from './rules-policy.mjs';

const projectId = 'control-de-seguridad-b4fa7';
const databaseURL = 'https://control-de-seguridad-b4fa7-default-rtdb.firebaseio.com/';
const backend = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const cfg = parse(await readFile(resolve(backend, '.env')));
const arg = Object.fromEntries(process.argv.slice(2).map(s => {
  const i = s.indexOf('=');
  return i < 0 ? [s, true] : [s.slice(0, i), s.slice(i + 1)];
}));
const mode = arg['--mode'] ?? 'preview';
if (arg['--project'] !== projectId || cfg.GCLOUD_PROJECT !== projectId ||
    new URL(cfg.FIREBASE_DATABASE_URL).href !== databaseURL ||
    process.env.FIREBASE_DATABASE_EMULATOR_HOST || process.env.FIREBASE_AUTH_EMULATOR_HOST) {
  throw new Error('Confirm the production project, exact URL and absence of emulators.');
}
if (!['preview', 'apply', 'rollback', 'verify'].includes(mode)) throw new Error('Unknown mode.');
if (!process.env.LOCALAPPDATA) throw new Error('Private backup location unavailable.');
const privateDir = resolve(process.env.LOCALAPPDATA, 'ControlSeguridad', 'ReglasPrivadas');
const account = JSON.parse(await readFile(resolve(backend, cfg.GOOGLE_APPLICATION_CREDENTIALS || 'serviceAccountKey.json'), 'utf8'));
if (account.project_id !== projectId || !account.client_email?.endsWith('@' + projectId + '.iam.gserviceaccount.com')) {
  throw new Error('The service account is not from the production project.');
}
const proposed = JSON.parse(await readFile(resolve(backend, 'database.rules.json'), 'utf8'));
assertApiOnly(proposed);
const app = initializeApp({ projectId, databaseURL, credential: cert(account) });
try {
  const db = getDatabase(app);
  const before = await db.getRulesJSON();
  const currentSha = rulesSha(before);
  let candidate = proposed;
  if (mode === 'rollback') {
    const file = arg['--backup'];
    if (!file || file !== basename(file) || !/^principal-[\w.-]+\.json$/.test(file)) {
      throw new Error('Rollback requires the exact private backup filename.');
    }
    candidate = JSON.parse(await readFile(resolve(privateDir, file), 'utf8'));
  }
  const proposedSha = rulesSha(candidate);
  const info = { projectId, currentSha, proposedSha, matches: currentSha === proposedSha };
  if (mode === 'preview' || mode === 'verify') {
    console.log(JSON.stringify({ ...info, applied: false, missingIndexes: mergeIndexes(before, proposed).additions }));
    if (mode === 'verify' && !info.matches) process.exitCode = 1;
  } else {
    if (arg['--approved-sha'] !== proposedSha || arg['--from-sha'] !== currentSha) {
      throw new Error('Approved rule fingerprint and reviewed remote fingerprint must match.');
    }
    // Read-only verification is the default. Writes always save exact prior rules first.
    await mkdir(privateDir, { recursive: true });
    const backup = 'principal-' + new Date().toISOString().replace(/[:.]/g, '-') + '.json';
    await writeFile(resolve(privateDir, backup), JSON.stringify(before, null, 2) + '\n', { flag: 'wx', mode: 0o600 });
    const stored = JSON.parse(await readFile(resolve(privateDir, backup), 'utf8'));
    if (rulesSha(stored) !== currentSha || rulesSha(await db.getRulesJSON()) !== currentSha) {
      throw new Error('Backup or pre-deployment comparison did not match.');
    }
    await db.setRules(candidate);
    if (rulesSha(await db.getRulesJSON()) !== proposedSha) {
      throw new Error('Post-deployment verification failed. Review before attempting manual rollback.');
    }
    console.log(JSON.stringify({ ...info, matches: true, applied: true, mode, backup }));
  }
} finally { await deleteApp(app); }
