import { readFile, writeFile } from 'node:fs/promises';
import { basename, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parse } from 'dotenv';
import { cert, initializeApp, deleteApp } from 'firebase-admin/app';
import { getAuth } from 'firebase-admin/auth';
import { getDatabase } from 'firebase-admin/database';

const args = Object.fromEntries(process.argv.slice(2).map(value => {
  const i = value.indexOf('=');
  if (i < 0) throw new Error('Solo se admiten argumentos de previsualización --clave=valor.');
  return [value.slice(0, i), value.slice(i + 1)];
}));
if (Object.keys(args).some(k => !['--project', '--inventory', '--conservar', '--retirar'].includes(k))) {
  throw new Error('Este comando es exclusivamente de previsualización.');
}
const projectId = 'control-de-seguridad-b4fa7', url = 'https://' + projectId + '-default-rtdb.firebaseio.com/';
if (args['--project'] !== projectId || !process.env.LOCALAPPDATA ||
    process.env.FIREBASE_AUTH_EMULATOR_HOST || process.env.FIREBASE_DATABASE_EMULATOR_HOST) throw new Error('Destino no confirmado.');
const dir = resolve(process.env.LOCALAPPDATA, 'ControlSeguridad', 'InventarioPrivado');
const inventoryName = args['--inventory'];
if (!inventoryName || inventoryName !== basename(inventoryName) || !/^OBJ-02-inventario-[\w.-]+\.json$/.test(inventoryName)) {
  throw new Error('Indica el inventario privado de OBJ-02.');
}
const inventory = JSON.parse(await readFile(resolve(dir, inventoryName), 'utf8'));
if (inventory.project !== projectId) throw new Error('Inventario de otro proyecto.');
const backend = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const cfg = parse(await readFile(resolve(backend, '.env')));
const account = JSON.parse(await readFile(resolve(backend, cfg.GOOGLE_APPLICATION_CREDENTIALS || 'serviceAccountKey.json'), 'utf8'));
if (cfg.GCLOUD_PROJECT !== projectId || new URL(cfg.FIREBASE_DATABASE_URL).href !== url || account.project_id !== projectId) {
  throw new Error('Proyecto, credencial y URL no coinciden.');
}
const take = key => new Set((args[key] || '').split(',').map(v => v.trim()).filter(Boolean));
const keep = take('--conservar'), remove = take('--retirar');
const known = new Set(inventory.adminReview.map(row => row.codigo));
if ([...keep, ...remove].some(code => !known.has(code)) || [...keep].some(code => remove.has(code))) {
  throw new Error('Códigos desconocidos o decisiones contradictorias.');
}
const app = initializeApp({ projectId, databaseURL: url, credential: cert(account) });
try {
  const auth = getAuth(app), db = getDatabase(app);
  const results = [];
  const snap = await db.ref('admins').get();
  const keys = Object.keys(snap.val() || {});
  if (keys.length !== known.size || keys.some(key => !inventory.adminReview.some(row => row.profileId === key))) {
    throw new Error('Cambió el padrón administrativo; actualiza el inventario.');
  }
  const uids = [...new Set(inventory.adminReview.map(row => row.uid))];
  const records = await auth.getUsers(uids.map(uid => ({uid})));
  const identities = new Map(records.users.map(row => [row.uid,row]));
  for (const entry of inventory.adminReview) {
    const {codigo, uid, profileId} = entry;
    const [decision, identity, profile, mapping] = [
      keep.has(codigo) ? 'conservar' : remove.has(codigo) ? 'retirar' : 'pendiente',
      identities.get(uid), snap.child(profileId).val(), (await db.ref('portalProfiles/' + uid).get()).val()
    ];
    const belongs = !!profile && (!profile.authUid || profile.authUid === uid) &&
      (profileId === uid || profile.authUid === uid || (mapping?.role === 'admin' && mapping.id === profileId));
    const conflicting = !!mapping && (mapping.role !== 'admin' || mapping.id !== profileId);
    const eligible = belongs && !conflicting && !!identity && !identity.disabled && profile.active !== false && mapping?.active !== false && profile.role === 'admin';
    const wouldHaveInbox = eligible && !!identity.emailVerified && !!identity.email && !/\.(test|invalid|example|localhost)$/i.test(identity.email);
    const changes = [];
    if (decision === 'conservar' && eligible) {
      if (profile.authUid !== uid || profile.active !== true) changes.push('fijar vínculo inverso y actividad en admins');
      if (mapping?.role !== 'admin' || mapping.active !== true || mapping.id !== profileId) changes.push('fijar vínculo explícito en portalProfiles');
    }
    if (decision === 'retirar' && belongs) {
      if (!conflicting) changes.push('retirar solo el permiso administrativo e invalidar su sesión');
      else changes.push('conservar el vínculo de otro rol; revisar la ficha administrativa separadamente');
    }
    results.push({codigo,uid,profileId,decision,eligible,conflicting,wouldHaveInbox,changes});
  }
  const pending = results.filter(row => row.decision === 'pendiente').length;
  const retained = results.filter(row => row.decision === 'conservar');
  const recoverableCandidates = retained.filter(row => row.wouldHaveInbox).length;
  const proposals = results.filter(row => row.changes.length).length;
  const report = { projectId, mode: 'preview', pending, recoverableCandidates, proposals,
    canProposeMigration: !pending && recoverableCandidates > 0 && retained.every(row => row.eligible),
    requiresActualLoginAndRecoveryVerification: true, entries: results };
  await writeFile(resolve(dir, 'OBJ-02-previsualizacion-' + new Date().toISOString().replace(/[:.]/g,'-') + '.json'),
    JSON.stringify(report, null, 2) + '\n', {flag:'wx',mode:0o600});
  const {entries,...summary} = report;
  console.log(JSON.stringify(summary));
} finally { await deleteApp(app); }
