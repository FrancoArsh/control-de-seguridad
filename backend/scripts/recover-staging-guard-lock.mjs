
import { deleteApp } from 'firebase-admin/app';
import { argsFor, createDatabaseClient } from './firebase-runtime.mjs';
import { sha } from './backup-model.mjs';

const args = argsFor(['project','guard','directory','apply','plan','owner','version','writers-stopped','incident']);
const id = args.get('guard'), directory = args.get('directory') === 'true', apply = args.get('apply') === 'true';
if (Boolean(id) === directory || id && !/^[A-Za-z0-9_-]{1,128}$/.test(id) || args.has('directory') && !directory || args.has('apply') && !apply) {
  throw Error('Indique --guard=ID o --directory=true, no ambos.');
}
const path = directory ? 'directoryLocks/profiles' : 'guardOperationLocks/' + id;
const project = args.get('project'), incident = args.get('incident');
if (apply && (args.get('writers-stopped') !== 'true' || !/^[A-Za-z0-9_-]{4,80}$/.test(incident || '') ||
    !/^[a-f0-9]{64}$/.test(args.get('plan') || '') || !args.get('owner') || !args.get('version'))) {
  throw Error('Aplicar requiere escritores detenidos, huella, dueño, versión y referencia de incidente.');
}
const { app, db, projectId, emulator } = createDatabaseClient('lock-recovery',
  { expectedProject: project, explicit: true, write: apply, isolatedWrite: apply });
try {
  const ref = db.ref(path), lock = (await ref.get()).val();
  const heartbeat = Number(lock?.heartbeatAt || lock?.startedAt || 0);
  const age = heartbeat > 0 ? Math.max(0, Date.now() - heartbeat) : null;
  // Bind the complete observed lock, including last heartbeat, to a specific target and namespace.
  const plan = sha({ projectId, databaseURL: app.options.databaseURL, path, lock });
  const version = lock?.version || 'legacy';
  if (!apply) {
    console.log(JSON.stringify({ project: projectId, mode: 'preview', scope: directory ? 'directory' : 'guard',
      occupied: !!lock, owner: lock?.owner || null, version: lock ? version : null, ageMs: age,
      plan, applySupported: emulator, changed: false }));
  } else {
    if (!emulator || !lock || lock.owner !== args.get('owner') || version !== args.get('version') ||
        plan !== args.get('plan') || age === null || age < 60_000) {
      throw Error('La vista previa cambió, el bloqueo es reciente o el destino no es un emulador.');
    }
    const audit = db.ref('adminAuditLog').push().key, now = Date.now();
    const group = directory ? 'directoryLocks' : 'guardOperationLocks';
    const slot = directory ? 'profiles' : id;
    // This full-root CAS is for a maintenance-isolated emulator only: exact lock + audit write are atomic.
    const root = db.ref(), listener = () => {};
    root.on('value', listener, () => {});
    try {
      await root.get();
      const result = await root.transaction(current => {
        if (!current || sha(current[group]?.[slot] ?? null) !== sha(lock)) return;
        const next = { ...current, [group]: { ...current[group] }, adminAuditLog: { ...current.adminAuditLog,
          [audit]: { action: 'operation.lock.recovered', scope: directory ? 'directory' : 'guard', incident,
            owner: lock.owner, version, timestamp: now, writersStoppedConfirmed: true } } };
        delete next[group][slot];
        return next;
      }, undefined, false);
      if (!result.committed) throw Error('El bloqueo cambió; no se liberó.');
      if ((await ref.get()).exists()) throw Error('Verificación posterior inesperada; mantener la infraestructura aislada.');
      console.log(JSON.stringify({ project: projectId, mode: 'apply', released: true, audit }));
    } finally { root.off('value', listener); }
  }
} finally { await deleteApp(app); }
