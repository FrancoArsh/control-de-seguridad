import { randomUUID } from 'node:crypto';
import { channel } from 'node:diagnostics_channel';
import type { Database } from 'firebase-admin/database';

export class GuardOperationBusy extends Error {
  constructor() { super('GUARD_OPERATION_BUSY'); }
}
const queueByDb = new WeakMap<Database, Map<string, Promise<void>>>();
const events = channel('control-seguridad.lock');
const instance = randomUUID();
const active = new Set<Promise<unknown>>();
const WAIT_MS = 5000;
const HEARTBEAT_MS = 10_000;
const STALLED_MS = 60_000;
const notices = new Map<string, number>();
let draining = false;

function emit(event: string, path: string, detail: Record<string, unknown> = {}, alert = false) {
  const scope = path.startsWith('directoryLocks/') ? 'directory' : 'guard';
  const data = { component: 'operation-lock', event, scope, ...detail };
  events.publish(data);
  // Never log the guard/profile key or an untrusted error/request body.
  if (alert) console.warn(JSON.stringify(data));
  else if (process.env.LOCK_LIFECYCLE_LOGS === 'true') console.info(JSON.stringify(data));
}
function alertOnce(event: string, path: string, detail: Record<string, unknown>) {
  const now = Date.now(), tag = event + ':' + path;
  for (const [key, until] of notices) if (until <= now) notices.delete(key);
  if (notices.has(tag) || notices.size >= 1000) return;
  notices.set(tag, now + STALLED_MS);
  emit(event, path, detail, true);
}
function bounded<T>(task: Promise<T>, ms: number) {
  let timer: NodeJS.Timeout;
  return Promise.race([
    task.then(value => ({ ok: true as const, value })),
    new Promise<{ ok: false }>(accept => { timer = setTimeout(() => accept({ ok: false }), Math.max(0, ms)); })
  ]).finally(() => clearTimeout(timer!));
}

export function beginOperationDrain() { draining = true; }
export async function waitForOperationDrain(timeoutMs = 10000) {
  if (!active.size) return true;
  const result = await bounded(Promise.allSettled([...active]), timeoutMs);
  return result.ok && active.size === 0;
}
function track<T>(work: () => Promise<T>): Promise<T> {
  if (draining) return Promise.reject(new GuardOperationBusy());
  const task = Promise.resolve().then(work);
  active.add(task);
  void task.then(() => active.delete(task), () => active.delete(task));
  return task;
}

export function withGuardOperation<T>(db: Database, guardId: string, operation: string, work: () => Promise<T>): Promise<T> {
  if (!guardId || /[.#$\[\]/\u0000-\u001f\u007f]/.test(guardId)) return Promise.reject(new Error('Invalid guard identifier'));
  const path = 'guardOperationLocks/' + guardId;
  return track(async () => {
    const deadline = Date.now() + WAIT_MS;
    let queue = queueByDb.get(db);
    if (!queue) { queue = new Map(); queueByDb.set(db, queue); }
    const previous = queue.get(guardId) || Promise.resolve();
    let release!: () => void;
    const gate = new Promise<void>(resolve => { release = resolve; });
    const tail = previous.then(() => gate);
    queue.set(guardId, tail);
    try {
      if (!(await bounded(previous, deadline - Date.now())).ok || draining) throw new GuardOperationBusy();
      return await withRemoteLock(db, path, operation, deadline, work);
    } finally {
      release();
      void tail.then(() => { if (queue!.get(guardId) === tail) queue!.delete(guardId); });
    }
  });
}

export function withDirectoryOperation<T>(db: Database, work: () => Promise<T>) {
  return track(() => withRemoteLock(db, 'directoryLocks/profiles', 'profile-write', Date.now() + WAIT_MS, work));
}

async function withRemoteLock<T>(db: Database, path: string, operation: string, deadline: number, work: () => Promise<T>): Promise<T> {
  const ref = db.ref(path);
  const owner = randomUUID(), version = randomUUID(), startedAt = Date.now();
  const owns = (value: any) => value?.owner === owner && value?.version === version;
  const label = /^[a-z0-9-]{1,48}$/.test(operation) ? operation : 'other';
  const listener = () => {};
  ref.on('value', listener, () => {});
  let acquired = false, abandoned = false, renewing = false, finishing = false;
  let heartbeat: NodeJS.Timeout | undefined;
  const releaseOwned = async () => {
    // The cache can start empty: still run CAS without ever removing a newer owner.
    const result = await ref.transaction(value => value === null || owns(value) ? null : undefined, undefined, false);
    emit(result.committed ? 'released' : 'release_owner_changed', path, { operation: label, version });
  };
  try {
    const acquisition = (async () => {
      while (!abandoned && !draining && Date.now() < deadline) {
        const snapshot = await ref.get();
        if (abandoned || draining || Date.now() >= deadline) return false;
        const current = snapshot.val();
        if (current) {
          const last = Number(current.heartbeatAt || current.startedAt);
          if (Number.isFinite(last) && last > 0 && Date.now() - last > STALLED_MS) {
            alertOnce('stalled_heartbeat', path, { ageMs: Date.now() - last });
          }
        } else {
          const result = await ref.transaction(value => value ? undefined : {
            owner, version, instance, operation: label, startedAt, heartbeatAt: Date.now()
          }, undefined, false);
          if (result.committed) {
            if (abandoned || draining || Date.now() >= deadline) {
              await releaseOwned();
              return false;
            }
            return true;
          }
        }
        await new Promise(resolve => setTimeout(resolve, 50));
      }
      return false;
    })();
    const result = await bounded(acquisition, deadline - Date.now()).catch(() => {
      alertOnce('acquisition_unavailable', path, { operation: label });
      return {ok:false as const};
    });
    if (!result.ok || !result.value) {
      abandoned = true;
      emit('wait_expired', path, { operation: label });
      throw new GuardOperationBusy();
    }
    acquired = true;
    if (draining) throw new GuardOperationBusy();
    emit('acquired', path, { operation: label, version });
    heartbeat = setInterval(() => {
      if (renewing || finishing) return;
      renewing = true;
      void ref.transaction(value => owns(value) ? { ...value, heartbeatAt: Date.now() } : undefined, undefined, false)
        .then(result => {
          if (!result.committed && !finishing) alertOnce('renewal_owner_changed', path, { operation: label, version });
        }, () => alertOnce('renewal_unavailable', path, { operation: label, version }))
        .finally(() => { renewing = false; });
    }, HEARTBEAT_MS);
    heartbeat.unref();
    return await work();
  } finally {
    abandoned = finishing = true;
    clearInterval(heartbeat);
    if (acquired) {
      try {
        if (!(await bounded(releaseOwned(), 2000)).ok) alertOnce('release_unconfirmed', path, { operation: label, version });
      } catch { alertOnce('release_unconfirmed', path, { operation: label, version }); }
    }
    ref.off('value', listener);
  }
}
