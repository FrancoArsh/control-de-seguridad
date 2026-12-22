import { auditRecord } from './security-audit';
import { accessIdentity } from './registry';
import type { Database, Reference } from 'firebase-admin/database';
import { withGuardOperation } from './guard-operation';

type Root = Record<string, any>;

export const ACCESS_COOLDOWN_MS = 15_000;

// Firebase can abort a CAS after repeated revisions. Re-read and retry only that explicit abort.
export async function retryAccessTransaction<T>(ref: Reference, work: () => Promise<T>): Promise<T> {
  for (let i = 0; ; i++) {
    try { return await work(); }
    catch (e) {
      if (!(e instanceof Error) || e.message !== 'maxretry') throw e;
      if (i >= 2) throw Object.assign(new Error('maxretry'), { cause: e });
      await new Promise(resolve => setTimeout(resolve, 20 * (i + 1)));
      await ref.get();
    }
  }
}

// An explicit SDK maxretry means the CAS did not commit. Recover the business
// rejection from the latest visible state; never infer an authorization.
export async function readAccessContention(ref: Reference, cause: unknown, subject: Root | undefined,
    cooldownMs: number, nonce?: string) {
  if (!(cause instanceof Error) || cause.message !== 'maxretry') throw cause;
  const snapshot = await ref.get();
  const state = snapshot.val() || {};
  const reason = nonce && state._usedQrNonces?.[nonce] ? 'qr already used'
    : state._pendingAccess ? 'access pending'
    : state.accessDisabled === true || subject?.active === false ? 'user disabled'
    : Date.now() - lastEntryAt(state, subject) < cooldownMs ? 'cooldown active'
    : 'access state conflict';
  return { snapshot, reason };
}

export function lastEntryAt(state: Root, student?: Root): number {
  return Math.max(0, ...[state.lastTimestamp, state.lastManualTimestamp, student?.lastAccessTimestamp].map(Number).filter(Number.isFinite));
}

export function validDatabaseKey(value: unknown): value is string {
  return typeof value === 'string' && value.length > 0 && Buffer.byteLength(value, 'utf8') <= 768 &&
    !/[.#$\[\]/\u0000-\u001f\u007f]/.test(value);
}
export const SELF_VALIDATION_MESSAGE = 'Otro guardia en turno debe autorizar tu ingreso.';
export const GUARD_IDENTITY_REVIEW_MESSAGE = 'La identidad del guardia requiere revisión. Pide a otro guardia en turno que gestione el ingreso y contacta a supervisión.';

export async function auditIdentityRejection(db: Database, data: {
  eventId: string; uid: string; guardId: string; shiftId: string;
  mode: 'manual' | 'qr'; reason: 'SELF_VALIDATION' | 'GUARD_IDENTITY_REVIEW';
}) {
  await db.ref('adminAuditLog/' + data.eventId).set({
    actorId: data.uid, entityId: data.guardId, entityType: 'guard',
    action: 'guard.access.denied', authorized: false, timestamp: Date.now(),
    metadata: { reason: data.reason, validationMode: data.mode, shiftId: data.shiftId }
  });
}
export type StaffCredentialRole = 'guard' | 'admin';

export function credentialStatePath(id: string, role?: StaffCredentialRole) {
  return accessIdentity(role ?? 'member', id).statePath;
}

export type AccessCommand = {
  subjectRole?: StaffCredentialRole;
  qrBinding?: {grant:string;kind:'personal'|'replacement'};
  userId: string;
  type: 'entry' | 'auto';
  sessionId: string;
  eventId: string;
  cooldownMs: number;
  nonce: string;
  issuedAt: number;
  expiresAt: number;
  audit: Record<string, any>;
};
export type AccessResult = { ok: false; reason: string } | {
  ok: true; accessType: 'entry'; previousInside: boolean; newInside: boolean; name: string | null;
};

// A pure reducer validates the supplied authorization snapshot and current presence.
export function applyDynamicAccess(current: Root, command: AccessCommand, now: number):
  { result: AccessResult; value?: Root } {
  const reject = (reason: string) => ({ result: { ok: false as const, reason } });
  if (now >= command.expiresAt) return reject('qr expired');
  if (current.dynamicQrNonces?.[command.nonce]) return reject('qr already used');
  const student = current.students?.[command.userId];
  if (!student) return reject('user not found');
  if (student.active === false) return reject('user disabled');
  const guardId = command.audit.guardId;
  if (guardId) {
    if (command.subjectRole === 'guard' && guardId === command.userId) return reject('SELF_VALIDATION');
    const guard = current.guards?.[guardId];
    const shift = current.guardShifts?.[command.audit.shiftId];
    if (!guard || guard.active === false) return reject('guard disabled');
    if (!shift || shift.guardId !== guardId || shift.active === false || shift.endTimestamp) {
      return reject('GUARD_NOT_ON_SHIFT');
    }
  }
  const state = current.accessState?.[command.userId] || {};
  if (state.accessDisabled === true) return reject('user disabled');
  if (command.qrBinding && (command.qrBinding.kind==='personal'?state.qrGrant:state.qrReplacement)?.grant!==command.qrBinding.grant) return reject('QR_REVOKED');
  if (now - lastEntryAt(state, student) < command.cooldownMs) {
    return reject('cooldown active');
  }
  const previousInside = state.inside === true;
  if (command.type !== 'entry' && command.type !== 'auto') return reject('entry only');
  const accessType = 'entry';
  const newInside = true;
  const event = {
    ...command.audit, id: command.userId,
    ...(command.subjectRole ? { subjectRole: command.subjectRole } : { studentUid: command.userId }),
    name: student.name || null,
    sede: student.sede || student.campus || null, tipoUsuario: student.tipoUsuario || (command.subjectRole === 'guard' ? 'guardia' : command.subjectRole === 'admin' ? 'administrador' : student.role) || null,
    authorized: true, reason: 'ok', sessionId: command.sessionId, accessType,
    previousInside, newInside, validationMode: 'dynamic', qrVersion: 2, timestamp: now
  };
  const value = {
    ...current,
    dynamicQrNonces: { ...current.dynamicQrNonces, [command.nonce]: {
      userId: command.userId, issuedAt: command.issuedAt, expiresAt: command.expiresAt, usedAt: now
    } },
    students: { ...current.students, [command.userId]: { ...student, lastAccessTimestamp: now, lastAccessType: accessType } },
    accessState: { ...current.accessState, [command.userId]: { ...state, inside: newInside, lastAccessType: accessType, lastTimestamp: now, sessionId: command.sessionId } },
    accessHistory: { ...current.accessHistory, [command.eventId]: event },
    attendance: { ...current.attendance, [command.sessionId]: {
      ...current.attendance?.[command.sessionId], [command.userId]: {
        ...current.attendance?.[command.sessionId]?.[command.userId], [command.eventId]: {
          type: accessType, timestamp: now, qrVersion: 2, validationMode: 'dynamic', previousInside, newInside
        }
      }
    } }
  };
  return { value, result: { ok: true, accessType, previousInside, newInside, name: student.name || null } };
}

export async function commitDynamicAccess(db: Database, command: AccessCommand): Promise<AccessResult> {
  const run = async () => {
    const result = await commitPersonAccess(db, command);
    if (!result.ok && result.reason === 'SELF_VALIDATION' && command.audit.guardId) {
      await auditIdentityRejection(db, { eventId: command.eventId, uid: command.audit.validatedById || command.audit.guardId,
        guardId: command.audit.guardId, shiftId: command.audit.shiftId, mode: 'qr', reason: 'SELF_VALIDATION' });
    }
    return result;
  };
  return command.audit.guardId ? withGuardOperation(db, command.audit.guardId, 'validate', run) : run();
}

async function commitPersonAccess(db: Database, command: AccessCommand): Promise<AccessResult> {
  const identity = accessIdentity(command.subjectRole ?? 'member', command.userId);
  const ref = db.ref(identity.statePath);
  const keepCached = () => {};
  let decision: AccessResult = { ok: false, reason: 'access state conflict' };
  ref.on('value', keepCached, () => {});
  try {
    for (let attempt = 0; attempt < 3; attempt++) {
      const guardId = command.audit.guardId, shiftId = command.audit.shiftId;
      const [stateSnapshot, student, guard, shift, legacyNonce] = await Promise.all([
        ref.get(),
        db.ref(identity.profilePath!).get(),
        guardId ? db.ref(`guards/${guardId}`).get() : Promise.resolve(null),
        guardId && shiftId ? db.ref(`guardShifts/${shiftId}`).get() : Promise.resolve(null),
        db.ref(`dynamicQrNonces/${command.nonce}`).get()
      ]);
      // Do not flush an older event or change a nonce because someone scanned their own QR.
      if (guardId && command.subjectRole === 'guard' && (guardId === command.userId ||
          (student.val()?.authUid && student.val().authUid === command.audit.validatedById))) {
        const g = guard?.val(), currentShift = shift?.val();
        if (!g || g.active === false) return { ok: false, reason: 'guard disabled' };
        if (!currentShift || currentShift.guardId !== guardId || currentShift.active === false || currentShift.endTimestamp) {
          return { ok: false, reason: 'GUARD_NOT_ON_SHIFT' };
        }
        return { ok: false, reason: 'SELF_VALIDATION' };
      }
      const pending = stateSnapshot.child('_pendingAccess').val();
      if (pending) await recoverAccessAt(db, identity, pending);
      // Guard lifecycle changes share the outer guard lock. Member revocation
      // shares this person's transaction through accessDisabled.
      const result = await retryAccessTransaction(ref, () => ref.transaction(current => {
        const state = current || {};
        if (state._usedQrNonces?.[command.nonce]) { decision = { ok: false, reason: 'qr already used' }; return; }
        if (state._pendingAccess) { decision = { ok: false, reason: 'access pending' }; return; }
        const now = Date.now();
        const nonces: Record<string, any> = Object.fromEntries(Object.entries(state._usedQrNonces || {})
          .filter(([, value]: [string, any]) => Number(value?.expiresAt) > now));
        if (legacyNonce.exists()) nonces[command.nonce] = legacyNonce.val();
        const next = applyDynamicAccess({
          students: { [command.userId]: student.val() }, accessState: { [command.userId]: state },
          guards: guardId ? { [guardId]: guard?.val() } : {},
          guardShifts: shiftId ? { [shiftId]: shift?.val() } : {}, dynamicQrNonces: nonces
        }, command, now);
        decision = next.result;
        if (!next.value) return;
        const nonce = next.value.dynamicQrNonces[command.nonce];
        return { ...next.value.accessState[command.userId], _usedQrNonces: { ...nonces, [command.nonce]: nonce },
          _pendingAccess: { status: 'pending', eventId: command.eventId, event: next.value.accessHistory[command.eventId],
            nonceKey: command.nonce, nonce, attendance: next.value.attendance[command.sessionId][command.userId][command.eventId] } };
      }, undefined, false)).catch(async cause => {
        const { snapshot, reason } = await readAccessContention(ref, cause, student.val(), command.cooldownMs, command.nonce);
        decision = { ok: false, reason };
        return { committed: false, snapshot };
      });
      if (result.committed) {
        try { await publishAccessAt(db, identity, result.snapshot.val()._pendingAccess); }
        catch { throw new AccessPublicationPending(command.eventId); }
        return decision;
      }
      if (decision.ok) return { ok: false, reason: 'access state conflict' };
      if (decision.reason !== 'access pending') return decision;
    }
    return { ok: false, reason: 'access pending' };
  } finally {
    ref.off('value', keepCached);
  }
}

export class AccessPublicationPending extends Error {
  constructor(public readonly eventId: string) { super('Access committed; audit publication pending'); }
}


type AccessLocation = Pick<ReturnType<typeof accessIdentity>, 'id' | 'staffRole' | 'statePath'>;

export class AccessAuditBlocked extends Error {
  constructor() { super('An earlier access is waiting for audit publication'); }
}

export async function recoverAccessAt(db: Database, identity: AccessLocation, pending: any) {
  try { await publishAccessAt(db, identity, pending); }
  catch { throw new AccessAuditBlocked(); }
}

// The durable outbox is committed with presence and replay protection. Publication
// writes only immutable event paths, so delayed retries cannot overwrite newer presence.
export async function flushPendingAccess(db: Database, userId: string, captured?: any, role?: StaffCredentialRole) {
  // Recover stored visitor keys without hashing the stored ID a second time.
  const identity = !role && /^manual-[a-f0-9]{64}$/.test(userId)
    ? { statePath: 'accessState/' + userId, id: userId, staffRole: undefined }
    : accessIdentity(role ?? 'member', userId);
  return publishAccessAt(db, identity, captured);
}

export async function publishAccessAt(db: Database, identity: AccessLocation, captured?: any) {
  const { id: userId, staffRole: role } = identity;
  const ref = db.ref(identity.statePath);
  const pending = captured || (await ref.child('_pendingAccess').get()).val();
  if (!pending) return;
  const event = auditRecord(pending.eventId,{...pending.event,outcome:pending.event.authorized?'authorized':'denied',publication:'published',accessPoint:pending.event.accessPoint||process.env.ACCESS_POINT_LABEL||null});
  // Manual authorization preserves separate evidence and attendance regardless of role.
  const attendanceId = pending.kind === 'manual' && validDatabaseKey(event.id) ? event.id :
    role ? `staff:${role}:${userId}` : userId;
  const updates: Record<string, any> = {
    [`accessHistory/${pending.eventId}`]: event,
    [`attendance/${event.sessionId}/${attendanceId}/${pending.eventId}`]: pending.attendance
  };
  if (pending.nonceKey && pending.nonce) updates[`dynamicQrNonces/${pending.nonceKey}`] = pending.nonce;
  if (pending.adminAudit) updates[`adminAuditLog/${pending.eventId}`] = auditRecord(pending.eventId,pending.adminAudit);
  await db.ref().update(updates);
  // A concurrent worker may already have acknowledged this event or queued a different one.
  const pointer = ref.child('_pendingAccess');
  // A peer may finish while this publication is in flight. Do not submit a
  // redundant null-to-null transaction once its acknowledgement is visible.
  const stillPending = async () => (await pointer.get()).val()?.eventId === pending.eventId;
  if (!await stillPending()) return;
  try {
    const acknowledgement = await retryAccessTransaction(pointer, () => pointer.transaction(current =>
      current === null || current.eventId === pending.eventId ? null : undefined, undefined, false));
    if (acknowledgement.committed) return;
  } catch (cause) {
    // Re-check contention only, never assume that an unknown failure was safe.
    if (!(cause instanceof Error) || cause.message !== 'maxretry' || await stillPending()) throw cause;
    return;
  }
  if (await stillPending()) throw new Error('Access audit pointer was not acknowledged');
}

export async function recoverPendingAccess(db: Database) {
  const groups = [undefined, 'guard', 'admin'] as const;
  const counts = await Promise.all(groups.map(async role => {
    const location = role ? `staffAccessState/${role}` : 'accessState';
    const snapshot = await db.ref(location).orderByChild('_pendingAccess/status').equalTo('pending').limitToFirst(50).get();
    let failures = 0;
    for (const id of Object.keys(snapshot.val() || {})) {
      try { await flushPendingAccess(db, id, undefined, role); }
      catch { failures++; }
    }
    return { failures, recovered: snapshot.numChildren() };
  }));
  const failures = counts.reduce((sum, count) => sum + count.failures, 0);
  if (failures) throw new Error(`Eventos pendientes con error de publicación: ${failures}`);
  return counts.reduce((sum, count) => sum + count.recovered, 0);
}
