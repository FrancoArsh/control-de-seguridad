import { auditRecord } from './security-audit';
import { accessIdentity, collections, normalizeRut, rutVariants, type AccountRole } from './registry';
import type { Database } from 'firebase-admin/database';
import { withGuardOperation } from './guard-operation';
import { ACCESS_COOLDOWN_MS, publishAccessAt, recoverAccessAt, retryAccessTransaction, readAccessContention, AccessPublicationPending, lastEntryAt, validDatabaseKey, auditIdentityRejection } from './access-transaction';

export type ManualAccessCommand = {
  actor: Readonly<{ uid: string; guardId: string; shiftId: string }>;
  userId: string;
  visitor?: { name: string; rut: string };
  type: 'entry' | 'auto';
  sessionId: string;
  eventId: string;
  reason: string;
  audit: Record<string, any>;
};

export type ManualAccessResult =
  | { ok: false; reason: string }
  | { ok: true; accessType: 'entry'; previousInside: boolean; newInside: boolean; name: string | null; tipoUsuario: string | null };

async function affiliation(db: Database, rut: string) {
  const groups = [['member', 'Estudiante'], ['guard', 'Guardia'], ['admin', 'Administrador']] as const;
  const results = await Promise.all(groups.flatMap(([role, fallback]) => rutVariants(rut).map(async value => {
    const collection = collections[role];
    const snap = await db.ref(collection).orderByChild('rut').equalTo(value).limitToFirst(2).get();
    const profiles: { key: string; id: string; role: AccountRole; authUid?: string; active: boolean; label: string }[] = [];
    snap.forEach(child => {
      const profile = child.val();
      const kind = String(profile.tipoUsuario || profile.role || '').trim().toLowerCase();
      const label = collection === 'students' && /^(teacher|docente|profesor)$/.test(kind) ? 'Docente' : fallback;
      profiles.push({ key: collection + '/' + child.key, id: child.key!, role, authUid: profile.authUid, active: profile.active !== false, label });
    });
    return profiles;
  })));
  const matches = [...new Map(results.flat().map(row => [row.key, row])).values()];
  const match = matches.length === 1 ? matches[0] : null;
  return { ambiguous: matches.length > 1, match,
    disabled: match?.active === false,
    status: match?.active ? 'matched' : 'unmatched',
    label: match?.active ? 'En padrón · ' + match.label : 'Sin coincidencia en el padrón' };
}

export async function commitManualAccess(db: Database, command: ManualAccessCommand): Promise<ManualAccessResult> {
  const { uid, guardId, shiftId } = command.actor;
  if (!validDatabaseKey(uid) || !validDatabaseKey(guardId) || !validDatabaseKey(shiftId)) {
    return { ok: false, reason: 'GUARD_IDENTITY_REVIEW' };
  }
  return withGuardOperation(db, guardId, 'manual-access', async () => {
    const normalized = command.visitor ? normalizeRut(command.visitor.rut) : null;
    if (command.visitor && !normalized) return { ok: false, reason: 'invalid rut' };
    const [guardSnapshot, shiftSnapshot] = await Promise.all([
      db.ref('guards/' + guardId).get(), db.ref('guardShifts/' + shiftId).get()
    ]);
    const guard = guardSnapshot.val(), shift = shiftSnapshot.val();
    if (!guard || guard.active === false) return { ok: false, reason: 'guard disabled' };
    if (!shift || shift.guardId !== guardId || shift.active === false || shift.endTimestamp) {
      return { ok: false, reason: 'GUARD_NOT_ON_SHIFT' };
    }
    const rejectIdentity = async (reason: 'SELF_VALIDATION' | 'GUARD_IDENTITY_REVIEW') => {
      await auditIdentityRejection(db, { eventId: command.eventId, uid, guardId, shiftId, mode: 'manual', reason });
      return { ok: false as const, reason };
    };
    const guardRut = normalizeRut(guard.rut);
    const knownIdentifiers = new Set([uid, guardId]);
    if ((normalized && guardRut === normalized) || (!command.visitor && knownIdentifiers.has(command.userId))) {
      return rejectIdentity('SELF_VALIDATION');
    }
    const linked = guard.authUid ? guard.authUid === uid : guardId === uid ||
      await db.ref('portalProfiles/' + uid).get().then(s => {
        const link = s.val(); return link?.role === 'guard' && link.id === guardId && link.active !== false;
      });
    if (!linked || !guardRut) return rejectIdentity('GUARD_IDENTITY_REVIEW');
    const membership = normalized ? await affiliation(db, normalized) : null;
    if (membership?.ambiguous) return { ok: false as const, reason: 'ambiguous registry' };
    if (membership?.match && (knownIdentifiers.has(membership.match.authUid || '') ||
        membership.match.role === 'guard' && membership.match.id === guardId)) {
      return rejectIdentity('SELF_VALIDATION');
    }
    if (membership?.disabled) return { ok: false as const, reason: 'user disabled' };
    let identity: ReturnType<typeof accessIdentity>;
    if (membership?.match) identity = accessIdentity(membership.match.role, membership.match.id);
    else if (normalized) identity = accessIdentity('visitor', normalized);
    else {
      const candidates = (['member', 'guard', 'admin'] as const).map(role => accessIdentity(role, command.userId));
      const exists = await Promise.all(candidates.map(async candidate => (await db.ref(candidate.profilePath!).get()).exists()));
      const matches = candidates.filter((_, i) => exists[i]);
      if (matches.length > 1) return { ok: false, reason: 'ambiguous registry' };
      if (!matches.length) return { ok: false, reason: 'user not found' };
      identity = matches[0];
    }
    const ref = db.ref(identity.statePath);
    const listener = () => {};
    let decision: ManualAccessResult = { ok: false, reason: 'access state conflict' };
    ref.on('value', listener, () => {});
    try {
      for (let attempt = 0; attempt < 3; attempt++) {
        const [stateSnapshot, profile] = await Promise.all([
          ref.get(), identity.profilePath ? db.ref(identity.profilePath).get() : null
        ]);
        const subject = profile?.val();
        if (subject && (knownIdentifiers.has(subject.authUid || '') || normalizeRut(subject.rut) === guardRut)) {
          return rejectIdentity('SELF_VALIDATION');
        }
        const pending = stateSnapshot.child('_pendingAccess').val();
        if (pending) await recoverAccessAt(db, identity, pending);
        const result = await retryAccessTransaction(ref, () => ref.transaction(current => {
          const state = current || {};
          const person = command.visitor ? { name: command.visitor.name } : subject;
          const reject = (reason: string) => { decision = { ok: false, reason }; return; };
          if (state._pendingAccess) return reject('access pending');
          if (!person) return reject('user not found');
          if (membership?.match && (!subject || normalizeRut(subject.rut) !== normalized)) {
            return reject('registry changed');
          }
          if (subject?.active === false) return reject('user disabled');
          if (person.active === false || state.accessDisabled === true) return reject('user disabled');
          const previousInside = state.inside === true;
          if (command.type !== 'entry' && command.type !== 'auto') return reject('entry only');
          const now = Date.now();
          if (now - lastEntryAt(state, subject) < ACCESS_COOLDOWN_MS) return reject('cooldown active');
          const accessType = 'entry';
          const newInside = true;
          const event = {
            ...command.audit, validatedById: uid, validatedByRole: 'guard', guardId, shiftId,
            id: command.userId,
            ...(command.visitor ? { rut: normalized } : identity.staffRole ? { subjectRole: identity.staffRole } : { studentUid: command.userId }),
            name: person.name || null,
            sede: person.sede || person.campus || null,
            ...(membership ? { registryStatus: membership.status } : {}),
            tipoUsuario: membership?.label || person.tipoUsuario || person.role || null,
            authorized: true,
            reason: command.reason,
            sessionId: command.sessionId,
            accessType,
            previousInside,
            newInside,
            validationMode: 'manual',
            qrVersion: null,
            timestamp: now
          };
          decision = { ok: true, accessType, previousInside, newInside, name: person.name || null, tipoUsuario: event.tipoUsuario };
          return {
            ...state,
            // Presence is shared. The manual timestamp neither consumes nor implies use of a QR.
            inside: newInside, lastAccessType: accessType, lastManualTimestamp: now, sessionId: command.sessionId,
            ...(!command.visitor || !membership?.match ? { lastTimestamp: now } : {}),
            _pendingAccess: {
              kind: 'manual', status: 'pending', eventId: command.eventId, event:auditRecord(command.eventId,{...event,outcome:'authorized',publication:'pending',accessPoint:process.env.ACCESS_POINT_LABEL||null}),
              adminAudit: { actorId: uid, actorName: command.audit.validatedByName || null,
                action: 'guard.manual_exception', entityType: 'access', entityId: command.userId,
                metadata: { reason: command.reason, accessType, shiftId },
                timestamp: event.timestamp, ip: command.audit.validatorIp || null },
              attendance: { type: accessType, timestamp: event.timestamp, qrVersion: null, validationMode: 'manual', previousInside, newInside }
            }
          };
        }, undefined, false)).catch(async cause => {
          const { snapshot, reason } = await readAccessContention(ref, cause, subject, ACCESS_COOLDOWN_MS);
          decision = { ok: false, reason };
          return { committed: false, snapshot };
        });
        if (!result.committed) {
          if (!decision.ok && decision.reason === 'access pending') continue;
          return decision.ok ? { ok: false, reason: 'access state conflict' } : decision;
        }
        try { await publishAccessAt(db, identity, result.snapshot.val()._pendingAccess); }
        catch { throw new AccessPublicationPending(command.eventId); }
        return decision;
      }
      return { ok: false, reason: 'access pending' };
    } finally { ref.off('value', listener); }
  });
}
