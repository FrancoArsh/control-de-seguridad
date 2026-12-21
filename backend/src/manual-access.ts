import { rutVariants } from './registry';
import type { Database } from 'firebase-admin/database';
import { withGuardOperation } from './guard-operation';
import { ACCESS_COOLDOWN_MS, flushPendingAccess, AccessPublicationPending, lastEntryAt } from './access-transaction';

export type ManualAccessCommand = {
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
  const groups = [['students', 'Estudiante'], ['guards', 'Guardia'], ['admins', 'Administrador']];
  const results = await Promise.all(groups.flatMap(([collection, fallback]) => rutVariants(rut).map(async value => {
    const snap = await db.ref(collection).orderByChild('rut').equalTo(value).limitToFirst(3).get();
    const profiles: { active: boolean; label: string; memberId?: string }[] = [];
    snap.forEach(child => {
      const profile = child.val(), role = String(profile.role || '').toLowerCase();
      const type = ['teacher', 'docente', 'profesor'].includes(role) ? 'Docente' : fallback;
      profiles.push({ active: profile.active !== false, label: collection === 'students' ? String(profile.tipoUsuario || type) : fallback,
        ...(collection === 'students' ? { memberId: child.key! } : {}) });
    });
    return profiles;
  })));
  const matches = results.flat(), active = matches.filter(match => match.active);
  const roles = [...new Set(active.map(match => match.label))];
  const credentials = active.filter(match => match.memberId);
  return {
    // Never choose arbitrarily between active credentials or a truncated query.
    ambiguous: credentials.length > 1 || results.some(rows => rows.length === 3),
    memberId: credentials.length === 1 ? credentials[0].memberId : undefined,
    disabled: matches.length > 0 && roles.length === 0,
    status: roles.length ? 'matched' : 'unmatched',
    label: roles.length ? 'En padrón · ' + roles.join(' / ') : 'Sin coincidencia en el padrón'
  };
}

export async function commitManualAccess(db: Database, command: ManualAccessCommand): Promise<ManualAccessResult> {
  return withGuardOperation(db, command.audit.guardId, 'manual-access', async () => {
    const membership = command.visitor ? await affiliation(db, command.visitor.rut) : null;
    if (membership?.ambiguous) return { ok: false as const, reason: 'ambiguous registry' };
    if (membership?.disabled) return { ok: false as const, reason: 'user disabled' };
    const stateId = membership?.memberId ?? command.userId;
    const ref = db.ref(`accessState/${stateId}`);
    const listener = () => {};
    let decision: ManualAccessResult = { ok: false, reason: 'access state conflict' };
    ref.on('value', listener, () => {});
    try {
      for (let attempt = 0; attempt < 3; attempt++) {
        const [stateSnapshot, student, guard, shift] = await Promise.all([
          ref.get(),
          command.visitor && !membership?.memberId ? null : db.ref(`students/${stateId}`).get(),
          db.ref(`guards/${command.audit.guardId}`).get(),
          db.ref(`guardShifts/${command.audit.shiftId}`).get()
        ]);
        const pending = stateSnapshot.child('_pendingAccess').val();
        if (pending) await flushPendingAccess(db, stateId, pending);
        const result = await ref.transaction(current => {
          const state = current || {};
          const person = command.visitor ? { name: command.visitor.name } : student?.val();
          const guardValue = guard.val();
          const shiftValue = shift.val();
          const reject = (reason: string) => { decision = { ok: false, reason }; return; };
          if (state._pendingAccess) return reject('access pending');
          if (!person) return reject('user not found');
          const member = student?.val();
          if (membership?.memberId && (!member || !rutVariants(command.visitor!.rut).includes(member.rut))) {
            return reject('registry changed');
          }
          if (member?.active === false) return reject('user disabled');
          if (person.active === false || state.accessDisabled === true) return reject('user disabled');
          if (!guardValue || guardValue.active === false) return reject('guard disabled');
          if (!shiftValue || shiftValue.guardId !== command.audit.guardId || shiftValue.active === false || shiftValue.endTimestamp) {
            return reject('GUARD_NOT_ON_SHIFT');
          }
          const previousInside = state.inside === true;
          if (command.type !== 'entry' && command.type !== 'auto') return reject('entry only');
          const now = Date.now();
          if (now - lastEntryAt(state, member) < ACCESS_COOLDOWN_MS) return reject('cooldown active');
          const accessType = 'entry';
          const newInside = true;
          const event = {
            ...command.audit,
            id: command.userId,
            ...(command.visitor ? { rut: command.visitor.rut } : { studentUid: command.userId }),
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
            // The guard entered a RUT. It does not prove use of the member's QR.
            ...(membership?.memberId ? { lastManualTimestamp: now } : {
              inside: newInside, lastAccessType: accessType, lastTimestamp: now, sessionId: command.sessionId
            }),
            _pendingAccess: {
              kind: 'manual', status: 'pending', eventId: command.eventId, event,
              adminAudit: { actorId: command.audit.validatedById, actorName: command.audit.validatedByName || null,
                action: 'guard.manual_exception', entityType: 'access', entityId: command.userId,
                metadata: { reason: command.reason, accessType, shiftId: command.audit.shiftId },
                timestamp: event.timestamp, ip: command.audit.validatorIp || null },
              attendance: { type: accessType, timestamp: event.timestamp, qrVersion: null, validationMode: 'manual', previousInside, newInside }
            }
          };
        }, undefined, false);
        if (!result.committed) {
          if (!decision.ok && decision.reason === 'access pending') continue;
          return decision.ok ? { ok: false, reason: 'access state conflict' } : decision;
        }
        try { await flushPendingAccess(db, stateId, result.snapshot.val()._pendingAccess); }
        catch { throw new AccessPublicationPending(command.eventId); }
        return decision;
      }
      return { ok: false, reason: 'access pending' };
    } finally { ref.off('value', listener); }
  });
}
