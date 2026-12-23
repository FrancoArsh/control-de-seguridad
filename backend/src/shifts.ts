import type { Database } from 'firebase-admin/database';
import { withGuardOperation } from './guard-operation';

function validKey(value: unknown): value is string {
  return typeof value === 'string' && value.length > 0 && Buffer.byteLength(value, 'utf8') <= 768 &&
    !/[.#$\[\]/\u0000-\u001f\u007f]/.test(value);
}
function openFor(shift: any, guardId: string) {
  return shift && shift.guardId === guardId && shift.active !== false && !shift.endTimestamp;
}

// Only the database key identifies a shift, including migrated rows with stale IDs.
export async function activeShiftForGuard(db: Database, guardId: string) {
  if (!validKey(guardId)) return null;
  const key = (await db.ref('activeGuardShifts/'+guardId).get()).val();
  if (validKey(key)) {
    const shift = (await db.ref('guardShifts/'+key).get()).val();
    if (openFor(shift,guardId)) return { ...shift, id:key };
  }
  // Existing data and closed/missing pointer targets still use the indexed
  // fallback. Reads never repair the pointer (they may race a new shift).
  const snapshot = await db.ref('guardShifts').orderByChild('guardId').equalTo(guardId).get();
  let latest: { id: string; startTimestamp: number } | null = null;
  for (const [id, shift] of Object.entries(snapshot.val() || {}) as [string, any][]) {
    if (!openFor(shift,guardId)) continue;
    if (!latest || Number(shift.startTimestamp || 0) > Number(latest.startTimestamp || 0)) latest = { ...shift, id };
  }
  return latest;
}

export async function endShift(db: Database, guardId: string, shiftId: string, actor: string, notes?: string) {
  return withGuardOperation(db, guardId, 'end-shift', async () => {
    const ended = await endShiftLocked(db, guardId, shiftId, actor, notes);
    if (ended) {
      // The authoritative closing transaction already succeeded. A stale
      // pointer is harmless and is replaced on the next shift start.
      try {
        const pointer = db.ref('activeGuardShifts/'+guardId);
        if ((await pointer.get()).val() === shiftId) {
          await pointer.transaction(current => current === shiftId ? null : undefined, undefined, false);
        }
      } catch { /* fallback always rechecks authoritative state */ }
    }
    return ended;
  });
}

async function endShiftLocked(db: Database, guardId: string, shiftId: string, actor: string, notes?: string) {
  if (!shiftId || /[.#$\[\]/\u0000-\u001f\u007f]/.test(shiftId)) throw new Error('Invalid shift identifier');
  const ref = db.ref(`guardShifts/${shiftId}`);
  // Warm the transaction cache so a missing initial local snapshot is not mistaken for a missing shift.
  const listener = () => {};
  ref.on('value', listener, () => {});
  try {
    await ref.get();
    const result = await ref.transaction(current => {
      if (!current || current.guardId !== guardId || current.active === false || current.endTimestamp) return;
      return { ...current, endTimestamp: Date.now(), active: false, endedBy: actor,
        notes: (notes === undefined ? String(current.notes || '') : notes).slice(0, 500) || null };
    }, undefined, false);
    return result.committed ? { ...result.snapshot.val(), id: shiftId } : null;
  } finally { ref.off('value', listener); }
}

export class GuardSessionEnded extends Error {}
export async function startShift(db: Database, guardId: string, actor: string, notes: string, authorize?: () => Promise<boolean>) {
  return withGuardOperation(db, guardId, 'start-shift', async () => {
    if (authorize && !await authorize()) throw new GuardSessionEnded();
    const guard = (await db.ref(`guards/${guardId}`).get()).val();
    if (!guard || guard.active === false) throw new Error('Guard disabled');
    return startShiftLocked(db, guardId, actor, notes);
  });
}

async function startShiftLocked(db: Database, guardId: string, actor: string, notes: string) {
  // startShift already holds the distributed guard lock. No need to read or
  // rewrite the entire institution's shifts to enforce one open shift per guard.
  if (await activeShiftForGuard(db, guardId)) return null;
  const ref = db.ref('guardShifts').push();
  const shift = { guardId, createdBy: actor, startTimestamp: Date.now(), active: true, notes: notes.slice(0, 500) };
  await db.ref().update({ [`guardShifts/${ref.key}`]: shift, [`activeGuardShifts/${guardId}`]: ref.key });
  return { id: ref.key!, ...shift };
}
