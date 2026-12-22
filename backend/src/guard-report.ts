import type { Database } from 'firebase-admin/database';
import { summarizeGuards } from './guard-summary';
import { HistoryInputError, parseHistoryQuery } from './history';

function eventForShift(event: any, guardId: string, authUid: string | undefined, shift: any, now: number) {
  if (!event || typeof event !== 'object' || !shift.id || !Number.isFinite(Number(shift.startTimestamp))) return false;
  const ownerMatches = event.guardId ? event.guardId === guardId : Boolean(authUid && event.validatedById === authUid);
  if (!ownerMatches) return false;
  if (event.shiftId) return event.shiftId === shift.id;
  const timestamp = Number(event.timestamp);
  const start = Number(shift.startTimestamp), end = Number(shift.endTimestamp || now);
  return Number.isFinite(timestamp) && timestamp >= start && (shift.endTimestamp ? timestamp < end : timestamp <= end);
}

// Prefer explicit shift IDs; legacy events may only carry a guard and a timestamp.
export function eventsForShift(events: any[], guardId: string, authUid: string | undefined, shift: any, now: number) {
  return events.filter(event => eventForShift(event, guardId, authUid, shift, now));
}

type Counter = { shift: any; guard: any; start: number; end: number; scanned: number;
  approved: number; rejected: number; complete: boolean; truncated: boolean };
type Window = { start: number; end: number; counters: Counter[] };
const BATCH = 250, MAX_PER_SHIFT = 10_000;

function mergeWindows(counters: Counter[]): Window[] {
  const result: Window[] = [];
  for (const counter of counters.filter(c => !c.complete).sort((a,b) => a.start-b.start)) {
    const prev = result[result.length-1];
    if (prev && counter.start <= prev.end) {
      prev.end = Math.max(prev.end, counter.end);
      prev.counters.push(counter);
    } else {
      result.push({start:counter.start,end:counter.end,counters:[counter]});
    }
  }
  return result;
}

async function countWindow(db: Database, window: Window, now: number) {
  let cursor: {timestamp:number;key:string}|undefined;
  let scanned = 0;
  let exhausted = false;
  // Overlapping shifts use the same timestamp pages. The previous per-shift
  // limit remains, and a merged group may never read more than the old budget.
  const budget = MAX_PER_SHIFT * window.counters.length;
  while (scanned < budget) {
    let query = db.ref('accessHistory').orderByChild('timestamp').startAt(window.start);
    query = cursor ? query.endAt(cursor.timestamp,cursor.key) : query.endAt(window.end);
    const cap = Math.min(BATCH,budget-scanned);
    const snapshot = await query.limitToLast(cap+1).get();
    const batch: {key:string;event:any}[] = [];
    snapshot.forEach(child => { batch.push({key:child.key!,event:child.val()}); });
    const rows = batch.reverse().filter(x=>x.key!==cursor?.key).slice(0,cap);
    for (const {event} of rows) {
      const timestamp = Number(event?.timestamp);
      if (!Number.isFinite(timestamp)) continue;
      for (const c of window.counters) {
        if (timestamp < c.start || timestamp > c.end) continue;
        if (c.scanned >= MAX_PER_SHIFT) { c.truncated = true; continue; }
        c.scanned++;
        if (!eventForShift(event,c.shift.guardId,c.guard.authUid,c.shift,now)) continue;
        if (event.authorized === true) c.approved++;
        if (event.authorized === false) c.rejected++;
      }
    }
    scanned+=rows.length;
    if (!rows.length || batch.length < cap+1) { exhausted = true; break; }
    const tail = rows[rows.length-1];
    cursor = {timestamp:tail.event.timestamp,key:tail.key};
    if (window.counters.every(c => c.truncated || cursor!.timestamp < c.start)) break;
  }
  for (const c of window.counters) {
    c.complete = !c.truncated && (exhausted || Boolean(cursor && cursor.timestamp < c.start));
  }
}

export async function readGuardReport(db: Database, query: Record<string, any>) {
  const options = parseHistoryQuery({ ...query, limit: query.limit ?? '5' });
  if (options.limit > 10) throw new HistoryInputError('Maximo 10 turnos por pagina.');
  if (query.enabledOnly !== undefined && !['true', 'false'].includes(query.enabledOnly)) {
    throw new HistoryInputError('Filtro de guardias no valido.');
  }
  const enabledOnly = query.enabledOnly === 'true';
  const guards: Record<string,any> = (await db.ref('guards').get()).val() || {};
  const available: any[] = [];
  let boundary = options.cursor, lastScanned: { timestamp: number; key: string } | undefined;
  let exhausted = false;
  // Filter before pagination; archived shifts remain intact and accessible to the unfiltered report.
  const batchSize = enabledOnly ? 100 : options.limit + 1;
  for (let scanned = 0; scanned < 1000 && available.length <= options.limit && !exhausted;) {
    let request = db.ref('guardShifts').orderByChild('startTimestamp').startAt(options.from);
    request = boundary ? request.endAt(boundary.timestamp, boundary.key) : request.endAt(options.to);
    const limit = Math.min(batchSize, 1000 - scanned);
    const snapshot = await request.limitToLast(limit + (boundary ? 1 : 0)).get();
    const rows: any[] = [];
    snapshot.forEach(child => { rows.push({ ...child.val(), id: child.key }); });
    const shifts = rows.reverse().filter(shift => shift.id !== boundary?.key).slice(0, limit);
    exhausted = shifts.length < limit;
    for (const shift of shifts) {
      scanned++;
      lastScanned = { timestamp: shift.startTimestamp, key: shift.id };
      const guard = Object.prototype.hasOwnProperty.call(guards, shift.guardId) ? guards[shift.guardId] : null;
      if (!enabledOnly || (guard && guard.active !== false)) available.push(shift);
      if (available.length > options.limit) break;
    }
    boundary = lastScanned;
    if (!shifts.length) break;
  }
  const page = available.slice(0, options.limit);
  const generatedAt = Date.now();
  const counters = page.map((shift): Counter => {
    const start=Number(shift.startTimestamp), end=Number(shift.endTimestamp || generatedAt);
    return {shift,guard:Object.prototype.hasOwnProperty.call(guards,shift.guardId) ? guards[shift.guardId] || {} : {},
      start,end,scanned:0,approved:0,rejected:0,complete:!Number.isFinite(start)||!Number.isFinite(end)||end<start,truncated:false};
  });
  const windows = mergeWindows(counters);
  for (let i=0;i<windows.length;i+=2) await Promise.all(windows.slice(i,i+2).map(w=>countWindow(db,w,generatedAt)));
  const data = counters.map(({shift,guard,approved,rejected,complete,scanned}) => ({
    id: shift.guardId, name: guard.name || shift.guardId, email: guard.email || null,
    active: guard.active !== false, shiftId: shift.id, startTimestamp: shift.startTimestamp,
    endTimestamp: shift.endTimestamp || null, shiftActive: shift.active !== false && !shift.endTimestamp,
    approvedAccesses:approved,rejectedAccesses:rejected,totalAccesses:approved+rejected,countsComplete:complete,scanned
  }));
  const last = page[page.length-1];
  const next = available.length > options.limit && last
    ? { timestamp: last.startTimestamp, key: last.id }
    : !exhausted ? lastScanned : undefined;
  return { data, guardCounts:summarizeGuards(guards),generatedAt,to:options.to,
    nextCursor:next ? Buffer.from(JSON.stringify(next)).toString('base64url') : null };
}
