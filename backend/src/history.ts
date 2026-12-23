import type { Database } from 'firebase-admin/database';

type Viewer = { uid: string; id: string; role: 'admin' | 'guard' | 'member' };
type Cursor = { timestamp: number; key: string };
export class HistoryInputError extends Error {}

function searchable(value: string) {
  return value.normalize('NFD').replace(/[\u0300-\u036f]/g, '').toLowerCase().trim();
}

export function registryStatus(row: any) {
  if (row.validationMode !== 'manual' || !row.rut) return 'unknown';
  if (['matched', 'unmatched'].includes(row.registryStatus)) return row.registryStatus;
  // Read exceptions saved before registryStatus without reclassifying historical visits.
  if (String(row.tipoUsuario || '').startsWith('En padrón · ')) return 'matched';
  if (row.tipoUsuario === 'Sin coincidencia en el padrón') return 'unmatched';
  return 'unknown';
}

export function parseHistoryQuery(query: Record<string, any>) {
  const scalar = (name: string, fallback = '') => {
    const value = query[name] ?? fallback;
    if (typeof value !== 'string' || value.length > 1024) throw new HistoryInputError('Filtro no valido.');
    return value;
  };
  const number = (name: string, fallback: number) => {
    const raw = scalar(name, String(fallback));
    const value = Number(raw);
    if (!/^\d+$/.test(raw) || !Number.isSafeInteger(value) || value < 0) throw new HistoryInputError('Rango no valido.');
    return value;
  };
  const limit = number('limit', 100), from = number('from', 0), to = number('to', Date.now());
  if (limit < 1 || limit > 100 || from > to) throw new HistoryInputError('Rango o limite no valido.');
  const outcome = scalar('outcome', 'all');
  if (!['all', 'yes', 'no'].includes(outcome)) throw new HistoryInputError('Resultado no valido.');
  const mode = scalar('mode', 'all'), registry = scalar('registry', 'all');
  if (!['all', 'manual', 'qr'].includes(mode) || !['all', 'matched', 'unmatched'].includes(registry)) {
    throw new HistoryInputError('Método de ingreso o padrón inválido.');
  }
  let cursor: Cursor | undefined;
  const encoded = scalar('cursor');
  if (encoded) {
    try {
      cursor = JSON.parse(Buffer.from(encoded, 'base64url').toString());
      if (!cursor || !Number.isSafeInteger(cursor.timestamp) || cursor.timestamp < from || cursor.timestamp > to ||
          typeof cursor.key !== 'string' || !cursor.key || /[.#$\[\]/\u0000-\u001f\u007f]/.test(cursor.key)) throw new Error();
    } catch { throw new HistoryInputError('Cursor no valido.'); }
  }
  const search = searchable(scalar('search'));
  const rut = /^[\d.k -]+$/.test(search) ? search.replace(/[.\s-]/g, '') : '';
  return { limit, from, to, cursor, outcome, mode, registry, search, rut,
    sede: searchable(scalar('sede')), role: searchable(scalar('role')), validator: searchable(scalar('validator')) };
}

export async function readHistoryPage(db: Database, user: Viewer, query: Record<string, any>,
    include?: (row: any) => boolean) {
  const filters = parseHistoryQuery(query);
  let cursor = filters.cursor, scanned = 0, exhausted = false;
  const data: any[] = [];
  const profiles = new Map<string, any>();
  // Known subjects need one direct lookup. Older records with an ambiguous key
  // must not inherit another role's name or campus.
  function profileLink(row: any) {
    const id = String(row.studentUid || row.id || '');
    if (row.subjectRole === 'guard') return 'guards/' + id;
    if (row.subjectRole === 'admin') return 'admins/' + id;
    if (row.studentUid) return 'students/' + id;
    return 'legacy/' + id;
  }
  function inScope(row: any) {
    if (!row || typeof row !== 'object' || (include && !include(row))) return false;
    if (user.role === 'member' && (['admin', 'guard'].includes(row.subjectRole) || String(row.studentUid || row.id || '') !== user.id)) return false;
    if (user.role === 'guard' && (row.guardId ? row.guardId !== user.id : row.validatedById !== user.uid)) return false;
    if (filters.validator) {
      const isGuard = row.validatedByRole === 'guard' || (!row.validatedByRole && Boolean(row.guardId));
      if (!isGuard || !searchable(String(row.validatedByName || row.validatedById || '')).includes(filters.validator)) return false;
    }
    if (filters.outcome !== 'all' && (row.authorized === true) !== (filters.outcome === 'yes')) return false;
    if (filters.mode === 'manual' && row.validationMode !== 'manual') return false;
    if (filters.mode === 'qr' && !['dynamic', 'static'].includes(row.validationMode)) return false;
    return filters.registry === 'all' || registryStatus(row) === filters.registry;
  }
  // Bound every request, including sparse filters, without dropping unvisited records.
  while (scanned < 1000 && data.length < filters.limit) {
    let request = db.ref('accessHistory').orderByChild('timestamp').startAt(filters.from);
    request = cursor ? request.endAt(cursor.timestamp, cursor.key) : request.endAt(filters.to);
    const snapshot = await request.limitToLast(101).get();
    const batch: { key: string; row: any }[] = [];
    snapshot.forEach(child => { batch.push({ key: child.key!, row: child.val() }); });
    batch.reverse();
    const available = batch.filter(item => item.key !== cursor?.key);
    const entries = available.slice(0, 100);
    if (!entries.length) { exhausted = true; break; }
    const scoped = new Set(entries.filter(({ row }) => inScope(row)).map(({key}) => key));
    // Resolve only distinct, in-scope records whose historical display fields
    // are genuinely missing. This cache lives for one request, never for Auth.
    const missing = [...new Set(entries.filter(({ key, row }) => scoped.has(key) && !row.rut &&
      (!(row.name || row.studentName) || !(row.tipoUsuario || row.role) || (!(row.sede || row.campus) && !row.validationMode))
    ).map(({row}) => profileLink(row)))].filter(path => {
      const id = path.slice(path.indexOf('/')+1);
      return id && !/[.#$\[\]/\u0000-\u001f\u007f]/.test(id) && !profiles.has(path);
    });
    for (let offset = 0; offset < missing.length; offset += 8) {
      await Promise.all(missing.slice(offset, offset + 8).map(async path => {
        if (!path.startsWith('legacy/')) {
          profiles.set(path, (await db.ref(path).get()).val() || {});
          return;
        }
        const id = path.slice(7);
        const values = (await Promise.all(['students', 'guards', 'admins'].map(collection => db.ref(collection+'/'+id).get())))
          .filter(value => value.exists());
        profiles.set(path, values.length === 1 ? values[0].val() : {});
      }));
    }
    for (const { key, row } of entries) {
      cursor = { timestamp: row.timestamp, key };
      scanned++;
      const id = String(row.studentUid || row.id || '');
      if (!scoped.has(key)) continue;
      const person: any = profiles.get(profileLink(row)) || {};
      const item = {
        key, id, registryStatus: registryStatus(row),
        method: row.validationMode === 'manual' ? 'Excepción manual'
          : row.validationMode === 'dynamic' ? 'QR dinámico' : row.validationMode === 'static' ? 'QR estático' : 'Sin registrar',
        rut: user.role === 'admin' ? String(row.rut || '') : '', validationMode: row.validationMode || null, name: String(row.name || row.studentName || person.name || id || 'Sin identificar'),
        timestamp: Number(row.timestamp), accessType: row.accessType || null,
        authorized: row.authorized === true, reason: String(row.reason || (row.authorized === true ? 'ok' : 'Sin motivo registrado')),
        sede: String(row.sede || row.campus || person.sede || person.campus || 'Sin sede'),
        tipoUsuario: String(row.tipoUsuario || row.role || person.tipoUsuario || person.role || 'Sin tipo'),
        validatedBy: String(row.validatedByName || row.validatedById || 'Sin registrar'), validatedByRole: String(row.validatedByRole || '')
      };
      const rutMatch = filters.rut && item.rut.replace(/[.\s-]/g, '').toLowerCase().includes(filters.rut);
      if ((!rutMatch && !searchable(`${item.name} ${id} ${item.rut}`).includes(filters.search)) ||
          !searchable(item.sede).includes(filters.sede) || !searchable(item.tipoUsuario).includes(filters.role)) continue;
      data.push(item);
      if (data.length === filters.limit) break;
    }
    const consumed = cursor?.key === entries[entries.length - 1].key;
    if (consumed && available.length <= 100 && batch.length < 101) { exhausted = true; break; }
  }
  return { data, nextCursor: !exhausted && cursor ? Buffer.from(JSON.stringify(cursor)).toString('base64url') : null,
    from: filters.from, to: filters.to, limit: filters.limit, scanned };
}
