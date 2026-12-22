import { createHash } from 'node:crypto';
import type { Database } from 'firebase-admin/database';
import { withDirectoryOperation } from './guard-operation';

export const collections = { member: 'students', guard: 'guards', admin: 'admins' } as const;
export type AccountRole = keyof typeof collections;

export function isRole(role: string): role is AccountRole {
  return Object.prototype.hasOwnProperty.call(collections, role);
}

export function normalizeRut(value: unknown): string | null {
  if (typeof value !== 'string') return null;
  const input = value.trim().toUpperCase();
  if (!/^(?:[1-9]\d{0,7}|[1-9]\d{0,2}(?:\.\d{3}){1,2})-?[0-9K]$/.test(input)) return null;
  const compact = input.replace(/[.-]/g, '');
  const digits = compact.slice(0, -1);
  if (digits.length > 8) return null;
  const sum = [...digits].reverse().reduce((total, digit, index) => total + Number(digit) * (2 + index % 6), 0);
  const expected = '0123456789K'[(11 - sum % 11) % 11];
  return expected === compact.slice(-1) ? digits + '-' + expected : null;
}

// New profiles use the canonical RUT. Query common legacy formats via the
// existing indexes rather than loading the entire directory or altering it.
export function rutVariants(rut: string) {
  const [digits, check] = rut.split('-');
  const dotted = digits.replace(/\B(?=(\d{3})+(?!\d))/g, '.');
  const forms = [rut, digits + check, dotted + '-' + check, dotted + check];
  return [...new Set([...forms, ...forms.map(value => value.toLowerCase())])];
}

export class DuplicateRut extends Error {}

// Administrative writes are infrequent. Serialize only directory changes,
// leaving QR validation and shifts independent of this critical section.
export async function writeProfile<T>(db: Database, rut: string, ownPath: string | null, work: () => Promise<T>) {
  return withDirectoryOperation(db, async () => {
    const hits = await Promise.all(Object.values(collections).flatMap(group =>
      rutVariants(rut).map(async variant => {
        const matches = await db.ref(group).orderByChild('rut').equalTo(variant).limitToFirst(2).get();
        return matches.forEach(child => group + '/' + child.key !== ownPath);
      })
    ));
    if (hits.some(Boolean)) throw new DuplicateRut();
    return work();
  });
}


export type PersonRole = AccountRole | 'visitor';
export function exceptionEvidenceId(rut: string): string {
  const value = normalizeRut(rut);
  if (!value) throw new Error('Invalid RUT');
  return 'manual-' + createHash('sha256').update(value).digest('hex');
}

export function accessIdentity(role: PersonRole, value: string) {
  const id = role === 'visitor' ? exceptionEvidenceId(value) : value;
  if (!id || Buffer.byteLength(id, 'utf8') > 768 || /[.#$\[\]/\u0000-\u001f\u007f]/.test(id) ||
      role === 'member' && /^manual-[a-f0-9]{64}$/.test(id)) throw new Error('Invalid access identity');
  const staffRole = role === 'admin' || role === 'guard' ? role : undefined;
  return {
    id, role, staffRole,
    profilePath: role === 'visitor' ? null : collections[role] + '/' + id,
    statePath: staffRole ? 'staffAccessState/' + staffRole + '/' + id : 'accessState/' + id
  };
}
