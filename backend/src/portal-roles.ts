import type { Database } from 'firebase-admin/database';
import { getAuth } from 'firebase-admin/auth';
import { collections, isRole, type AccountRole } from './registry';
import { validDatabaseKey } from './access-transaction';

type Profile = { uid: string; id: string; role: AccountRole; name: string; demonstration?: boolean };
export type SessionIdentity = Profile & { sessionVersion?: string; validSince: number };

export function adminBindingMatches(uid: string, binding: any, row: any) {
  return binding?.role === 'admin' && binding.active === true &&
    validDatabaseKey(binding.id) && row?.role === 'admin' && row.active === true && row.authUid === uid;
}

export async function resolvePortalIdentity(db: Database, uid: string): Promise<SessionIdentity | null> {
  if (!validDatabaseKey(uid)) return null;
  let mapping, validSince: number;
  try {
    const [identity, snapshot] = await Promise.all([getAuth().getUser(uid), db.ref(`portalProfiles/${uid}`).get()]);
    if (identity.disabled) return null;
    validSince = identity.tokensValidAfterTime ? Date.parse(identity.tokensValidAfterTime) : 0;
    if (!Number.isFinite(validSince)) return null;
    mapping = snapshot.val();
  } catch (error: any) {
    if (error.code === 'auth/user-not-found') return null;
    throw error;
  }
  if (mapping?.active === false) return null;
  // Administrative privilege never comes from a matching record key or a Custom Claim.
  // Legacy lookup remains only for non-privileged member and guard operation.
  const candidates = mapping ? [[mapping.role, mapping.id]] : [['guard', uid], ['member', uid]];
  for (const [role, id] of candidates) {
    if (!isRole(role) || !validDatabaseKey(id)) continue;
    const value = (await db.ref(`${collections[role]}/${id}`).get()).val();
    if (!value || value.active === false || (value.authUid && value.authUid !== uid)) continue;
    if (role === 'admin' && !adminBindingMatches(uid, mapping, value)) return null;
    return { uid, id, role, name: String(value.name || id), validSince, demonstration: value.demonstration === true,
      ...(typeof mapping?.sessionVersion === 'string' && mapping.sessionVersion ? { sessionVersion: mapping.sessionVersion } : {}) };
  }
  return null;
}
