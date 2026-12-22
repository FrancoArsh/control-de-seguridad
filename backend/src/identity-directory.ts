import type { Database } from 'firebase-admin/database';
import type { Auth } from 'firebase-admin/auth';
import { collections, isRole, normalizeRut, type AccountRole } from './registry';
import { validDatabaseKey } from './access-transaction';
import { localMailbox, normalizeEmail } from './portal-auth';

export function profileKind(group: AccountRole, profile: any): string | null {
  const role = String(profile.role ?? '').trim().toLowerCase();
  if (group !== 'member') return role === group ? (group === 'guard' ? 'Guardia' : 'Administrador') : null;
  const canonical = (v: unknown) => {
    const text = typeof v === 'string' ? v.trim().toLowerCase() : '';
    return /^(docente|profesor|teacher)$/.test(text) ? 'Docente'
      : /^(member|estudiante|student|alumno)$/.test(text) ? 'Estudiante' : null;
  };
  const type = canonical(profile.tipoUsuario);
  if ((profile.tipoUsuario && !type) || (role && role !== 'member' && !canonical(role))) return null;
  if (type && role && role !== 'member' && canonical(role) !== type) return null;
  return type || canonical(role);
}

export async function inspectDirectory(db: Database, auth: Auth) {
  const groups = Object.keys(collections).filter(isRole);
  const [linksSnap, ...profiles] = await Promise.all([db.ref('portalProfiles').get(),
    ...groups.map(group => db.ref(collections[group]).get())]);
  const byPath = new Map<string, string[]>(), byUid = linksSnap.val() || {};
  for (const [uid, m] of Object.entries<any>(byUid)) {
    if (!validDatabaseKey(uid) || !isRole(m?.role) || !validDatabaseKey(m.id)) continue;
    const path = m.role + '/' + m.id;
    byPath.set(path, [...(byPath.get(path) || []), uid]);
  }
  const inputs = groups.flatMap((group,i) => Object.entries<any>(profiles[i].val() || {})
    .map(([id, p]) => ({ group, id, p, candidates: [...new Set([p.authUid, ...(byPath.get(group + '/' + id) || []), id].filter(validDatabaseKey))] })));
  const uids = [...new Set(inputs.flatMap(x=>x.candidates))];
  const accounts = new Map<string, {email: string | null; disabled: boolean; password: boolean}>();
  for (let i=0;i<uids.length;i+=100) {
    const result = await auth.getUsers(uids.slice(i,i+100).map(uid => ({uid})));
    for (const account of result.users) accounts.set(account.uid, {
      email: normalizeEmail(account.email), disabled: account.disabled,
      password: account.providerData.some(provider => provider.providerId === 'password')
    });
  }
  const rutCount = new Map<string,number>(), emailCount = new Map<string,number>();
  for (const { p } of inputs) {
    const rut = normalizeRut(p.rut), email = normalizeEmail(p.email);
    if (rut) rutCount.set(rut, (rutCount.get(rut) || 0)+1);
    if (email) emailCount.set(email,(emailCount.get(email)||0)+1);
  }
  return inputs.map(({ group, id, p, candidates }) => {
    const actual = candidates.filter(uid=>accounts.has(uid));
    const uid = actual.length===1 ? actual[0] : null, authAccount = uid ? accounts.get(uid)! : null;
    const mapping = uid ? byUid[uid] : null;
    const linkOk = !!uid && p.authUid===uid && mapping?.role===group && mapping.id===id;
    const issues: string[] = [];
    const rut = normalizeRut(p.rut), email = normalizeEmail(p.email);
    const name = typeof p.name === 'string' ? p.name.trim() : '';
    const tipoUsuario = profileKind(group,p);
    if (!rut) issues.push(p.rut ? 'rut_invalido' : 'rut_faltante');
    else if (p.rut !== rut) issues.push('rut_no_canonico');
    if (rut && rutCount.get(rut)!>1) issues.push('rut_duplicado');
    if (!email) issues.push(p.email ? 'correo_invalido' : 'correo_faltante');
    else if (p.email!==email) issues.push('correo_no_canonico');
    if (email && emailCount.get(email)!>1) issues.push('correo_duplicado');
    if (!authAccount) issues.push(actual.length ? 'uid_ambiguo' : 'sin_auth');
    else {
      if (!linkOk) issues.push('vinculo_incompleto');
      if (email && email!==authAccount.email) issues.push('correo_no_coincide');
    }
    if (name.length < 2 || name.length > 120) issues.push('nombre_invalido');
    if (!tipoUsuario) issues.push('rol_invalido');
    const active = p.active!==false && mapping?.active!==false && !authAccount?.disabled;
    return { id, name, rut, email, authEmail: authAccount?.email || null, role: group, tipoUsuario,
      sede: typeof p.sede==='string'?p.sede:'', uid, linkOk, active, issues,
      recoverable: Boolean(active && linkOk && email && email===authAccount?.email && authAccount.password && !localMailbox(email)),
      demonstration: p.demonstration===true,
      identification: p.demonstration===true ? 'synthetic' : 'unverified',
      profile: p };
  });
}
