import {createHash} from 'node:crypto';
export const collections = ['students','guards','admins','portalProfiles','accessState','staffAccessState',
  'guardShifts','guardAuthorizations','accessHistory','attendance','adminAuditLog','securityEvents'];
export const excluded = ['portalSessions','portalActiveSessions','dynamicQrNonces','accessTokens','guardOperationLocks','directoryLocks','adminMfa','authRateBuckets','activeGuardShifts'];
const known = /^(control-de-seguridad-b4fa7|control-seguridad-staging|demo-[a-z0-9-]+)$/;
export const record = x => x && typeof x==='object' && !Array.isArray(x);
export const sha = x => createHash('sha256').update(JSON.stringify(x,(_,v)=>record(v)
  ?Object.fromEntries(Object.keys(v).sort().map(k=>[k,v[k]])):v)).digest('hex');
export const ok = (v,m)=>{if(!v)throw Error(m)};
export const counts = x=>Object.fromEntries(Object.entries(x).map(([k,v])=>[k,record(v)?Object.keys(v).length:0]));
const omit=/^(?:pin|pinHash|sessionVersion|_usedQrNonces|nonceKey|nonce|qrDataUrl|resetCode|recoveryCode|mfaSecret|qrGrant|qrReplacement)$/i;
const redact=/token|password|secret|private.?key/i;
export function sanitize(x){
 if(Array.isArray(x))return x.map(sanitize);
 if(!record(x))return x;
 return Object.fromEntries(Object.entries(x).filter(([k])=>!omit.test(k)).map(([k,v])=>[k,redact.test(k)?'[REDACTED]':sanitize(v)]));
}
export function manifest(value){
 return {...value,integrity:sha(value)};
}
export function validateBackup(backup){
 ok(record(backup)&&backup.schemaVersion===3&&known.test(backup.projectId)&&backup.redacted===true,'Versión, origen o política no admitidos');
 const {integrity,...body}=backup;
 ok(typeof integrity==='string'&&sha(body)===integrity,'Integridad del manifiesto incorrecta');
 const times=[backup.captureStartedAt,backup.captureCompletedAt,backup.generatedAt].map(Date.parse);
 ok(times.every(Number.isFinite)&&times[0]<=times[1]&&times[1]<=times[2]&&times[2]<=Date.now()+60000,'Fechas de respaldo inválidas');
 ok(Array.isArray(backup.scope)&&new Set(backup.scope).size===backup.scope.length&&backup.scope.length>0&&
    backup.scope.every(k=>collections.includes(k))&&record(backup.collections)&&
    Object.keys(backup.collections).length===backup.scope.length&&backup.scope.every(k=>record(backup.collections[k]))&&
    sha(counts(backup.collections))===sha(backup.counts),'Alcance del respaldo inválido');
 ok(sha(sanitize(backup.collections))===sha(backup.collections),'El respaldo contiene secretos o sesiones');
 ok(Array.isArray(backup.authUsers)&&typeof backup.authUsersSkipped==='boolean'&&(!backup.authUsersSkipped||!backup.authUsers.length)&&
   new Set(backup.authUsers.map(u=>u?.uid)).size===backup.authUsers.length&&backup.authUsers.every(u=>record(u)&&typeof u.uid==='string'&&u.uid&&typeof u.disabled==='boolean'&&
   Object.keys(u).every(k=>['uid','email','disabled','displayName','emailVerified','createdAt','lastSignInAt','providers'].includes(k))), 'Inventario de Auth inválido');
 return backup;
}
export function relationshipReport(data, authUsers=[], authUsersSkipped=true){
 const groups={member:'students',guard:'guards',admin:'admins'};
 const auth=new Set(authUsers.map(u=>u.uid));
 const links=Object.entries(data.portalProfiles||{});
 const report={brokenProfileLinks:0,brokenAuthLinks:0,brokenReverseLinks:0,invalidPending:0,
   pending:0,shiftsWithoutGuard:0,activeAdminsLinked:0};
 for(const [uid,link] of links){
  const p=data[groups[link?.role]]?.[link?.id];
  if(!p)report.brokenProfileLinks++;
  if(!authUsersSkipped&&!auth.has(uid))report.brokenAuthLinks++;
  if(p?.authUid&&p.authUid!==uid)report.brokenReverseLinks++;
  if(link?.role==='admin'&&link.active===true&&p?.active===true&&p.authUid===uid&&(authUsersSkipped||auth.has(uid)))report.activeAdminsLinked++;
 }
 for(const shift of Object.values(data.guardShifts||{}))if(!data.guards?.[shift?.guardId])report.shiftsWithoutGuard++;
 for(const s of [...Object.values(data.accessState||{}),...Object.values(data.staffAccessState?.guard||{}),...Object.values(data.staffAccessState?.admin||{})]){
  const p=s?._pendingAccess;if(!p)continue;
  report.pending++;
  if(p.status!=='pending'||!p.eventId||!p.event?.id||!p.event?.sessionId||!p.attendance)report.invalidPending++;
 }
 return report;
}
