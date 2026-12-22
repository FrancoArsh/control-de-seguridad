import { randomUUID } from 'node:crypto';
import type { Database } from 'firebase-admin/database';

const sensitive=/^(?:password|secret|token|rawToken|cookie|authorization|privateKey|idToken|refreshToken|validatorIp|validatorUserAgent|ip|userAgent|tokenFingerprint)$/i;
export function auditRecord(id:string, data:Record<string,unknown>):Record<string,unknown>{
  const safe=Object.fromEntries(Object.entries(data).filter(([key,value])=>!sensitive.test(key)&&value!==undefined));
  const at=typeof data.timestamp==='number'&&Number.isFinite(data.timestamp)?data.timestamp:Date.now();
  return {...safe,eventId:id,correlationId:typeof data.correlationId==='string'?data.correlationId:id,timestamp:at,schemaVersion:1};
}
export async function securityEvent(db:Database,kind:string,outcome:string,extra:Record<string,unknown>={},id=randomUUID()){
  await db.ref('securityEvents/'+id).set(auditRecord(id,{type:kind,outcome,...extra}));
  return id;
}
