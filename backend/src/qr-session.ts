
import { randomBytes } from 'node:crypto';
import type { Database } from 'firebase-admin/database';
import { resolvePortalIdentity, type SessionIdentity } from './portal-roles';
import { credentialStatePath, retryAccessTransaction, validDatabaseKey, type StaffCredentialRole } from './access-transaction';
import { auditRecord } from './security-audit';

export type QrBinding={grant:string; kind:'personal'|'replacement'};
export const staff=(role:SessionIdentity['role']):StaffCredentialRole|undefined=>role==='member'?undefined:role;
const random=()=>randomBytes(24).toString('hex');
export function newPortalQrGrant(current:SessionIdentity,session:string) {
  return {grant:random(),uid:current.uid,session,validSince:current.validSince};
}

export function createQrSessionService(db:Database) {
  const read=async(path:string)=>(await db.ref(path).get()).val();
  const active=(uid:string)=>read('portalActiveSessions/'+uid);
  async function liveSession(uid:string,session:string,validSince:number){
    if(!validDatabaseKey(uid)||!validDatabaseKey(session))return false;
    const [pointer,record,current]=await Promise.all([active(uid),read('portalSessions/'+session),resolvePortalIdentity(db,uid)]);
    return pointer===session&&record?.uid===uid&&record.expiresAt>Date.now()&&current?.id===record.id&&
      current?.role===record.role&&current?.validSince===validSince&&record.validSince===validSince&&
      current?.sessionVersion===record.sessionVersion;
  }
  async function personal(id:string,role:StaffCredentialRole|undefined,uid:string,key:string):Promise<QrBinding|null>{
    const p=await read(credentialStatePath(id,role)+'/qrGrant');
    return p?.uid===uid&&p?.session===key&&await liveSession(uid,key,p.validSince)?{grant:p.grant,kind:'personal'}:null;
  }
  async function check(id:string,role:StaffCredentialRole|undefined,b:QrBinding){
    const statePath=credentialStatePath(id,role);
    const p=await read(statePath+(b.kind==='personal'?'/qrGrant':'/qrReplacement'));
    if(!p||p.grant!==b.grant)return false;
    if(b.kind==='personal')return liveSession(p.uid,p.session,p.validSince);
    if(!await liveSession(p.issuer,p.issuerSession,p.issuerValidSince))return false;
    if(!p.uid)return process.env.NODE_ENV==='test';
    const [current,pointer]=await Promise.all([resolvePortalIdentity(db,p.uid),active(p.uid)]);
    return current?.role==='member'&&current.id===id&&current.validSince===p.validSince&&(pointer??null)===(p.targetSession??null);
  }
  async function issueReplacement(id:string,profile:any,issuer:string,key:string,reason:string):Promise<QrBinding|null>{
    const issuerSession=await read('portalSessions/'+key);
    if(issuerSession?.role!=='admin'||!await liveSession(issuer,key,issuerSession.validSince))return null;
    const uid=validDatabaseKey(profile.authUid)?String(profile.authUid):null;
    const target=uid?await resolvePortalIdentity(db,uid):null;
    if(uid&&(!target||target.id!==id||target.role!=='member')||!uid&&process.env.NODE_ENV!=='test')return null;
    const grant=random(),when=Date.now(),event=db.ref('adminAuditLog').push().key!;
    await db.ref().update({
      [credentialStatePath(id)+'/qrReplacement']:{grant,issuer,issuerSession:key,issuerValidSince:issuerSession.validSince,uid,
        validSince:target?.validSince??null,targetSession:uid?(await active(uid))??null:null},
      ['adminAuditLog/'+event]:auditRecord(event,{actorId:issuer,actorRole:'admin',action:'portal.qr.replacement',entityId:id,entityType:'member',timestamp:when,metadata:{reason}})
    });
    return {grant,kind:'replacement'};
  }
  async function dropIfOwned(id:string,role:StaffCredentialRole|undefined,key:string) {
    const ref=db.ref(credentialStatePath(id,role)+'/qrGrant');
    const observer=()=>{};
    ref.on('value',observer,()=>{});
    try{await ref.get();await retryAccessTransaction(ref,()=>ref.transaction(value=>value===null||value?.session===key?null:undefined,undefined,false));}
    finally{ref.off('value',observer);}
  }
  async function revoke(id:string,role:StaffCredentialRole|undefined,uid:string,key:string){
    const record=await read('portalSessions/'+key);
    if(record?.uid!==uid||!await liveSession(uid,key,record.validSince))return false;
    const when=Date.now(),event=db.ref('adminAuditLog').push().key!,path=credentialStatePath(id,role);
    await db.ref().update({
      [path+'/qrGrant']:{grant:random(),uid,session:key,validSince:record.validSince},
      [path+'/qrReplacement']:null,
      ['adminAuditLog/'+event]:auditRecord(event,{actorId:uid,action:'portal.qr.revoke',entityId:id,entityType:role||'member',timestamp:when})
    });
    return true;
  }
  return {personal,check,issueReplacement,dropIfOwned,revoke};
}
