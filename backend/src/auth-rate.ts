import { createHmac } from 'node:crypto';
import { isIP } from 'node:net';
import type { Database } from 'firebase-admin/database';
import { retryAccessTransaction } from './access-transaction';
import { securityEvent } from './security-audit';

type Operation='login'|'reset'|'mfa'|'admin-write'|'admin-read';
const WINDOW=15*60_000;
const limits:Record<Operation,[number,number]>={login:[70,12],reset:[28,3],mfa:[50,20],'admin-write':[120,40],'admin-read':[450,150]};
type Bucket={count:number;retryAt?:number;alerted?:boolean};
export function trustedClientIp(value:string|undefined) {
  const ip=(value||'').replace(/^::ffff:/i,'');
  return isIP(ip) ? ip.toLowerCase() : 'unknown';
}
export function createAuthRate(db:Database,key:string,clock=Date.now){
  if(!key)throw Error('Falta configurar la clave del límite autenticado.');
  function hash(value:string){return createHmac('sha256',key).update(value).digest('hex');}
  async function consume(operation:Operation,origin:string,account:string) {
    const now=clock(),windowId=Math.floor(now/WINDOW),end=(windowId+1)*WINDOW;
    const [byOrigin,byAccount]=limits[operation];
    for(const [kind,value,max] of [['origin',trustedClientIp(origin),byOrigin],['account',account.trim().toLowerCase(),byAccount]] as const){
      const id=hash(operation+'\x00'+kind+'\x00'+value),ref=db.ref('authRateBuckets/'+windowId+'/'+id);
      const observe=()=>{};
      ref.on('value',observe,()=>{});
      try{
        await ref.get();
        let decision={allowed:false,retryAfter:1};
        const result=await retryAccessTransaction(ref,()=>ref.transaction((prev:Bucket|null)=>{
          const count=Number(prev?.count)||0;
          if(count>=max){
            decision={allowed:false,retryAfter:Math.max(1,Math.ceil((end-now)/1000))};
            return;
          }
          if((prev?.retryAt||0)>now){
            decision={allowed:false,retryAfter:Math.max(1,Math.ceil((prev!.retryAt!-now)/1000))};
            return;
          }
          decision={allowed:true,retryAfter:0};
          const pause=operation==='login'&&kind==='account'&&count>=7?Math.min(30_000,2000*2**(count-7)):0;
          return {count:count+1,...(pause?{retryAt:Math.min(end,now+pause)}:{})};
        },undefined,false));
        if(!result.committed){
          // One aggregated signal per bucket. Keyed pseudonyms stay internal to rate accounting.
          const signalId=hash('alert:'+windowId+':'+id);
          // Stable event path makes repeated blocks idempotent. Hold the original timestamp.
          const alert=db.ref('securityEvents/'+signalId),watch=()=>{};
          alert.on('value',watch,()=>{});
          try {
            await alert.get();
            await retryAccessTransaction(alert,()=>alert.transaction(x=>x?undefined:{
              eventId:signalId,correlationId:signalId,schemaVersion:1,timestamp:now,
              type:'auth_rate_limit',outcome:'blocked',operation,dimension:kind
            },undefined,false));
          }catch{ /* The decision stays fail-closed if the signal cannot be written. */ }
          finally{alert.off('value',watch);}
          return decision;
        }
      }finally{ref.off('value',observe);}
    }
    return {allowed:true,retryAfter:0};
  }
  const cleanup=async()=>{
    const bound=String(Math.floor(clock()/WINDOW)-2);
    const snap=await db.ref('authRateBuckets').orderByKey().endAt(bound).limitToFirst(8).get();
    const obsolete=Object.keys(snap.val()||{}).filter(x=>/^\d+$/.test(x)&&Number(x)<=Number(bound));
    if(obsolete.length)await db.ref().update(Object.fromEntries(obsolete.map(k=>['authRateBuckets/'+k,null])));
  };
  const clearSuccessfulLogin=async(account:string)=>{
    const id=hash('login\x00account\x00'+account.trim().toLowerCase());
    await db.ref('authRateBuckets/'+Math.floor(clock()/WINDOW)+'/'+id).remove();
  };
  return { consume, cleanup, clearSuccessfulLogin, refused:()=>securityEvent(db,'auth_limiter_unavailable','blocked') };
}
