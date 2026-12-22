
import crypto from 'node:crypto';
import type { Database } from 'firebase-admin/database';
import { generateSecret, generateURI, verifySync } from 'otplib';
import QRCode from 'qrcode';
import { withDirectoryOperation } from './guard-operation';

type Principal = {uid:string; id:string; role:string; validSince:number; sessionVersion?:string};
type Box={iv:string;tag:string;data:string};
type Factor={required?:boolean; recovering?:boolean; version?:string; secret?:Box; lastStep?:number; recovery?:Record<string,boolean>;
  pending?:{secret:Box; until:number; validSince:number; handleHash:string; sessionVersion?:string};
  invitation?:{hash:string; until:number};
  limit?:{count:number;until:number}};
const TTL=5*60_000, MAX=12;
const hash=(s:string)=>crypto.createHash('sha256').update(s).digest('hex');
const safeEqual=(a:string,b:string)=>a.length===b.length&&crypto.timingSafeEqual(Buffer.from(a),Buffer.from(b));
export const MFA_REQUIRED='Escribe el código de tu aplicación autenticadora.';
export const MFA_SETUP_REQUIRED='Configura el segundo factor o contacta a administración para recuperar el acceso.';
export class MfaFailure extends Error {
  constructor(public status:number,public reason:string,message:string){super(message);}
}
const bad=()=>new MfaFailure(401,'MFA_INVALID','Código incorrecto, vencido o ya utilizado.');
export function adminMfa(db:Database) {
  const mode=process.env.ADMIN_MFA_MODE||'off';
  if(!['off','pilot','required'].includes(mode)) throw Error('Modo MFA inválido');
  const configured=process.env.ADMIN_MFA_KEY_HEX||'';
  const emulators=[process.env.FIREBASE_AUTH_EMULATOR_HOST,process.env.FIREBASE_DATABASE_EMULATOR_HOST];
  if(mode!=='off'&&(!/^[a-f0-9]{64}$/i.test(configured)||!emulators.every(h=>/^127\.0\.0\.1:\d+$/.test(h||''))||
    !/^demo-[a-z0-9-]+$/.test(process.env.GCLOUD_PROJECT||''))){
    throw Error('MFA activo requiere clave privada y dos emuladores demo locales en esta versión');
  }
  const key=Buffer.from(configured,'hex');
  const ref=(uid:string)=>db.ref('adminMfa/'+uid);
  const read=async(uid:string):Promise<Factor>=>((await ref(uid).get()).val()||{});
  function seal(secret:string,uid:string):Box {
    const iv=crypto.randomBytes(12), cipher=crypto.createCipheriv('aes-256-gcm',key,iv);
    cipher.setAAD(Buffer.from('admin-mfa:'+uid));
    return {iv:iv.toString('base64'),data:Buffer.concat([cipher.update(secret,'utf8'),cipher.final()]).toString('base64'),
      tag:cipher.getAuthTag().toString('base64')};
  }
  function unseal(box:Box,uid:string) {
    const cipher=crypto.createDecipheriv('aes-256-gcm',key,Buffer.from(box.iv,'base64'),{authTagLength:16});
    cipher.setAAD(Buffer.from('admin-mfa:'+uid));
    cipher.setAuthTag(Buffer.from(box.tag,'base64'));
    return Buffer.concat([cipher.update(Buffer.from(box.data,'base64')),cipher.final()]).toString('utf8');
  }
  function isRequired(state:Factor){return mode==='required'||state.required===true||!!state.secret;}
  async function budget(uid:string,state:Factor) {
    const now=Date.now(), limit=state.limit && state.limit.until>now ? state.limit : {count:0,until:now+TTL};
    if(limit.count>=MAX)throw new MfaFailure(429,'MFA_LIMIT','Demasiados intentos. Espera cinco minutos.');
    state.limit={count:limit.count+1,until:limit.until};
    await ref(uid).child('limit').set(state.limit);
  }
  function checkOtp(box:Box,uid:string,otp:unknown,previous=-1) {
    if(typeof otp!=='string'||!/^\d{6}$/.test(otp))throw bad();
    const epoch=Math.floor(Date.now()/1000), step=Math.floor(epoch/30);
    if(step<=previous||!verifySync({secret:unseal(box,uid),epoch,token:otp,epochTolerance:0}).valid)throw bad();
    return step;
  }
  async function save(p:Principal,state:Factor,action:string,invalidate:boolean) {
    const event=db.ref('adminAuditLog').push().key!;
    const updates:Record<string,unknown>={
      ['adminMfa/'+p.uid]:state,
      ['adminAuditLog/'+event]:{actorId:p.uid,entityType:'admin',entityId:p.id,action,timestamp:Date.now()}
    };
    if(invalidate)updates['portalActiveSessions/'+p.uid]=null;
    await db.ref().update(updates);
  }
  const requireEnabled=()=>{if(mode==='off')throw new MfaFailure(503,'MFA_UNAVAILABLE','El segundo factor no está disponible. Contacta a administración.');};
  const revoke=(s:Factor)=>{s.required=true;s.version=crypto.randomUUID();};
  return {
    async permits(principal:Principal, proof:unknown){
      if(principal.role!=='admin')return true;
      const state=await read(principal.uid);
      if(!isRequired(state)) return proof===undefined;
      return mode!=='off'&&!state.recovering&&!!state.secret&&!!state.version&&proof===state.version;
    },
    async login(p:Principal,otp:unknown){
      if(p.role!=='admin')return undefined;
      if(mode==='off') {
        if(isRequired(await read(p.uid)))requireEnabled();
        return undefined;
      }
      return withDirectoryOperation(db,async()=>{
        const state=await read(p.uid);
        if(!isRequired(state))return undefined;
        if(!state.secret||!state.version||state.recovering)throw new MfaFailure(428,'MFA_SETUP_REQUIRED',MFA_SETUP_REQUIRED);
        if(otp===undefined||otp==='')throw new MfaFailure(428,'MFA_REQUIRED',MFA_REQUIRED);
        await budget(p.uid,state);
        const step=checkOtp(state.secret,p.uid,otp,state.lastStep);
        await ref(p.uid).update({lastStep:step,limit:null});
        return state.version;
      });
    },
    async operate(p:Principal,op:string,input:Record<string,unknown>){
      requireEnabled();
      if(p.role!=='admin')throw new MfaFailure(403,'MFA_ROLE','Solo administradores.');
      return withDirectoryOperation(db,async()=>{
        const s=await read(p.uid);
        await budget(p.uid,s);
        if(op==='start'){
          const now=Date.now();
          const invitation=typeof input.invitation==='string'&&/^[a-f0-9]{64}$/.test(input.invitation)?input.invitation:'';
          const recovery=typeof input.recovery==='string'&&/^[a-f0-9]{32}$/.test(input.recovery)?input.recovery:'';
          let action='admin.mfa.enrollment_started', invalidated=false;
          if(s.secret){
            if(recovery&&s.recovery?.[hash(recovery)]){
              delete s.recovery[hash(recovery)];
              revoke(s);s.recovering=true;invalidated=true;action='admin.mfa.recovery_started';
            }else s.lastStep=checkOtp(s.secret,p.uid,input.otp,s.lastStep);
          }else{
            if(!invitation||!s.invitation||s.invitation.until<=now||!safeEqual(hash(invitation),s.invitation.hash))throw bad();
            delete s.invitation;
          }
          const secret=generateSecret({length:20});
          const uri=generateURI({issuer:'Control de Seguridad',label:p.uid,secret});
          const qr=await QRCode.toDataURL(uri,{width:220});
          const handle=crypto.randomBytes(32).toString("hex");
          s.pending={secret:seal(secret,p.uid),until:now+TTL,validSince:p.validSince,handleHash:hash(handle),
            ...(p.sessionVersion?{sessionVersion:p.sessionVersion}:{})};
          await save(p,s,action,invalidated);
          return {secret,qr,handle};
        }
        const ownsPending=typeof input.handle==='string'&&/^[a-f0-9]{64}$/.test(input.handle)&&s.pending&&safeEqual(hash(input.handle),s.pending.handleHash);
        if(op==='cancel'){
          if(ownsPending&&s.pending?.validSince===p.validSince&&s.pending.sessionVersion===p.sessionVersion){
            delete s.pending;await save(p,s,'admin.mfa.enrollment_cancelled',false);
          }
          return {};
        }
        if(op==='confirm'){
          if(!ownsPending||!s.pending||s.pending.until<=Date.now()||s.pending.validSince!==p.validSince||
             s.pending.sessionVersion!==p.sessionVersion)throw new MfaFailure(409,'MFA_SETUP_REQUIRED','La configuración venció. Iníciala otra vez.');
          const step=checkOtp(s.pending.secret,p.uid,input.otp);
          const codes=Array.from({length:8},()=>crypto.randomBytes(16).toString('hex'));
          const action=s.secret?'admin.mfa.rotated':'admin.mfa.enrolled';
          s.secret=s.pending.secret;s.lastStep=step;s.recovery=Object.fromEntries(codes.map(x=>[hash(x),true]));
          delete s.pending;delete s.limit;delete s.recovering;
          revoke(s);
          await save(p,s,action,true);
          return {codes};
        }
        if(op==='disable'){
          if(!s.secret)throw bad();
          checkOtp(s.secret,p.uid,input.otp,s.lastStep);
          const locked:Factor={};revoke(locked);
          await save(p,locked,'admin.mfa.disabled_and_locked',true);
          return {};
        }
        throw new MfaFailure(404,'MFA_OPERATION','Operación desconocida.');
      });
    }
  };
}
