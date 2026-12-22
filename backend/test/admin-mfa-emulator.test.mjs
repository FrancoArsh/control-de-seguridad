
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { randomBytes,createHash } from 'node:crypto';
import { setTimeout as delay } from 'node:timers/promises';
import { initializeApp,deleteApp } from 'firebase-admin/app';
import { getAuth } from 'firebase-admin/auth';
import { getDatabase } from 'firebase-admin/database';
import { generateSync } from 'otplib';

test('OBJ-08: MFA administrativo, recuperación, contraseña y bloqueo sin sesiones parciales', {timeout:65000}, async()=>{
 const g=process.env.GCLOUD_PROJECT, dh=process.env.FIREBASE_DATABASE_EMULATOR_HOST, ah=process.env.FIREBASE_AUTH_EMULATOR_HOST;
 assert.match(g||'',/^demo-/);for(const h of [dh,ah])assert.match(h||'',/^127\.0\.0\.1:\d+$/);
 const id='mfa-'+randomBytes(6).toString('hex'), ns='demo-'+id;
 const databaseURL='http://'+dh+'/?ns='+ns;
 const port=3168,url='http://127.0.0.1:'+port;
 const app=initializeApp({projectId:g,databaseURL},id),db=getDatabase(app),auth=getAuth(app);
 const pw='TestOnlyMfa-Pass1!', pw2='TestOnlyMfa-Pass2!', invite=randomBytes(32).toString('hex');
 const digest=x=>createHash('sha256').update(x).digest('hex');
 const ids=[];
 const env={...process.env,NODE_ENV:'test',APP_ENV:'test',ENV_FILE:'test/no-file-obj08.env',BIND_HOST:'127.0.0.1',PORT:String(port),
  FIREBASE_DATABASE_URL:databaseURL,GCLOUD_PROJECT:g,GOOGLE_CLOUD_PROJECT:g,FIREBASE_SERVICE_ACCOUNT:'',
  SERVICE_ACCOUNT_JSON:'',SERVICE_ACCOUNT_JSON_BASE64:'',JWT_SECRET:'mfa-emulator-jwt',QR_SECRET:'mfa-emulator-qr',
  ADMIN_MFA_MODE:'pilot',ADMIN_MFA_KEY_HEX:randomBytes(32).toString('hex')};
 const server=spawn(process.execPath,['dist/server.js'],{env,stdio:['ignore','ignore','ignore']});
 const req=async(path,body,cookie,headers={})=>{
  const res=await fetch(url+path,{...(body?{method:'POST',body:JSON.stringify(body)}:{}),
   headers:{'content-type':'application/json','x-portal-request':'1',...(cookie?{cookie}:{}),...headers},signal:AbortSignal.timeout(15000)});
  return {status:res.status,data:await res.json(),cookie:res.headers.get('set-cookie')?.split(';')[0]};
 };
 const otp=(secret,delay=0)=>generateSync({secret,epoch:Math.floor(Date.now()/1000)+delay});
 const add=async(kind)=>{
  const email=id+'-'+kind+'@example.test';
  const {uid}=await auth.createUser({email,password:pw,emailVerified:true});ids.push(uid);
  const role=kind==='admin'?'admin':'member',root=role==='admin'?'admins':'students';
  await db.ref().update({[root+'/'+uid]:{name:kind,role:kind==='admin'?'admin':kind==='teacher'?'docente':'estudiante',active:true,authUid:uid},
    ['portalProfiles/'+uid]:{id:uid,role,active:true}});
  return {email,uid};
 };
 try{
  for(let i=0;i<50;i++){try{if((await fetch(url+'/health')).ok)break;}catch{await delay(100);}}
  const admin=await add('admin');
  const login=(extra={},password=pw)=>req('/portal/login',{email:admin.email,password,...extra});
  const mfa=(op,body={},password=pw)=>req('/portal/mfa/'+op,{email:admin.email,password,...body});
  const inviteAdmin=()=>db.ref('adminMfa/'+admin.uid).set({required:true,version:'bootstrap',invitation:{hash:digest(invite),until:Date.now()+900000}});
  const previous=await login();assert.equal(previous.status,200);
  await inviteAdmin();
  assert.equal((await req('/portal/users',null,previous.cookie)).status,401);
  const partial=await login();assert.equal(partial.status,428);assert.equal(partial.cookie,undefined);
  assert.equal(partial.data.reason,'MFA_SETUP_REQUIRED');
  assert.equal((await mfa('start',{invitation:invite},'bad-test-password')).status,401);
  let start=await mfa('start',{invitation:invite});
  assert.equal(start.status,200);
  assert.equal((await mfa('cancel',{handle:start.data.handle})).status,200);
  assert.equal((await mfa('confirm',{handle:start.data.handle,otp:otp(start.data.secret)})).status,409);
  assert.equal((await login()).status,428);
  await inviteAdmin();
  start=await mfa('start',{invitation:invite});
  assert.equal(start.status,200);
  assert.equal((await mfa('confirm',{handle:start.data.handle,otp:otp(start.data.secret,-90)})).status,401);
  const confirmed=await mfa('confirm',{handle:start.data.handle,otp:otp(start.data.secret)});
  assert.equal(confirmed.status,200);
  assert.equal(confirmed.cookie,undefined);
  assert.equal(confirmed.data.codes.length,8);
  assert.equal((await login({otp:otp(start.data.secret)})).status,401,'no reutilizar el código de enrolamiento');
  const passwordOnly=await login();assert.equal(passwordOnly.data.reason,'MFA_REQUIRED');assert.equal(passwordOnly.cookie,undefined);
  assert.equal((await login({otp:'abc'})).status,401);
  // Advance the fixture's last-used slot without changing production clock handling.
  const ageFixture=()=>db.ref('adminMfa/'+admin.uid+'/lastStep').set(Math.floor(Date.now()/30000)-1);
  await ageFixture();
  const ok=await login({otp:otp(start.data.secret)});
  assert.equal(ok.status,200);
  assert.equal((await req('/portal/users',null,ok.cookie)).status,200);
  assert.equal((await login({otp:otp(start.data.secret,-90)})).status,401);
  const rest=await fetch('http://'+ah+'/identitytoolkit.googleapis.com/v1/accounts:signInWithPassword?key=emulator',
    {method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({email:admin.email,password:pw,returnSecureToken:true})});
  const token=(await rest.json()).idToken;assert.ok(token);
  assert.equal((await req('/admins',null,null,{authorization:'Bearer '+token})).status,401);
  const state=(await db.ref('adminMfa/'+admin.uid).get()).val();
  assert.equal(JSON.stringify(state).includes(start.data.secret),false);
  assert.equal(JSON.stringify(state).includes(confirmed.data.codes[0]),false);
  await delay(1100);
  await auth.updateUser(admin.uid,{password:pw2});
  assert.equal((await req('/portal/users',null,ok.cookie)).status,401);
  assert.equal((await login({},pw2)).data.reason,'MFA_REQUIRED');
  assert.equal((await login({otp:confirmed.data.codes[0]},pw2)).status,401,'recuperación no concede una sesión');
  const recovery=await mfa('start',{recovery:confirmed.data.codes[0]},pw2);
  assert.equal(recovery.status,200);
  assert.equal((await mfa('start',{recovery:confirmed.data.codes[0]},pw2)).status,401,'el código de recuperación es de un uso');
  assert.equal((await mfa('confirm',{handle:recovery.data.handle,otp:otp(recovery.data.secret)},pw2)).status,200);
  await ageFixture();
  assert.equal((await login({otp:otp(recovery.data.secret)},pw2)).status,200);
  await ageFixture();
  assert.equal((await mfa('disable',{otp:otp(recovery.data.secret)},pw2)).status,200);
  assert.equal((await login({},pw2)).data.reason,'MFA_SETUP_REQUIRED');
  const log=Object.values((await db.ref('adminAuditLog').get()).val()||{});
  for(const action of ['admin.mfa.enrollment_cancelled','admin.mfa.enrolled','admin.mfa.recovery_started','admin.mfa.rotated','admin.mfa.disabled_and_locked'])
    assert.ok(log.some(x=>x.action===action));
  assert.equal(JSON.stringify(log).includes(start.data.secret),false);
  assert.equal(JSON.stringify(log).includes(confirmed.data.codes[0]),false);
  for(const type of ['student','teacher']){
    const p=await add(type);
    assert.equal((await req('/portal/login',{email:p.email,password:pw})).status,200);
  }
 }finally{
  server.kill();
  await Promise.allSettled(ids.map(uid=>auth.deleteUser(uid)));
  await db.ref().remove();
  await deleteApp(app);
 }
});
