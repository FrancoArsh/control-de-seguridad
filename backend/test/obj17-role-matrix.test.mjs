import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { setTimeout as delay } from 'node:timers/promises';
import path from 'node:path';
import { initializeApp, deleteApp } from 'firebase-admin/app';
import { getAuth } from 'firebase-admin/auth';
import { getDatabase } from 'firebase-admin/database';
import { historyCsv } from '../../frontend/js/report.mjs';
import { unzipSync, strFromU8 } from 'fflate';

test('OBJ-17: matriz de permisos de cuatro perfiles y exportaciones segregadas', {timeout:45000}, async()=>{
 const root=path.resolve(import.meta.dirname,'..');
 const projectId=process.env.GCLOUD_PROJECT;
 const databaseHost=process.env.FIREBASE_DATABASE_EMULATOR_HOST, authHost=process.env.FIREBASE_AUTH_EMULATOR_HOST;
 assert.match(projectId||'',/^demo-[a-z0-9-]+$/);
 for(const host of [databaseHost,authHost])assert.match(host||'',/^127\.0\.0\.1:\d+$/);
 const suffix=randomBytes(6).toString('hex'), ns='demo-role-matrix-'+suffix, databaseURL='http://'+databaseHost+'/?ns='+ns;
 const port=3198, url='http://127.0.0.1:'+port;
 const seed=initializeApp({projectId,databaseURL},ns), auth=getAuth(seed), db=getDatabase(seed);
 const password='Obj17-Aislamiento-'+suffix, users={};
 let server;
 const createdFixtureIds=[];
 async function request(endpoint,{cookie,body}={}){
   return fetch(url+endpoint,{method:body?'POST':'GET',...(body?{body:JSON.stringify(body)}:{}),
     headers:{'content-type':'application/json','x-portal-request':'1',...(cookie?{cookie}:{})},signal:AbortSignal.timeout(8000)});
 }
 const marker='otro-validador';
 try{
  const installed=await fetch('http://'+databaseHost+'/.settings/rules.json?ns='+ns,{method:'PUT',headers:{
    Authorization:'Bearer owner','Content-Type':'application/json'},body:await readFile(path.join(root,'database.rules.json'),'utf8')});
  assert.equal(installed.status,200);
  for(const type of ['student','teacher','guard','admin']){
    const email=[type,suffix].join('.')+'@example.test';
    const {uid}=await auth.createUser({email,password,emailVerified:true});
    const role=['student','teacher'].includes(type)?'member':type;
    const kind={student:'estudiante',teacher:'docente',guard:'guard',admin:'admin'}[type];
    const group={member:'students',guard:'guards',admin:'admins'}[role];
    await db.ref().update({[group+'/'+uid]:{name:'Fixture '+type,role:kind,active:true,authUid:uid},
      ['portalProfiles/'+uid]:{role,id:uid,active:true}});
    users[type]={email,uid,role};
  }
  await db.ref('accessHistory').set({
    owned:{id:'fixture-a',name:'=2+3',reason:'ok',timestamp:Date.now()-2000,authorized:true,guardId:users.guard.uid},
    other:{id:'fixture-b',name:marker,reason:'ok',timestamp:Date.now()-1000,authorized:true,guardId:'different-guard'}
  });
  const env={...process.env,GCLOUD_PROJECT:projectId,GOOGLE_CLOUD_PROJECT:projectId,
    FIREBASE_DATABASE_URL:databaseURL,FIREBASE_SERVICE_ACCOUNT:'',SERVICE_ACCOUNT_JSON:'',SERVICE_ACCOUNT_JSON_BASE64:'',
    GOOGLE_APPLICATION_CREDENTIALS:'',ENV_FILE:path.join(root,'test','no-objective17.env'),APP_ENV:'test',NODE_ENV:'test',
    BIND_HOST:'127.0.0.1',PORT:String(port),ADMIN_MFA_MODE:'off',JWT_SECRET:'obj17-test-only-jwt',QR_SECRET:'obj17-test-only-qr'};
  server=spawn(process.execPath,[path.join(root,'dist','server.js')],{cwd:root,env,windowsHide:true,stdio:['ignore','ignore','ignore']});
  let ready=false;
  for(let i=0;i<35;i++){
    try{const r=await request('/health');if(r.ok){ready=true;break;}}catch{}
    await delay(200);
  }
  assert.equal(ready,true,'servidor del emulador de la matriz no disponible');
  const expected={
    '/portal/users':[403,403,403,200],
    '/admin/presentation-qr':[403,403,403,200],
    '/portal/guards':[403,403,403,200],
    '/portal/guard-report':[403,403,403,200],
    '/portal/guard/shift':[403,403,200,403],
    '/portal/history':[403,403,200,200],
    '/portal/history.pdf':[403,403,200,200],
    '/portal/history.xlsx':[403,403,200,200],
    '/portal/qr':[200,200,200,200],
    '/portal/summary':[200,200,200,200]
  };
  for(const endpoint of Object.keys(expected))assert.equal((await request(endpoint)).status,401,endpoint+' sin sesión');
  for(const [ordinal,[kind,u]] of Object.entries(users).entries()){
   const login=await request('/portal/login',{body:{email:u.email,password}});
   assert.equal(login.status,200,kind);
   const cookie=login.headers.get('set-cookie')?.split(';')[0];
   assert.ok(cookie,kind);
   const profile=await (await request('/portal/me',{cookie})).json();
   assert.equal(profile.user.role,u.role,kind);
   if(kind==='student'||kind==='teacher'){
     const expectedKind=kind==='teacher'?'Docente':'Estudiante';
     assert.equal(profile.user.tipoUsuario,expectedKind);
   }else assert.equal(profile.user.tipoUsuario,undefined);
   for(const [endpoint,statuses] of Object.entries(expected)){
     const response=await request(endpoint,{cookie});
     assert.equal(response.status,statuses[ordinal],kind+' '+endpoint);
     if(endpoint==='/admin/presentation-qr' && response.ok){
       assert.match(response.headers.get('cache-control')||'',/no-store/);
       const data=await response.json();
       assert.deepEqual(Object.keys(data).sort(),['ok','qrDataUrl']);
       assert.match(data.qrDataUrl,/^data:image\/png;base64,/);
     }
     if(endpoint==='/portal/history' && response.ok){
       const rows=(await response.json()).data;
       assert.equal(rows.some(x=>x.name===marker),kind==='admin');
       const csv=historyCsv(rows);
       assert.ok(csv.includes('"'+String.fromCharCode(39)+'=2+3"'),'neutraliza fórmula en CSV');
       assert.equal(csv.includes(marker),kind==='admin');
     }
     if(endpoint==='/portal/history.xlsx' && response.ok){
       assert.match(response.headers.get('content-type')||'',/^application\/vnd\.openxmlformats-officedocument\.spreadsheetml\.sheet/);
       const zip=unzipSync(new Uint8Array(await response.arrayBuffer()));
       const sheet=strFromU8(zip['xl/worksheets/sheet1.xml']);
       assert.equal(sheet.includes(marker),kind==='admin');
       assert.ok(sheet.includes('=2+3'));
       assert.ok(!sheet.includes('<f>'));
     }
     if(endpoint==='/portal/history.pdf' && response.ok){
       assert.match(response.headers.get('content-type')||'',/^application\/pdf\b/);
       assert.equal(Buffer.from(await response.arrayBuffer()).subarray(0,5).toString(),'%PDF-');
     }
   }
   const demoInput={name:'Cuenta ficticia de demostracion',email:'demo-'+suffix+'@example.test',password,role:'member',tipoUsuario:'Estudiante',rut:'88888888-8',demonstration:true};
   if(kind==='admin'){
     const invalid=await request('/portal/users',{cookie,body:{...demoInput,demonstration:'true'}});
     assert.equal(invalid.status,400,'la etiqueta demo debe ser booleana');
     const created=await request('/portal/users',{cookie,body:demoInput});
     assert.equal(created.status,201,'alta demo autorizada');
     const demo=(await created.json()).user; createdFixtureIds.push(demo.uid);
     assert.equal(demo.demonstration,true);
     assert.equal((await db.ref('students/'+demo.uid+'/demonstration').get()).val(),true);
     const audit=await db.ref('adminAuditLog').orderByChild('entityId').equalTo(demo.uid).get();
     assert.ok(Object.values(audit.val()||{}).some(event=>event.action==='portal.user.create'&&event.demonstration===true&&event.actorId===u.uid));
     const list=await (await request('/portal/users',{cookie})).json();
     assert.ok(list.data.some(row=>row.uid===demo.uid&&row.demonstration===true));
   }else{
     assert.equal((await request('/portal/users',{cookie,body:demoInput})).status,403,'solo administracion puede registrar una cuenta demo');
   }
   if(kind==='guard'){
     assert.equal((await request('/portal/guard/shift/start',{cookie,body:{}})).status,201);
     const blocked=await request('/portal/logout',{cookie,body:{}});
     assert.equal(blocked.status,409);
     assert.equal((await blocked.json()).reason,'SHIFT_ACTIVE');
     assert.equal((await request('/portal/me',{cookie})).status,200);
     assert.equal((await (await request('/portal/guard/shift',{cookie})).json()).active,true);
     assert.equal((await request('/portal/guard/shift/end',{cookie,body:{}})).status,200);
   }
   const logOut=await request('/portal/logout',{cookie,body:{}});
   assert.equal(logOut.status,200);
   assert.equal((await request('/portal/me',{cookie})).status,401);
  }
 } finally {
  server?.kill();
  const ids=[...Object.values(users).map(v=>v.uid),...createdFixtureIds];
  if(ids.length)await auth.deleteUsers(ids);
  await db.ref().remove();await deleteApp(seed);
 }
});
