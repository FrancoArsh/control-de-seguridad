
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { mkdtemp, readFile, readdir, unlink, rmdir } from 'node:fs/promises';
import { resolve, dirname, basename } from 'node:path';
import { tmpdir } from 'node:os';
import { randomBytes, randomUUID } from 'node:crypto';
import { initializeApp, deleteApp } from 'firebase-admin/app';
import { getDatabase } from 'firebase-admin/database';
import { getAuth } from 'firebase-admin/auth';
import { recoverPendingAccess } from '../dist/access-transaction.js';

const exec=promisify(execFile);
const dbHost=process.env.FIREBASE_DATABASE_EMULATOR_HOST, authHost=process.env.FIREBASE_AUTH_EMULATOR_HOST;
assert.match(dbHost||'',/^127\.0\.0\.1:\d+$/);
assert.match(authHost||'',/^127\.0\.0\.1:\d+$/);
const run=randomUUID().slice(0,8), source='demo-source-'+run, target='demo-target-'+run;
const url=id=>'http://'+dbHost+'/?ns='+id;
const a=initializeApp({projectId:source,databaseURL:url(source)},source);
const b=initializeApp({projectId:target,databaseURL:url(target)},target);
const key=randomBytes(32).toString('hex');
const dir=await mkdtemp(resolve(tmpdir(),'obj07-isolated-'));
assert.equal(dirname(resolve(dir)),resolve(tmpdir()));
assert.match(basename(dir),/^obj07-isolated-/);
const file=resolve(dir,'drill.encrypted.json');
const command=async (project,script,...args)=>{
 const {stdout}=await exec(process.execPath,['scripts/'+script,...args],{timeout:120000,
  env:{...process.env,GCLOUD_PROJECT:project,GOOGLE_CLOUD_PROJECT:project,FIREBASE_DATABASE_URL:url(project),BACKUP_ENCRYPTION_KEY:key,
   FIREBASE_SERVICE_ACCOUNT:'',GOOGLE_APPLICATION_CREDENTIALS:''}});
 return JSON.parse(stdout.trim());
};
const db=getDatabase(a), restored=getDatabase(b), aa=getAuth(a), ab=getAuth(b);
const now=Date.now(), lastDurableAt=now-5*60000;
const simulatedFailureAt=now;
const oldPassword='Synthetic-Only-'+run;
const member='member-'+run, staff='staff-'+run, admin='admin-'+run;
try{
 const rules=await readFile(new URL('../database.rules.json',import.meta.url),'utf8');
 for(const ns of [source,target]){
  const res=await fetch('http://'+dbHost+'/.settings/rules.json?ns='+ns,{
   method:'PUT',headers:{Authorization:'Bearer owner','Content-Type':'application/json'},body:rules});
  assert.equal(res.status,200);
 }
 for(const uid of [member,staff,admin])await aa.createUser({uid,email:uid+'@example.test',password:oldPassword,emailVerified:true});
 const history={authorized:true,id:'shared',studentUid:'shared',timestamp:lastDurableAt,validationMode:'dynamic'};
 const pending={status:'pending',eventId:'restored-pending',event:{id:'shared',subjectRole:'guard',sessionId:'access',
  authorized:true,timestamp:lastDurableAt-20},attendance:{type:'entry',timestamp:lastDurableAt-20},
  nonceKey:'old-nonce',nonce:{usedAt:lastDurableAt-20,expiresAt:now+60000}};
 await db.ref().set({
  students:{shared:{active:true,authUid:member,name:'Estudiante sintético'}},
  guards:{shared:{active:true,authUid:staff,name:'Guardia sintético',pinHash:'NOT-TO-BACKUP'}},
  admins:{operator:{active:true,role:'admin',authUid:admin,name:'Admin sintético'}},
  portalProfiles:{[member]:{role:'member',id:'shared',active:true,sessionVersion:'old-session-key'},
   [staff]:{role:'guard',id:'shared',active:true},[admin]:{role:'admin',id:'operator',active:true}},
  accessHistory:{known:history,guardEvidence:{id:'shared',subjectRole:'guard',timestamp:lastDurableAt-40}},
  attendance:{access:{shared:{known:{type:'entry'}},'staff:guard:shared':{guardEvidence:{type:'entry'}}}},
  adminAuditLog:{known:{action:'audit-fixture',entityId:'shared',timestamp:lastDurableAt-50}},
  guardShifts:{shift:{guardId:'shared',startTimestamp:lastDurableAt-1000,active:true}},
  accessState:{shared:{inside:true,lastTimestamp:lastDurableAt,_usedQrNonces:{'old-nonce':{expiresAt:now+60000}}}},
  staffAccessState:{guard:{shared:{inside:true,lastTimestamp:lastDurableAt-20,_pendingAccess:pending}}},
  portalSessions:{'session-before-outage':{uid:member,id:'shared',role:'member',expiresAt:now+60000}},
  portalActiveSessions:{[member]:'session-before-outage'},dynamicQrNonces:{'old-nonce':{expiresAt:now+60000}},
  accessTokens:{shared:{token:'legacy-credential'}},directoryLocks:{profiles:{owner:'old-lock'}}
 });
 await command(source,'backup-rtdb.mjs','--project='+source,'--output='+dir,'--file='+basename(file));
 await db.ref('accessHistory/after-cut').set({authorized:true,id:'after-cut',timestamp:simulatedFailureAt-1000});
 const t=performance.now();
 const check=await command(target,'verify-backup-restore.mjs',file,source);
 const r=async p=>(await restored.ref(p).get()).val();
 assert.equal(check.authRecreatedDisabled,3);
 for(const uid of [member,staff,admin])assert.equal((await ab.getUser(uid)).disabled,true);
 assert.equal(check.relationships.brokenAuthLinks,0);
 assert.equal(check.relationships.brokenProfileLinks,0);
 assert.equal(check.relationships.brokenReverseLinks,0);
 assert.equal(check.relationships.shiftsWithoutGuard,0);
 assert.equal(check.relationships.invalidPending,0);
 assert.equal(check.relationships.pending,1);
 assert.equal(await r('guards/shared/pinHash'),null);
 assert.equal(await r('portalProfiles/'+member+'/sessionVersion'),null);
 assert.equal(await r('portalSessions'),null);
 assert.equal(await r('portalActiveSessions'),null);
 assert.equal(await r('accessTokens'),null);
 assert.equal(await r('dynamicQrNonces'),null);
 assert.equal(await r('accessState/shared/_usedQrNonces'),null);
 assert.equal(await recoverPendingAccess(restored),1);
 assert.equal(await recoverPendingAccess(restored),0);
 assert.equal(await r('accessHistory/restored-pending/subjectRole'),'guard');
 assert.equal(await r('dynamicQrNonces'),null,'no recrear nonce al recuperar una publicación');
 assert.equal(await r('accessHistory/known/timestamp'),lastDurableAt);
 assert.equal(await r('accessHistory/after-cut'),null);
 const rtoObservedMs=Math.round(performance.now()-t);
 const flags=['--project='+target,'--id='+member,'--role=member','--key-type=uid'];
 const plan=await command(target,'delete-personal-data.mjs',...flags);
 await assert.rejects(command(target,'delete-personal-data.mjs',...flags,'--confirm=true','--writers-stopped=true','--preview=incorrecta'));
 await command(target,'delete-personal-data.mjs',...flags,'--confirm=true','--writers-stopped=true','--preview='+plan.plan);
 assert.equal(await r('students/shared'),null);
 assert.equal(await r('accessHistory/known'),null);
 assert.equal(await r('attendance/access/shared'),null);
 assert.equal(await r('guards/shared/authUid'),staff);
 assert.equal(await r('accessHistory/guardEvidence/subjectRole'),'guard');
 assert.ok(await r('staffAccessState/guard/shared'));
 assert.ok(await r('attendance/access/staff:guard:shared'));
 assert.ok(await r('guardShifts/shift'));
 assert.equal((await ab.getUser(staff)).uid,staff);
 await assert.rejects(ab.getUser(member),{code:'auth/user-not-found'});
 console.log(JSON.stringify({scope:'Firebase Emulator Auth+RTDB',verified:true,collections:check.collections,
  authIdentitiesRestoredDisabled:3,recoveredPending:1,rtoObservedMs,
  rpoSimulatedWindowMs:simulatedFailureAt-lastDurableAt,missingPostBackupEvents:1,
  sameIdDifferentRolePreserved:true,productionRtoAndRpoVerified:false}));
} finally{
 await Promise.allSettled([db.ref().remove(),restored.ref().remove(),...([aa,ab].flatMap(auth=>[member,staff,admin].map(uid=>auth.deleteUser(uid))))]);
 await Promise.all([deleteApp(a),deleteApp(b)]);
 for(const name of await readdir(dir))await unlink(resolve(dir,name));
 await rmdir(dir);
}
