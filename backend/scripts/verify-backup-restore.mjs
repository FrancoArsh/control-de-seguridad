import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { getAuth } from 'firebase-admin/auth';
import { deleteApp } from 'firebase-admin/app';
import { createDatabaseClient } from './firebase-runtime.mjs';
import { validateBackup,excluded } from './backup-model.mjs';
import { decryptBackup } from './backup-crypto.mjs';

const [file,source]=process.argv.slice(2);
const host=process.env.FIREBASE_DATABASE_EMULATOR_HOST;
const project=process.env.RESTORE_DEMO_PROJECT || process.env.GCLOUD_PROJECT;
assert.match(project||'',/^demo-[a-z0-9-]+$/);
assert.match(host||'',/^(127\.0\.0\.1|localhost):\d+$/);
assert.ok(source && file,'Se exige archivo y origen explícito');
process.env.GCLOUD_PROJECT=process.env.GOOGLE_CLOUD_PROJECT=project;
process.env.FIREBASE_DATABASE_URL='http://'+host+'/?ns='+project;
const started=performance.now();
const backup=validateBackup(decryptBackup(JSON.parse(await fs.readFile(file,'utf8'))));
assert.equal(backup.projectId,source);
const {app,db}=createDatabaseClient('restore-drill',{expectedProject:project,explicit:true,isolatedWrite:true});
const call=(...args)=>{
 const p=spawnSync(process.execPath,[fileURLToPath(new URL('./restore-rtdb.mjs',import.meta.url)),
   '--file='+file,'--project='+project,'--source-project='+source,...args],{env:process.env,encoding:'utf8',timeout:120000});
 assert.equal(p.status,0,'Falló la operación de restauración aislada');
 return JSON.parse(p.stdout);
};
try{
 assert.equal((await db.ref().get()).exists(),false,'La prueba exige una base demo vacía');
 const preview=call();
 const applied=call('--preview='+preview.plan,'--apply=true','--writers-stopped=true');
 assert.equal(applied.verified,true);
 const authAvailable=Boolean(process.env.FIREBASE_AUTH_EMULATOR_HOST&&!backup.authUsersSkipped);
 let recreated=0;
 if(authAvailable){
  const auth=getAuth(app);
  assert.equal((await auth.listUsers(1)).users.length,0,'El proyecto Auth de la prueba debe estar vacío');
  for(const u of backup.authUsers){
   // Rebuild identity links without passwords, claims, providers, sessions or live email.
   await auth.createUser({uid:u.uid,disabled:true,...(u.email?{email:u.email}:{}),...(u.displayName?{displayName:u.displayName}:{})});
   assert.equal((await auth.getUser(u.uid)).disabled,true);recreated++;
  }
 }
 for(const k of excluded)assert.equal((await db.ref(k).get()).exists(),false);
 console.log(JSON.stringify({verified:true,scope:'isolated-RTDB',source,target:project,collections:Object.keys(backup.collections).length,
  historyRecords:backup.counts.accessHistory||0,relationships:applied.relationships,authRecreatedDisabled:recreated,
  rtoObservedMs:Math.round(performance.now()-started),rpoMeasured:false,captureCompletedAt:backup.captureCompletedAt}));
}finally{await deleteApp(app);}
