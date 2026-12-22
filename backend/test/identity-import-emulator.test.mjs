
import test from 'node:test';
import assert from 'node:assert/strict';
import {execFile} from 'node:child_process';
import {promisify} from 'node:util';
import {mkdtemp,mkdir,rmdir,unlink,readdir,writeFile,realpath} from 'node:fs/promises';
import {resolve} from 'node:path';
import {tmpdir} from 'node:os';
import {randomUUID} from 'node:crypto';
import {initializeApp,deleteApp} from 'firebase-admin/app';
import {getAuth} from 'firebase-admin/auth';
import {getDatabase} from 'firebase-admin/database';

test('importacion privada: informa filas, no escribe en preview, aplica solo el plan aprobado', {timeout:30000},async()=>{
 const project='demo-control-seguridad', host=process.env.FIREBASE_DATABASE_EMULATOR_HOST;
 assert.match(host||'',/^127\.0\.0\.1:\d+$/);
 assert.match(process.env.FIREBASE_AUTH_EMULATOR_HOST||'',/^127\.0\.0\.1:\d+$/);
 const local=await realpath(await mkdtemp(resolve(tmpdir(),'obj04-import-')));
 const privateDir=resolve(local,'ControlSeguridad','InventarioPrivado');
 await mkdir(privateDir,{recursive:true});
 const app=initializeApp({projectId:project,databaseURL:'http://'+host+'?ns='+project},'obj04-'+randomUUID());
 const db=getDatabase(app),auth=getAuth(app);
 const uid='A'+randomUUID(), person='P'+randomUUID();
 const adminEmail=uid.toLowerCase()+'@example.test',email=person.toLowerCase()+'+demo@example.test';
 const adminPath='admins/'+uid, memberPath='students/'+person;
 const run=async(...args)=>{
  const {stdout}=await promisify(execFile)(process.execPath,['scripts/identity-import.mjs','--project='+project,...args],{cwd:resolve(import.meta.dirname,'..'),env:{...process.env,LOCALAPPDATA:local}});
  return JSON.parse(stdout.trim());
 };
 const file='OBJ-04-emulator.json';
 try{
  await Promise.all([auth.createUser({uid,email:adminEmail,password:'LocalPassword1!'}),auth.createUser({uid:person,email,password:'LocalPassword2!'})]);
  await db.ref().update({[adminPath]:{name:'Administrador local',email:adminEmail,role:'admin',authUid:uid,active:true,rut:'95873624-K'},
   [memberPath]:{name:' Persona local ',email:email.toUpperCase(),role:'docente',rut:'12.345.678-5',demonstration:true,authUid:person,active:true},
   ['portalProfiles/'+uid]:{id:uid,role:'admin',active:true}, ['portalProfiles/'+person]:{id:person,role:'member',active:true}});
  const row={id:person,collection:'students',source:'registro_existente'};
  await writeFile(resolve(privateDir,file),JSON.stringify([{...row,rut:'95.873.624-k'},{...row,email:'not-the-owner@example.test'}]));
  const invalid=await run('--file='+file);
  assert.equal(invalid.errors,2);
  await assert.rejects(run('--file='+file,'--apply='+invalid.signature,'--actor='+uid,'--approval=emulator-only'));
  await writeFile(resolve(privateDir,file),JSON.stringify([row]));
  const preview=await run('--file='+file);
  assert.equal(preview.changes,1);
  assert.equal(preview.errors,0);
  assert.equal((await db.ref(memberPath+'/rut').get()).val(),'12.345.678-5');
  await db.ref(memberPath+'/name').set(' Otra persona ');
  await assert.rejects(run('--file='+file,'--apply='+preview.signature,'--actor='+uid,'--approval=emulator-only'));
  await db.ref(memberPath+'/name').set(' Persona local ');
  const applied=await run('--file='+file,'--apply='+preview.signature,'--actor='+uid,'--approval=emulator-only');
  assert.equal(applied.changed,1);
  const p=(await db.ref(memberPath).get()).val();
  assert.equal(p.email,email);
  assert.equal(p.rut,'12345678-5');
  assert.equal(p.demonstration,true);
  assert.equal(p.name,'Persona local');
 } finally{
  await Promise.allSettled([db.ref(adminPath).remove(),db.ref(memberPath).remove(),db.ref('portalProfiles/'+uid).remove(),db.ref('portalProfiles/'+person).remove(),auth.deleteUser(uid),auth.deleteUser(person)]);
  await deleteApp(app);
  for(const name of await readdir(privateDir)) await unlink(resolve(privateDir,name));
  await rmdir(privateDir);
  await rmdir(resolve(local,'ControlSeguridad'));
  await rmdir(local);
 }
});
