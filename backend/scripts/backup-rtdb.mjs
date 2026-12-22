import fs from 'node:fs/promises';
import path from 'node:path';
import { deleteApp } from 'firebase-admin/app';
import { getAuth } from 'firebase-admin/auth';
import { createDatabaseClient, argsFor } from './firebase-runtime.mjs';
import { encryptBackup, decryptBackup } from './backup-crypto.mjs';
import { collections, sanitize, manifest, validateBackup, counts, relationshipReport, ok, sha } from './backup-model.mjs';

const args=argsFor(['project','output','file','collections','encrypt']);
const project=args.get('project');
const outputDir=path.resolve(args.get('output')||process.env.BACKUP_OUTPUT_DIR||'./backups');
const filename=args.get('file')||'rtdb-'+new Date().toISOString().replace(/[:.]/g,'-')+'.json';
const scope=args.get('collections')?.split(',').map(x=>x.trim())||collections;
ok(scope.length>0&&new Set(scope).size===scope.length&&scope.every(x=>collections.includes(x)),'Colecciones no autorizadas');
ok(filename===path.basename(filename)&&/^[\w.-]+\.json$/.test(filename),'Nombre de archivo no válido');
ok(!args.has('encrypt')||args.get('encrypt')==='true','El respaldo permanente debe estar cifrado');
encryptBackup({ keyCheck:true });
const {app,db,projectId,emulator}=createDatabaseClient('backup',{expectedProject:project,explicit:true});
const captureStartedAt=new Date().toISOString();
try {
 const snapshot=async()=>Object.fromEntries(await Promise.all(scope.map(async k=>[k,sanitize((await db.ref(k).get()).val()||{})])));
 const authUsers=[];
 const authUsersSkipped=emulator&&!process.env.FIREBASE_AUTH_EMULATOR_HOST;
 const data=await snapshot();
 if(!authUsersSkipped){
  const auth=getAuth(app);
  for(let pageToken;;){
   const page=await auth.listUsers(1000,pageToken);
   for(const u of page.users)authUsers.push({uid:u.uid,email:u.email||null,disabled:u.disabled,displayName:u.displayName||null,
     emailVerified:u.emailVerified,createdAt:u.metadata.creationTime||null,lastSignInAt:u.metadata.lastSignInTime||null,
     providers:[...new Set(u.providerData.map(p=>p.providerId))].sort()});
   pageToken=page.pageToken;if(!pageToken)break;
  }
 }
 ok(sha(data)===sha(await snapshot()),'El estado cambió durante la captura; reintente en una ventana estable');
 const captureCompletedAt=new Date().toISOString();
 const result=validateBackup(manifest({schemaVersion:3,generatedAt:new Date().toISOString(),captureStartedAt,captureCompletedAt,
  projectId,redacted:true,scope,counts:counts(data),collections:data,authUsers,authUsersSkipped}));
 const outputPath=path.join(outputDir,filename);
 await fs.mkdir(outputDir,{recursive:true,mode:0o700});
 await fs.writeFile(outputPath,JSON.stringify(encryptBackup(result)),{encoding:'utf8',mode:0o600,flag:'wx'});
 const confirmed=validateBackup(decryptBackup(JSON.parse(await fs.readFile(outputPath,'utf8'))));
 ok(confirmed.integrity===result.integrity,'El archivo escrito no coincide con el respaldo');
 console.log(JSON.stringify({ok:true,outputPath,project:projectId,encrypted:true,redacted:true,authUsers:authUsers.length,
   authUsersSkipped,counts:result.counts,relationships:relationshipReport(data,authUsers,authUsersSkipped),captureCompletedAt}));
} finally { await deleteApp(app); }
