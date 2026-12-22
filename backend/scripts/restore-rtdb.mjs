import fs from 'node:fs/promises';
import { isDeepStrictEqual } from 'node:util';
import { deleteApp } from 'firebase-admin/app';
import { createDatabaseClient,argsFor } from './firebase-runtime.mjs';
import { decryptBackup } from './backup-crypto.mjs';
import { validateBackup,relationshipReport,excluded,ok,sha } from './backup-model.mjs';

const args=argsFor(['file','project','source-project','apply','preview','replace','writers-stopped']);
const apply=args.get('apply')==='true', replace=args.get('replace')==='true', file=args.get('file');
ok(file&&args.get('source-project')&&args.get('project'),'Se exige archivo, proyecto de origen y destino demo explícitos');
const envelope=JSON.parse(await fs.readFile(file,'utf8'));
ok(envelope.encrypted===true,'Se exige respaldo autenticado y cifrado');
const backup=validateBackup(decryptBackup(envelope));
ok(backup.projectId===args.get('source-project'),'El origen del archivo no coincide');
const {app,db,projectId,emulator,databaseURL}=createDatabaseClient('restore',
 {expectedProject:args.get('project'),explicit:true,write:apply,isolatedWrite:true});
try{
 ok(emulator,'La restauración sólo se ejecuta en un emulador demo local');
 const current=(await db.ref().get()).val()||{};
 const plan=sha({source:backup.integrity,projectId,databaseURL,replace,current:sha(current)});
 const expected=relationshipReport(backup.collections,backup.authUsers,backup.authUsersSkipped);
 const summary={source:backup.projectId,target:projectId,redacted:true,collections:backup.counts,relationships:expected,plan,
  generatedAt:backup.generatedAt,captureCompletedAt:backup.captureCompletedAt,empty:Object.keys(current).length===0,
  authInventoryOnly:true,excluded};
 if(!apply){console.log(JSON.stringify({ok:true,mode:'preview',...summary}));process.exitCode=0;}
 else{
   ok(args.get('preview')===plan&&args.get('writers-stopped')==='true','Se exige previsualización vigente y escritores detenidos');
   ok(summary.empty||replace,'El destino no está vacío; se exige --replace=true desde la previsualización');
   const t=performance.now();
   const receipt=db.ref('adminAuditLog').push().key;
   const updates={...backup.collections,...Object.fromEntries(excluded.map(k=>[k,null]))};
   await db.ref().update(updates);
   const actual=Object.fromEntries(await Promise.all(backup.scope.map(async k=>[k,(await db.ref(k).get()).val()||{}])));
   ok(isDeepStrictEqual(actual,backup.collections),'El contenido restaurado no coincide');
   ok(excluded.every(k=>!(k in actual))&&(await Promise.all(excluded.map(async k=>!(await db.ref(k).get()).exists()))).every(Boolean),'Regresó una sesión, token o bloqueo excluido');
   ok(isDeepStrictEqual(relationshipReport(actual,backup.authUsers,backup.authUsersSkipped),expected),'Diferencias de integridad referencial');
   await db.ref('adminAuditLog/'+receipt).set({action:'backup.restore',timestamp:Date.now(),sourceProject:backup.projectId,
      backupIntegrity:backup.integrity,scope:backup.scope});
   console.log(JSON.stringify({ok:true,mode:'apply',...summary,verified:true,elapsedMs:Math.round(performance.now()-t)}));
 }
}finally{await deleteApp(app);}
