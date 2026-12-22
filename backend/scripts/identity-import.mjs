
import {readFile,writeFile,realpath,lstat} from 'node:fs/promises';
import {resolve,dirname,basename} from 'node:path';
import {fileURLToPath} from 'node:url';
import {createHash} from 'node:crypto';
import {parse} from 'dotenv';
import {cert,initializeApp,deleteApp} from 'firebase-admin/app';
import {getAuth} from 'firebase-admin/auth';
import {getDatabase} from 'firebase-admin/database';
import {inspectDirectory} from '../dist/identity-directory.js';
import {normalizeRut,collections} from '../dist/registry.js';
import {normalizeEmail} from '../dist/portal-auth.js';
import {withDirectoryOperation,withGuardOperation} from '../dist/guard-operation.js';
import {resolvePortalIdentity} from '../dist/portal-roles.js';
const backend=resolve(dirname(fileURLToPath(import.meta.url)),'..');
const primary='control-de-seguridad-b4fa7', url='https://'+primary+'-default-rtdb.firebaseio.com/';
const requireThat=(v,m)=>{if(!v)throw Error(m)};
const opts=Object.fromEntries(process.argv.slice(2).map(s=>{const i=s.indexOf('=');return [s.slice(0,i),s.slice(i+1)]}));
const dir=resolve(process.env.LOCALAPPDATA||'','ControlSeguridad','InventarioPrivado');
const file=opts['--file'], apply=opts['--apply'], project=opts['--project'];
const authHost=process.env.FIREBASE_AUTH_EMULATOR_HOST, dbHost=process.env.FIREBASE_DATABASE_EMULATOR_HOST;
const emu=project==='demo-control-seguridad';
const decode=b=>JSON.parse(b.toString('utf8').replace(/^\uFEFF/,''));
const digest=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex');
const write=async(prefix,x)=>{
 const f=prefix+'-'+new Date().toISOString().replace(/[:.]/g,'-')+'.json';
 await writeFile(resolve(dir,f),JSON.stringify(x,null,2),{mode:0o600,flag:'wx'});return f;
};
let app;
try{
 requireThat(process.env.LOCALAPPDATA&&Object.keys(opts).every(k=>['--project','--file','--apply','--actor','--approval'].includes(k)),'Argumentos invalidos');
 requireThat((await realpath(dir)).toLowerCase()===dir.toLowerCase(),'Carpeta privada invalida');
 requireThat(emu?[authHost,dbHost].every(h=>/^127\.0\.0\.1:\d+$/.test(h||'')):project===primary&&!authHost&&!dbHost,'Proyecto no confirmado');
 requireThat(!apply||file&&/^[0-9a-f]{64}$/.test(apply)&&opts['--actor']&&opts['--approval'],'Aplicar exige huella, actor y autorizacion');
 let input;
 if(file){
  requireThat(file===basename(file)&&/^OBJ-04-[\w.-]+\.json$/.test(file),'Usa un archivo OBJ-04 de la carpeta privada');
  const p=resolve(dir,file),info=await lstat(p);
  requireThat(info.isFile()&&!info.isSymbolicLink()&&info.size<=1024*1024,'Archivo privado invalido');
  input=decode(await readFile(p));
  requireThat(Array.isArray(input)&&input.length>0&&input.length<=250,'Se requieren entre 1 y 250 filas');
 }
 if(emu)app=initializeApp({projectId:project,databaseURL:'http://'+dbHost+'?ns='+project});
 else{
  const env=parse(await readFile(resolve(backend,'.env')));
  const key=decode(await readFile(resolve(backend,env.GOOGLE_APPLICATION_CREDENTIALS||'serviceAccountKey.json')));
  requireThat(env.GCLOUD_PROJECT===primary&&new URL(env.FIREBASE_DATABASE_URL).href===url&&key.project_id===primary,'Destino o credencial incorrectos');
  app=initializeApp({projectId:project,databaseURL:url,credential:cert(key)});
 }
 const db=getDatabase(app),auth=getAuth(app), pathFor=x=>collections[x.role]+'/'+x.id;
 const canonicalPatch=x=>{
  const patch={};
  if(x.rut&&x.profile.rut!==x.rut&&!x.issues.includes('rut_duplicado'))patch.rut=x.rut;
  if(x.linkOk&&x.authEmail&&!x.issues.includes('correo_duplicado')&&(!x.profile.email||x.email===x.authEmail)&&x.profile.email!==x.authEmail)patch.email=x.authEmail;
  if(x.name.length>=2&&x.name.length<=120&&x.profile.name!==x.name)patch.name=x.name;
  return patch;
 };
 const run=async()=>{
  const rows=await inspectDirectory(db,auth);
  if(!file){
   const summary={profiles:rows.length,active:rows.filter(x=>x.active).length,recoverable:rows.filter(x=>x.recoverable).length,
    activeDemo:rows.filter(x=>x.active&&x.demonstration).length,issues:{},activeIssues:{},activeIncomplete:0,archivedIncomplete:0,mechanical:0};
   for(const x of rows){
    if(x.issues.length)summary[x.active?'activeIncomplete':'archivedIncomplete']++;
    for(const k of x.issues){summary.issues[k]=(summary.issues[k]||0)+1;if(x.active)summary.activeIssues[k]=(summary.activeIssues[k]||0)+1;}
    if(Object.keys(canonicalPatch(x)).length)summary.mechanical++;
   }
   const report=await write('OBJ-04-inventario-privado',{summary,rows:rows.map(x=>({collection:collections[x.role],id:x.id,active:x.active,
    issues:x.issues,type:x.tipoUsuario,demonstration:x.demonstration,canonicalChanges:canonicalPatch(x)}))});
   console.log(JSON.stringify({mode:'inventory',summary,report}));return;
  }
  const index=new Map(rows.map(x=>[pathFor(x),x])),seen=new Set(),entries=[],errors=[];
  for(const [i,r] of input.entries()){
   const row=i+1, issues=[];
   if(!r||Array.isArray(r)||typeof r!=='object'){errors.push({row,issues:['fila_invalida']});continue;}
   if(Object.keys(r).some(k=>!['collection','id','source','reference','rut','email','name','memberType'].includes(k)))issues.push('campo_no_permitido');
   const path=r.collection+'/'+r.id,x=index.get(path),patch={};
   if(!x||seen.has(path))issues.push(x?'fila_repetida':'perfil_no_encontrado');
   seen.add(path);
   if(!['registro_existente','fuente_autorizada','demostracion'].includes(r.source))issues.push('fuente_invalida');
   if(r.source!=='registro_existente'&&(typeof r.reference!=='string'||r.reference.trim().length<4||r.reference.length>120))issues.push('referencia_requerida');
   if(x&&(r.source==='demostracion'&&!x.demonstration||r.source==='fuente_autorizada'&&x.demonstration))issues.push('fuente_no_coincide');
   if(x){
    if('rut' in r){
     const rut=normalizeRut(r.rut);
     if(!rut)issues.push('rut_invalido');
     else if(rows.some(y=>y!==x&&y.rut===rut))issues.push('rut_duplicado');
     else if(r.source==='registro_existente'&&rut!==x.rut)issues.push('rut_sin_fuente');
     else patch.rut=rut;
    }
    if('email' in r){
     const email=normalizeEmail(r.email);
     if(!email||!x.linkOk||email!==x.authEmail)issues.push('correo_no_asociado');
     else if(rows.some(y=>y!==x&&y.email===email))issues.push('correo_duplicado');
     else if(x.demonstration&&x.profile.email&&x.email!==email||r.source==='registro_existente'&&x.profile.email&&email!==x.email)issues.push('correo_inconsistente');
     else patch.email=email;
    }
    if('name' in r){
     const name=typeof r.name==='string'?r.name.trim():'';
     if(name.length<2||name.length>120||r.source==='registro_existente'&&name!==x.name)issues.push('nombre_invalido_o_sin_fuente');
     else patch.name=name;
    }
    if('memberType' in r){
     if(x.role!=='member'||!['Estudiante','Docente'].includes(r.memberType)||r.source==='registro_existente'&&r.memberType!==x.tipoUsuario)issues.push('tipo_no_autorizado');
     else{patch.tipoUsuario=r.memberType;patch.role=r.memberType.toLowerCase();}
    }
    if(!Object.keys(patch).length&&!issues.length&&r.source==='registro_existente')Object.assign(patch,canonicalPatch(x));
   }
   if(!Object.keys(patch).length&&!issues.length)issues.push('sin_cambios_normalizables');
   if(issues.length)errors.push({row,issues});
   else entries.push({row,path,uid:x.uid,active:x.active,source:r.source,reference:r.reference??null,
    before:Object.fromEntries(Object.keys(patch).map(k=>[k,x.profile[k]??null])),patch});
  }
  for(const f of ['rut','email']){
   const taken=new Set();
   for(const e of entries){const v=e.patch[f];if(!v)continue;if(taken.has(v))errors.push({row:e.row,issues:[f+'_duplicado_en_archivo']});taken.add(v);}
  }
  const signature=digest({project,entries,errors});
  const changes=entries.filter(e=>Object.keys(e.patch).some(k=>e.patch[k]!==e.before[k]));
  if(!apply){
   const report=await write('OBJ-04-previa-privada',{signature,entries,errors});
   console.log(JSON.stringify({mode:'preview',rows:input.length,changes:changes.length,errors:errors.length,signature,report}));return;
  }
  requireThat(!errors.length&&signature===apply,'Previsualizacion no coincide o contiene errores');
  const actor=await resolvePortalIdentity(db,opts['--actor']);
  requireThat(actor?.role==='admin','Actor no autorizado');
  const backup=await write('OBJ-04-respaldo-privado',{signature,changes,approval:opts['--approval']});
  requireThat(decode(await readFile(resolve(dir,backup))).signature===signature,'Respaldo no verificable');
  const updates={};
  for(const e of changes){
   const fields=Object.keys(e.patch).filter(k=>e.patch[k]!==e.before[k]);
   for(const k of fields)updates[e.path+'/'+k]=e.patch[k];
   updates['adminAuditLog/'+db.ref('adminAuditLog').push().key]={actorId:actor.uid,entityId:e.path.split('/')[1],entityType:e.path.split('/')[0],
    action:'portal.identity.import',timestamp:Date.now(),approvalRef:opts['--approval'],source:e.source,fields};
  }
  const guardIds=changes.filter(e=>e.path.startsWith('guards/')).map(e=>e.path.split('/')[1]).sort();
  const writeUnderGuards=i=>i===guardIds.length?db.ref().update(updates):withGuardOperation(db,guardIds[i],'identity-import',()=>writeUnderGuards(i+1));
  if(changes.length)await writeUnderGuards(0);
  for(const e of changes){const p=(await db.ref(e.path).get()).val();requireThat(Object.entries(e.patch).every(([k,v])=>p?.[k]===v),'Cambio no confirmado');}
  console.log(JSON.stringify({mode:'applied',changed:changes.length,backup}));
 };
 if(apply)await withDirectoryOperation(db,run);else await run();
}catch(e){console.error(e?.message?.match(/^[\w :.,-]{1,180}$/)?e.message:'Error de operacion privada');process.exitCode=1;}
finally{if(app)await deleteApp(app);}
