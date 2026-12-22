import { readFile, writeFile } from 'node:fs/promises';
import { resolve, dirname, basename } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createHash } from 'node:crypto';
import { parse } from 'dotenv';
import { cert, initializeApp, deleteApp } from 'firebase-admin/app';
import { getAuth } from 'firebase-admin/auth';
import { getDatabase } from 'firebase-admin/database';
import { createRequire } from 'node:module';
const backend = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const { normalizeRut } = createRequire(import.meta.url)('../dist/registry.js');
const id = 'control-de-seguridad-b4fa7', url = 'https://' + id + '-default-rtdb.firebaseio.com/';
const args = Object.fromEntries(process.argv.slice(2).map(x => { const i = x.indexOf('='); return [x.slice(0,i),x.slice(i+1)]; }));
if (Object.keys(args).some(x => !['--project','--baseline'].includes(x)) ||
    args['--project']!==id || !process.env.LOCALAPPDATA ||
    process.env.FIREBASE_AUTH_EMULATOR_HOST || process.env.FIREBASE_DATABASE_EMULATOR_HOST) throw new Error('Vista de solo lectura; destino no confirmado.');
const cfg = parse(await readFile(resolve(backend,'.env')));
const service = JSON.parse(await readFile(resolve(backend, cfg.GOOGLE_APPLICATION_CREDENTIALS || 'serviceAccountKey.json'),'utf8'));
if (cfg.GCLOUD_PROJECT!==id || new URL(cfg.FIREBASE_DATABASE_URL).href!==url || service.project_id!==id) throw new Error('Credencial o proyecto no coinciden.');
const privateDir = resolve(process.env.LOCALAPPDATA,'ControlSeguridad','InventarioPrivado');
const app = initializeApp({projectId:id,databaseURL:url,credential:cert(service)});
const db = getDatabase(app), auth = getAuth(app);
const roles = [['member','students'],['guard','guards'],['admin','admins']];
const t = v => typeof v==='string' ? v.trim().toLowerCase() : '';
const q = v => {let s=String(v??'');if(/^\s*[=+\-@]/.test(s))s="'"+s;return '"'+s.replace(/"/g,'""')+'"';};
const counts = rows => Object.fromEntries([...new Set(rows)].sort().map(k=>[k,rows.filter(x=>x===k).length]));
const digest = value => createHash('sha256').update(JSON.stringify(value)).digest('hex');

try {
 const identities = new Map();
 for (let page; ; ) {
   const result = await auth.listUsers(1000,page);
   for (const u of result.users) identities.set(u.uid,{uid:u.uid,email:t(u.email),disabled:u.disabled,emailVerified:u.emailVerified});
   page=result.pageToken;
   if (!page) break;
 }
 const [mappingSnap,...profileSnaps]=await Promise.all([db.ref('portalProfiles').get(),...roles.map(([,coll])=>db.ref(coll).get())]);
 const mappings=mappingSnap.val()||{}, mappingByProfile=new Map();
 for(const [uid,m] of Object.entries(mappings)){
   if(!m?.role||!m?.id)continue;
   const path=m.role+'/'+m.id, values=mappingByProfile.get(path)||[];
   values.push(uid);mappingByProfile.set(path,values);
 }
 const profiles=roles.flatMap(([role,collection],i)=>Object.entries(profileSnaps[i].val()||{}).map(([key,p])=>{
   const mapped=mappingByProfile.get(role+'/'+key)||[];
   const hints=[...new Set([...mapped,p.authUid,key].filter(x=>identities.has(x)))];
   const authUid=hints.length===1?hints[0]:null;
   return {key,role,collection,name: typeof p.name==='string'?p.name.trim():'',email:t(p.email),registeredUid:p.authUid??null,
     hints,authUid,mapped,declaredRole:t(p.role),tipo:t(p.tipoUsuario),active:p.active??null,demo:p.demonstration===true,rut:normalizeRut(p.rut),rutPresent:!!p.rut};
 })).sort((a,b)=>(a.collection+'/'+a.key).localeCompare(b.collection+'/'+b.key));
 const byUid=counts(profiles.map(p=>p.authUid).filter(Boolean));
 const byRut=counts(profiles.map(p=>p.rut).filter(Boolean));
 const byProfileEmail=counts(profiles.map(p=>p.email||identities.get(p.authUid)?.email).filter(Boolean));
 const byAuthEmail=counts([...identities.values()].map(u=>u.email).filter(Boolean));
 const ownerEmail=t(process.env.PRIMARY_DIRECTORY_OWNER_EMAIL);
 if(!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(ownerEmail))throw new Error('Configura PRIMARY_DIRECTORY_OWNER_EMAIL en privado.');
 const demoAlias=(email)=>{const [local,host]=ownerEmail.split('@');return email.endsWith('@'+host)&&email.startsWith(local+'+')&&email.split('@')[0].length>local.length+1;};
 const inferredDemo=[];
 const rows=profiles.map((p,i)=>{
  const a=identities.get(p.authUid), m=mappings[p.authUid], email=a?.email||p.email;
  const displayRole=p.role==='admin'?'administrador':p.role==='guard'?'guardia':/^(profesor|docente|teacher)$/.test(p.tipo||p.declaredRole)?'docente':/^(estudiante|student|member)$/.test(p.tipo||p.declaredRole)?'estudiante':'miembro sin tipo';
  const explicit=!!a&&m?.id===p.key&&m.role===p.role&&p.registeredUid===a.uid;
  const enabled=!!a&&!a.disabled&&p.active!==false&&m?.active!==false;
  const protectedOwner=email===ownerEmail;
  const duplicates=!!(p.rut&&byRut[p.rut]>1 || p.authUid&&byUid[p.authUid]>1 || email&&(byProfileEmail[email]>1||byAuthEmail[email]>1));
  const inconsistent=p.hints.length>1||!!(m&&(m.id!==p.key||m.role!==p.role))||
    (p.role==='admin'&&p.declaredRole!=='admin')||!!(p.email&&a?.email&&p.email!==a.email);
  const legacyAdmin=p.role==='admin'&&enabled&&!explicit;
  const currentDemo=demoAlias(email)&&enabled&&displayRole!=='miembro sin tipo';
  const oldTest=/(?:\.(?:test|invalid|example|localhost)|@example\.(?:com|org|net))$/i.test(email);
  const tags=[];
  if(duplicates)tags.push('Registro duplicado');
  if(inconsistent||legacyAdmin)tags.push('Cuenta con rol inconsistente');
  if(!a&&p.hints.length===0)tags.push('Perfil sin Authentication');
  if(currentDemo)tags.push('Cuenta de demostración vigente');
  if(oldTest)tags.push('Cuenta antigua de prueba');
  if(protectedOwner&&enabled&&explicit)tags.push('Cuenta legítima habilitada');
  if(!tags.length)tags.push('Cuenta pendiente de revisión');
  const action=protectedOwner?'conservar':p.role==='admin'?'revisar en OBJ-02':duplicates||inconsistent?'revisar sin fusionar':
    currentDemo?'conservar demo':oldTest&&enabled?'candidata a desactivar':!a?'revisar perfil sin acceso':'revisar';
  if(currentDemo)inferredDemo.push({role:displayRole,enabled,explicit,strictAdminOk:p.role!=='admin'||explicit&&p.active===true&&m?.active===true});
  return {code:'CTA-'+String(i+1).padStart(3,'0'),identityKey:p.collection+'/'+p.key,uid:p.authUid,name:p.name,email,role:displayRole,
    enabled,explicit,protectedOwner,category:tags.join(' / '),action,needsHuman:!protectedOwner&&(p.role==='admin'||!currentDemo||duplicates||inconsistent), decision:''};
 });
 const matched=new Set(profiles.flatMap(r=>r.hints));
 for(const u of [...identities.values()].sort((a,b)=>a.uid.localeCompare(b.uid))){
  if(matched.has(u.uid))continue;
  rows.push({code:'CTA-'+String(rows.length+1).padStart(3,'0'),identityKey:'auth/'+u.uid,uid:u.uid,name:'',email:u.email,role:'sin perfil',
    enabled:!u.disabled,explicit:false,protectedOwner:u.email===ownerEmail,category:'Cuenta sin perfil',action:'revisar sin eliminar',needsHuman:true,decision:''});
 }
 const orphanMappings=Object.entries(mappings).filter(([uid,m])=>!identities.has(uid)||!profiles.some(p=>m?.role===p.role&&m?.id===p.key))
  .map(([uid,m])=>({uid,role:m?.role??null,id:m?.id??null,active:m?.active??null}));
 const snapshot={projectId:id,auth:[...identities.values()].sort((a,b)=>a.uid.localeCompare(b.uid)),
   profiles:profiles.map(({role,collection,key,registeredUid,authUid,active,declaredRole})=>({role,collection,key,registeredUid,authUid,active,declaredRole})),
   mappings:Object.keys(mappings).sort().map(uid=>({uid,id:mappings[uid]?.id??null,role:mappings[uid]?.role??null,active:mappings[uid]?.active??null})),
   activeAdminProtected:rows.some(x=>x.protectedOwner&&x.explicit&&x.enabled)};
 const fingerprint=digest(snapshot);
 const summary={profiles:profiles.length,auth:identities.size,authWithoutProfile:rows.filter(x=>x.category==='Cuenta sin perfil').length,
   profilesWithoutAuth:rows.filter(x=>x.category.includes('Perfil sin Authentication')).length,orphanMappings:orphanMappings.length,
   duplicateRows:rows.filter(x=>x.category.includes('Registro duplicado')).length,needsHuman:rows.filter(x=>x.needsHuman).length,
   categories:counts(rows.flatMap(x=>x.category.split(' / '))),actions:counts(rows.map(x=>x.action)),
   demo:inferredDemo,ownerProtected:snapshot.activeAdminProtected};
 const stamp=new Date().toISOString().replace(/[:.]/g,'-'), label='OBJ-03-revision-'+stamp;
 const backupFile=resolve(privateDir,label+'-respaldo-estado.json');
 await writeFile(backupFile,JSON.stringify({fingerprint,snapshot},null,2),{flag:'wx',mode:0o600});
 const copied=JSON.parse(await readFile(backupFile,'utf8'));
 if (digest(copied.snapshot)!==fingerprint)throw new Error('No se comprobó el respaldo del estado de las cuentas.');
 let comparison=null;
 if(args['--baseline']){
   const file=args['--baseline'];
   if(file!==basename(file)||!/^OBJ-03-revision-[\w.-]+-respaldo-estado\.json$/.test(file))throw new Error('Indica el nombre exacto del respaldo privado.');
   const old=JSON.parse(await readFile(resolve(privateDir,file),'utf8'));
   if(old.snapshot?.projectId!==id||digest(old.snapshot)!==old.fingerprint)throw new Error('El respaldo base no es íntegro.');
   const toIndex=(list,key)=>new Map(list.map(x=>[key(x),digest(x)]));
   const compare=(oldList,newList,getKey)=>{
     const a=toIndex(oldList,getKey),b=toIndex(newList,getKey);
     return {removed:[...a.keys()].filter(k=>!b.has(k)), added:[...b.keys()].filter(k=>!a.has(k)),changed:[...b.keys()].filter(k=>a.has(k)&&a.get(k)!==b.get(k))};
   };
   comparison={auth:compare(old.snapshot.auth,snapshot.auth,x=>x.uid),
     profiles:compare(old.snapshot.profiles,snapshot.profiles,x=>x.collection+'/'+x.key),
     mappings:compare(old.snapshot.mappings,snapshot.mappings,x=>x.uid)};
 }
 const csv=label+'.csv';
 await writeFile(resolve(privateDir,csv),'\uFEFFcodigo;rol;nombre;correo;activa;vinculo_explicito;clasificacion;propuesta;decision\r\n'+
   rows.map(x=>[x.code,x.role,x.name,x.email,x.enabled,x.explicit,x.category,x.action,x.decision].map(q).join(';')).join('\r\n')+'\r\n',{flag:'wx',mode:0o600});
 await writeFile(resolve(privateDir,label+'.json'),JSON.stringify({summary,rows,orphanMappings,comparison},null,2),{flag:'wx',mode:0o600});
 console.log(JSON.stringify({mode:'solo lectura',summary,csv,backup:basename(backupFile),fingerprint,
  comparison:comparison&&Object.fromEntries(Object.entries(comparison).map(([k,v])=>[k,{removed:v.removed.length,added:v.added.length,changed:v.changed.length}]))}));
} finally { await deleteApp(app); }
