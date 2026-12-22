import { eraseVisitor } from './visitor-erasure.mjs';
import { deleteApp } from 'firebase-admin/app';
import { getAuth } from 'firebase-admin/auth';
import { createDatabaseClient,argsFor } from './firebase-runtime.mjs';
import { ok,sha } from './backup-model.mjs';

const args=argsFor(['project','id','role','key-type','confirm','writers-stopped','preview']);
const id=args.get('id'),confirm=args.get('confirm')==='true';
const key=v=>typeof v==='string'&&v.length>0&&Buffer.byteLength(v,'utf8')<=768&&!/[.#$\[\]/\u0000-\u001f\u007f]/.test(v);
const visitor=/^manual-[a-f0-9]{64}$/.test(id||'');
const role=args.get('role'), keyType=args.get('key-type');
ok(key(id),'Indique --id válido');
ok(!confirm || args.get('writers-stopped')==='true'&&args.get('preview'),'Detenga escritores y confirme la vista previa con --writers-stopped=true y --preview');
ok(visitor ? !role&&!keyType : ['member','guard','admin'].includes(role)&&['profile','uid'].includes(keyType),'Indique rol y tipo de identificador explícitos');
const {app,db,projectId,emulator}=createDatabaseClient('personal-data-delete',
 {expectedProject:args.get('project'),explicit:true,write:confirm,isolatedWrite:confirm});
try{
 if(visitor){
   const result=await eraseVisitor(app,db.ref(),id,confirm,{projectId,expected:args.get('preview')});
   console.log(JSON.stringify(result));
 }else{
   const group={member:'students',guard:'guards',admin:'admins'}[role];
   const raw=async k=>(await db.ref(k).get()).val();
   const auth=getAuth(app);
   const [links,students,guards,admins]=await Promise.all(['portalProfiles','students','guards','admins'].map(raw));
   const inventories={students:students||{},guards:guards||{},admins:admins||{}};
   const byUid=links||{};
   const target=keyType==='uid'?byUid[id]?.role===role?byUid[id].id:null:id;
   ok(key(target),'No hay vínculo inequívoco entre UID y rol');
   const p=inventories[group][target];
   ok(p,'No existe la ficha seleccionada');
   const possible=Object.entries(byUid).filter(([,m])=>m?.role===role&&m?.id===target).map(([uid])=>uid);
   if(p.authUid)possible.push(p.authUid);
   const uniques=[...new Set(possible)];
   ok(uniques.length<=1&&uniques.every(key),'Vínculo ambiguo; no se borra');
   const uid=uniques[0]||null;
   ok(keyType!=='uid'||uid===id,'El vínculo cambió');
   if(uid){
    ok(!byUid[uid]||byUid[uid].role===role&&byUid[uid].id===target,'El UID está ligado a otra persona');
    ok(!Object.entries(inventories).some(([c,profiles])=>Object.entries(profiles).some(([k,p])=>(c!==group||k!==target)&&p?.authUid===uid)),
      'Otro perfil comparte esa cuenta Auth');
   }
   // No deletions if the same guard still has an operational shift.
   if(role==='guard'){
    const shifts=(await db.ref('guardShifts').orderByChild('guardId').equalTo(target).get()).val()||{};
    ok(!Object.values(shifts).some(s=>s?.active!==false&&!s?.endTimestamp),'Cierre el turno antes de borrar la ficha');
   }
   const state=role==='member'?'accessState/'+target:'staffAccessState/'+role+'/'+target;
   ok(!(await raw(state+'/_pendingAccess')),'Recupere la auditoría pendiente antes de borrar');
   const affected={}, updates={};
   const add=(k,bucket)=>{updates[k]=null;affected[bucket]=(affected[bucket]||0)+1};
   add(group+'/'+target,'profiles');
   if(await raw(state))add(state,'accessState');
   if(role==='member'&&await raw('accessTokens/'+target))add('accessTokens/'+target,'legacyCredentials');
   if(uid&&byUid[uid])add('portalProfiles/'+uid,'bindings');
   if(uid&&await raw('portalActiveSessions/'+uid))add('portalActiveSessions/'+uid,'sessions');
   const authAvailable=!emulator||Boolean(process.env.FIREBASE_AUTH_EMULATOR_HOST);
   if(uid&&authAvailable){
    const sessions=(await db.ref('portalSessions').get()).val()||{};
    for(const [k,v] of Object.entries(sessions))if(v?.uid===uid&&v.role===role&&v.id===target)add('portalSessions/'+k,'sessions');
   }
   const history=(await db.ref('accessHistory').orderByChild(role==='member'?'studentUid':'id').equalTo(target).get()).val()||{};
   for(const [k,v] of Object.entries(history)){
    const match=role==='member'?v?.studentUid===target&&!v.subjectRole:v?.subjectRole===role&&v.id===target;
    if(match)add('accessHistory/'+k,'history');
   }
   // Read session keys, not all other people's attendance payloads.
   const endpoint=new URL(app.options.databaseURL);
   endpoint.pathname='/attendance.json';endpoint.searchParams.set('shallow','true');
   const token=emulator?'owner':(await app.options.credential.getAccessToken()).access_token;
   const response=await fetch(endpoint,{headers:{Authorization:'Bearer '+token},redirect:'error'});
   ok(response.ok,'No se pudieron inventariar las sesiones de asistencia');
   const attendanceId=role==='member'?target:'staff:'+role+':'+target;
   for(const s of Object.keys(await response.json()||{})){
    if((await db.ref('attendance/'+s+'/'+attendanceId).limitToFirst(1).get()).exists())add('attendance/'+s+'/'+attendanceId,'attendance');
   }
   let account=null;
   if(uid&&authAvailable){
     try{account=await auth.getUser(uid);}catch(e){if(e.code!=='auth/user-not-found')throw e;}
   }
   if(uid&&!authAvailable)ok(!confirm,'Con un UID se requiere también un Auth aislado');
   const exclusions=['auditoría administrativa','turnos históricos','excepciones por RUT sin vínculo inequívoco','eventos antiguos de rol no identificado'];
   const plan=sha({projectId,role,keyType,id,target,uid,old:p,auth:account?{uid:account.uid,disabled:account.disabled}:null,paths:Object.keys(updates).sort()});
   if(confirm){
    ok(plan===args.get('preview'),'La vista previa no coincide');
    if(account){await auth.updateUser(uid,{disabled:true});await auth.revokeRefreshTokens(uid);}
    updates['adminAuditLog/'+db.ref('adminAuditLog').push().key]={action:'personal_data.delete',entityType:role,
      timestamp:Date.now(),plan,counts:affected,authAction:account?'disabled-and-revoked':'none'};
    await db.ref().update(updates);
    if(account)await auth.deleteUser(uid);
    ok(!(await raw(group+'/'+target))&&!(await raw(state)),'La baja no se pudo comprobar');
   }
   console.log(JSON.stringify({ok:true,mode:confirm?'apply':'preview',plan,role,affected,auth:account?'delete':uid&&!authAvailable?'not-inspected':'none',exclusions}));
 }
}finally{await deleteApp(app);}
