import { deleteApp } from 'firebase-admin/app';
import { createDatabaseClient,argsFor } from './firebase-runtime.mjs';
import { sha, ok } from './backup-model.mjs';
const args=argsFor(['project','apply','as-of','preview','writers-stopped']);
const apply=args.get('apply')==='true';
const asOf=args.has('as-of')?Number(args.get('as-of')):Date.now();
ok(Number.isSafeInteger(asOf)&&asOf>0&&asOf<=Date.now()&&Date.now()-asOf<=600000,'Fecha de revisión vencida o inválida');
ok(!apply||args.has('as-of')&&args.get('writers-stopped')==='true'&&args.get('preview'),'Se exige vista previa y escritores detenidos');
const day=86400000;
const policy={accessHistory:{field:'timestamp',days:90},securityEvents:{field:'timestamp',days:90},
  adminAuditLog:{field:'timestamp',days:365},dynamicQrNonces:{field:'expiresAt',days:0},portalSessions:{field:'expiresAt',days:0}};
const {app,db,projectId}=createDatabaseClient('retention',{expectedProject:args.get('project'),explicit:true,write:apply});
try{
 const scans=await Promise.all(Object.entries(policy).map(async ([collection,{field,days}])=>{
  const raw=await db.ref(collection).orderByChild(field).startAt(1).endAt(asOf-days*day).limitToFirst(500).get();
  return [collection,raw.val()||{}];
 }));
 // Collect candidates only via existing indices, and hold open shifts, party mappings and audit-associated holds.
 const entries=scans.map(([collection,values])=>[collection,Object.entries(values).filter(([,v])=>v?.legalHold!==true&&v?.retentionHold!==true)]);
 const affected=Object.fromEntries(entries.map(([c,rows])=>[c,rows.length]));
 const plan=sha({projectId,asOf,entries});
 if(apply){
  ok(args.get('preview')===plan,'Los candidatos cambiaron. Repita la vista previa');
  const updates={};
  for(const [c,rows] of entries)for(const [id,value] of rows){
   updates[c+'/'+id]=null;
   if(c==='portalSessions'&&typeof value.uid==='string'&&value.uid&&!/[.#$\[\]/\u0000-\u001f\u007f]/.test(value.uid)){
     const active=await db.ref('portalActiveSessions/'+value.uid).get();
     if(active.val()===id)updates['portalActiveSessions/'+value.uid]=null;
   }
  }
  if(Object.keys(updates).length){
   updates['adminAuditLog/'+db.ref('adminAuditLog').push().key]={action:'retention.apply',timestamp:Date.now(),asOf,affected,plan};
   await db.ref().update(updates);
  }
 }
 console.log(JSON.stringify({ok:true,mode:apply?'apply':'preview',asOf,plan,affected,policy,cappedPerGroup:500,
   manual:['profiles','guardShifts','attendance','backups']}));
}finally{await deleteApp(app);}
