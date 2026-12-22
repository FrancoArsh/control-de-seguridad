
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {resolve} from 'node:path';
import {pathToFileURL} from 'node:url';
import {initializeApp,deleteApp} from 'firebase-admin/app';
import {getDatabase} from 'firebase-admin/database';

const host=process.env.FIREBASE_DATABASE_EMULATOR_HOST;
assert.match(host||'',/^127\.0\.0\.1:\d+$/,'Requiere RTDB Emulator en loopback');
const baseline=process.argv[2];
const versions=[...(baseline ? [['base',resolve(baseline)]] : []),['actual',resolve('dist')]];
const rules=await readFile(new URL('../database.rules.json',import.meta.url),'utf8');
const stat=x=>{
 const s=[...x].sort((a,b)=>a-b), quant=q=>s.length?Number(s[Math.max(0,Math.ceil(q*s.length)-1)].toFixed(2)):null;
 return {n:s.length,mediana:quant(.5),p95:quant(.95),p99:quant(.99),max:quant(1)};
};
const statCounts=(x)=>Object.fromEntries(Object.entries(x).map(([name,stats])=>[name,stat(stats)]));
function recorder(db){
 const sample={},reads={consultas:0,nodosSuperiores:0};
 function add(key,t){(sample[key]??=[]).push(performance.now()-t)}
 function wrap(target,path){
  return new Proxy(target,{get(obj,key){
   const fn=Reflect.get(obj,key,obj);
   if(typeof fn!=='function')return fn;
   if(['orderByChild','equalTo','startAt','endAt','limitToFirst','limitToLast','child','orderByKey'].includes(key)){
    return (...args)=>wrap(fn.apply(obj,args),key==='child'?path+'/'+args[0]:path);
   }
   if(key==='get')return async(...args)=>{
    const t=performance.now(),snap=await fn.apply(obj,args);
    reads.consultas++;reads.nodosSuperiores+=snap.numChildren();
    add(path.startsWith('guardShifts')||path.startsWith('activeGuardShifts')?'lectura_turno':
      /^(students|guards|admins)\//.test(path)?'lectura_perfil':'otras_lecturas',t);
    return snap;
   };
   if(key==='update'||key==='transaction'||key==='set')return async(...args)=>{
    const t=performance.now(); let result; try{result=await fn.apply(obj,args)}catch(e){console.error('benchmark synthetic failure',key,path,e.message);throw e;}
    const publication=key==='update'&&path===''&&Object.keys(args[0]||{}).some(p=>p.startsWith('accessHistory/'));
    add(publication?'publicacion_historial_auditoria':key==='transaction'?'transaccion':'otra_escritura',t);return result;
   };
   return fn.bind(obj);
  }});
 }
 return {db:{ref:(path='')=>wrap(path ? db.ref(path) : db.ref(),path)},reads,sample};
}
const hex=i=>i.toString(16).padStart(32,'0');
const buckets=[{records:1000,entries:100},{records:8401,entries:396}];
for(const {records,entries} of buckets) for(const [label,dir] of versions) {
 const version=await Promise.all(['history','guard-report','shifts','access-transaction'].map(name=>import(pathToFileURL(resolve(dir,name+'.js')).href)));
 const [history,report,shifts,qr]=version.map(m=>m.default ?? m);
 const ns='demo-obj13-'+label+'-'+records+'-'+process.pid;
 const app=initializeApp({projectId:ns,databaseURL:'http://'+host+'/?ns='+ns},ns),db=getDatabase(app);
 try{
  const response=await fetch('http://'+host+'/.settings/rules.json?ns='+ns,{method:'PUT',headers:{Authorization:'Bearer owner','Content-Type':'application/json'},body:rules});
  assert.equal(response.status,200);
  const stamp=Date.now()-records-2000;
  const user={}
  for(let i=0;i<entries;i++)user['p'+i]={active:true,name:'Persona demo '+i};
  await db.ref().set({guards:{g1:{name:'Guardia uno'},g2:{name:'Guardia dos'}},students:user});
  const closed={};
  for(const g of ['g1','g2'])for(let i=0;i<300;i++)closed[g+'-'+i]={guardId:g,startTimestamp:stamp-i-1000,endTimestamp:stamp-i-999,active:false};
  await db.ref('guardShifts').set(closed);
  const s1=await shifts.startShift(db,'g1','g1','bench');
  const s2=await shifts.startShift(db,'g2','g2','bench');
  // Simulate previously opened simultaneous shifts; direct pointer still checks authoritative rows.
  await db.ref().update({['guardShifts/'+s1.id+'/startTimestamp']:stamp,['guardShifts/'+s2.id+'/startTimestamp']:stamp});
  const fixtures={};
  for(let i=0;i<records;i++){
   const first=i%2===0;
   fixtures['h'+i.toString().padStart(5,'0')]={timestamp:stamp+i,guardId:first?'g1':'g2',
    ...(i%7?{shiftId:first?s1.id:s2.id}:{}),studentUid:'p'+i%entries,authorized:i%3!==0,validationMode:'dynamic'};
  }
  await db.ref('accessHistory').set(fixtures);
  const tp=recorder(db),ta=recorder(db),hr=recorder(db),rr=recorder(db);
  const times={turno:[],historial:[],reporte:[],validacionOperativa:[]};
  const guardIds=['g1','g2'];
  for(let i=0;i<20;i++){
   const started=performance.now();assert.ok(await shifts.activeShiftForGuard(tp.db,guardIds[i%2]));
   times.turno.push(performance.now()-started);
  }
  for(let i=0;i<4;i++){
   const started=performance.now(),res=await history.readHistoryPage(hr.db,{uid:'demo',id:'demo',role:'admin'},{limit:'100',to:String(stamp+records)});
   assert.equal(res.data.length,100);times.historial.push(performance.now()-started);
  }
  for(let i=0;i<3;i++){
   const started=performance.now(),res=await report.readGuardReport(rr.db,{limit:'2'});
   assert.equal(res.data.length,2);
   assert.ok(res.data.every(x=>x.countsComplete));
   assert.equal(res.data.reduce((acc,x)=>acc+x.totalAccesses,0),records);
   times.reporte.push(performance.now()-started);
  }
  const good=[],bad=[];
  for(let i=0;i<entries;i+=2){
   await Promise.all(guardIds.map(async(g,j)=>{
    const k=i+j,started=performance.now(),now=Date.now();
    try{
     const shift=await shifts.activeShiftForGuard(ta.db,g);
     const out=await qr.commitDynamicAccess(ta.db,{userId:'p'+k,nonce:hex(k),eventId:'bench-'+k,issuedAt:now,expiresAt:now+60000,
      audit:{guardId:g,shiftId:shift.id,validatedById:g},type:'entry',sessionId:'demo-obj13',cooldownMs:15000});
     if(out.ok)good.push(k);else bad.push(out.reason);
    }catch(e){bad.push(e.constructor.name)}
    times.validacionOperativa.push(performance.now()-started);
   }));
  }
  const snapshot=await db.ref('accessHistory').get();
  const added=Object.entries(snapshot.val()||{}).filter(([id])=>id.startsWith('bench-')).map(([,ev])=>ev.id);
  const duplicates=added.length-new Set(added).size;
  const lost=good.filter(k=>!added.includes('p'+k)).length;
  console.log(JSON.stringify({version:label,historyFixtures:records,guardFixtures:600,validationCount:entries,concurrentGuards:2,
   milliseconds:statCounts(times),fibraMs:Object.fromEntries(Object.entries({turnos:tp,historial:hr,reporte:rr,validacion:ta}).map(([k,v])=>[k,statCounts(v.sample)])),
   lecturas:{turnos:tp.reads,historial:hr.reads,reporte:rr.reads,validacion:ta.reads},accepted:good.length,errors:bad,duplicates,confirmedLost:lost,
   excludes:['Firebase Auth','middleware de sesión','HTTP','cámara']}));
  assert.equal(bad.length,0);assert.equal(duplicates,0);assert.equal(lost,0);
 }finally{
  await db.ref().remove();await deleteApp(app);
 }
}
