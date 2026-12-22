
import test from 'node:test';
import assert from 'node:assert/strict';
import { activeShiftForGuard } from '../../dist/shifts.js';
import { readHistoryPage } from '../../dist/history.js';
import { readGuardReport } from '../../dist/guard-report.js';

const snapshot=(value)=>({val:()=>value,exists:()=>value!=null,
 forEach(fn){for(const [key,row] of Object.entries(value||{}))fn({key,val:()=>row});}});
test('active shift pointer is checked against authoritative ownership; stale pointers fall back',async()=>{
 const paths=[];
 const db={ref(path){
   paths.push(path);
   if(path==='activeGuardShifts/g1')return {get:async()=>snapshot('pinned')};
   if(path==='guardShifts/pinned')return {get:async()=>snapshot({guardId:'g1',startTimestamp:12,active:true})};
   throw Error('unexpected '+path);
 }};
 assert.equal((await activeShiftForGuard(db,'g1')).id,'pinned');
 assert.deepEqual(paths,['activeGuardShifts/g1','guardShifts/pinned']);
 const stale={ref(path){
  if(path==='activeGuardShifts/g1')return {get:async()=>snapshot('foreign')};
  if(path==='guardShifts/foreign')return {get:async()=>snapshot({guardId:'other',active:true,startTimestamp:12})};
  assert.equal(path,'guardShifts');
  return {orderByChild(k){assert.equal(k,'guardId');return this;},equalTo(v){assert.equal(v,'g1');return this;},
    get:async()=>snapshot({closed:{guardId:'g1',active:false},own:{guardId:'g1',active:true,startTimestamp:20}})};
 }};
 assert.equal((await activeShiftForGuard(stale,'g1')).id,'own');
 assert.equal(await activeShiftForGuard(stale,'g1/other'),null);
});

function mock(data) {
 const reads={};
 return {reads,ref(path){
  let order='key',from=-Infinity,to=Infinity,toKey,limit=Infinity;
  const seg=path.split('/');
  const q={orderByChild(k){order=k;return q;},startAt(v){from=v;return q;},endAt(v,k){to=v;toKey=k;return q;},limitToLast(n){limit=n;return q;},
   async get(){
    reads[path]=(reads[path]||0)+1;
    let val=data;
    for(const key of seg)val=val?.[key];
    if(order==='key')return snapshot(val);
    const rows=Object.entries(val||{}).filter(([id,row])=>row[order]>=from&&(row[order]<to||row[order]===to&&(!toKey||id<=toKey)))
      .sort(([a,l],[b,r])=>l[order]-r[order]||(a<b?-1:1)).slice(-limit);
    return snapshot(Object.fromEntries(rows));
   }};
  return q;
 }};
}
test('history enriches known subject roles separately and never exposes staff entry to a same-ID member',async()=>{
 const data={students:{same:{name:'Miembro'}},guards:{same:{name:'Guardia'}},admins:{same:{name:'Admin'}},accessHistory:{
  one:{studentUid:'same',timestamp:100},two:{id:'same',subjectRole:'guard',timestamp:101},
  three:{id:'same',subjectRole:'admin',timestamp:102}}};
 const db=mock(data);
 const viewer={id:'admin',uid:'admin',role:'admin'};
 const admin=await readHistoryPage(db,viewer,{});
 assert.deepEqual(admin.data.map(r=>r.name),['Admin','Guardia','Miembro']);
 assert.deepEqual(db.reads,{accessHistory:1,'admins/same':1,'guards/same':1,'students/same':1});
 const member=await readHistoryPage(mock(data),{id:'same',uid:'same',role:'member'},{});
 assert.deepEqual(member.data.map(r=>r.key),['one']);
});

test('guard report shares overlapping reads without changing legacy attribution',async()=>{
 const db=mock({guards:{g1:{authUid:'a1'},g2:{authUid:'a2'}},guardShifts:{
  s1:{guardId:'g1',startTimestamp:10,endTimestamp:20},s2:{guardId:'g2',startTimestamp:15,endTimestamp:25}
 },accessHistory:{a:{guardId:'g1',shiftId:'s1',timestamp:20,authorized:true},
  b:{guardId:'g1',timestamp:20,authorized:true},
  c:{validatedById:'a2',timestamp:20,authorized:false},
  d:{guardId:'g2',shiftId:'s1',timestamp:21,authorized:true}}});
 const report=await readGuardReport(db,{limit:'2'});
 const m=Object.fromEntries(report.data.map(r=>[r.shiftId,r]));
 assert.equal(m.s1.approvedAccesses,1);assert.equal(m.s2.rejectedAccesses,1);
 assert.equal(m.s1.scanned,3);assert.equal(m.s2.scanned,4);
 assert.ok(m.s1.countsComplete&&m.s2.countsComplete);
 assert.deepEqual(db.reads,{guardShifts:1,guards:1,accessHistory:1});
});

test('enabled guard report hides archived and missing guards before pagination, preserving historical mode',async()=>{
 const guards={g1:{active:true},g2:{active:true},archived:{active:false}};
 const guardShifts={old:{guardId:'g1',startTimestamp:1,endTimestamp:2},newer:{guardId:'g2',startTimestamp:3,endTimestamp:4},gone:{guardId:'missing',startTimestamp:5,endTimestamp:6}};
 for(let i=0;i<110;i++) guardShifts['archived'+i]={guardId:'archived',startTimestamp:10+i,endTimestamp:11+i};
 const data={guards,guardShifts,accessHistory:{}};
 const raw=await readGuardReport(mock(data),{limit:'1'});
 assert.equal(raw.data[0].id,'archived');
 const first=await readGuardReport(mock(data),{limit:'1',enabledOnly:'true'});
 assert.deepEqual(first.data.map(v=>v.id),['g2']); assert.ok(first.nextCursor);
 assert.deepEqual(first.guardCounts,{total:3,active:2,inactive:1});
 const next=await readGuardReport(mock(data),{limit:'1',enabledOnly:'true',cursor:first.nextCursor});
 assert.deepEqual(next.data.map(v=>v.id),['g1']); assert.equal(next.nextCursor,null);
 assert.equal(Object.keys(data.guardShifts).length,113);
});
