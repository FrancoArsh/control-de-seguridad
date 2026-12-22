import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import express from 'express';
import { sampleHealth,summarize } from '../../scripts/monitor-health-obj15.mjs';

const require=createRequire(import.meta.url);
const {installMonitoring,createCachedProbe,percentile95}=require(process.env.OBJ15_BUILD || '../../dist/monitoring.js');
const delay=ms=>new Promise(resolve=>setTimeout(resolve,ms));

test('OBJ15 coalesces a timed out readiness check without generating more reads',async()=>{
 let calls=0, now=0, done;
 const check=createCachedProbe(()=>{calls++;return new Promise(r=>{done=r;});},()=>false,5,20,()=>now);
 assert.deepEqual(await Promise.all([check(),check(),check()]),[false,false,false]);
 assert.equal(calls,1);
 now+=10;
 assert.equal(await check(),false);
 assert.equal(calls,1);
 done(true);await delay(2);
});

test('OBJ15 readiness and metrics hide identifiers, exceptions and private URL data',async()=>{
 let configure=true,databaseOK=true,authOK=true;
 const now=Date.now(), logs=[], declaredToken='l'.repeat(48);
 const db={ref(p){
   if(p==='_readyProbe')return {get:async()=>{if(!databaseOK)throw Error('private-firebase-name');}};
   if(p==='.info/connected')return {once:async()=>({val:()=>databaseOK})};
   if(p.endsWith('Locks'))return {orderByKey:()=>({limitToFirst:()=>({get:async()=>({
     numChildren:()=>1,forEach:fn=>fn({key:'private-guard',val:()=>({owner:'private-owner',startedAt:now-130_000})})})
   })})};
   return {orderByChild:()=>({equalTo:()=>({limitToFirst:()=>({get:async()=>({numChildren:()=>1})})})})};
 }};
 const auth={getUser:async()=>{throw {code:authOK?'auth/user-not-found':'private-firebase-error'};}};
 const app=express();
 installMonitoring(app,db,auth,{isConfigured:()=>configure,token:declaredToken,cacheMs:0,emit:x=>logs.push(x)});
 app.get('/health',(_req,res)=>res.json({ok:true}));
 app.post('/validate',(_req,res)=>res.json({ok:true}));
 app.get('/portal/users/:id',(_req,res)=>res.status(500).json({ok:false}));
 const server=app.listen(0,'127.0.0.1');
 await new Promise(r=>server.once('listening',r));
 try{
   const at='http://127.0.0.1:'+server.address().port;
   assert.equal((await sampleHealth(at)).up,true);
   configure=false;
   const unconfigured=await fetch(at+'/ready');
   assert.equal(unconfigured.status,503);
   assert.deepEqual(await unconfigured.json(),{ok:false});
   configure=true;databaseOK=false;
   assert.equal((await fetch(at+'/ready')).status,503);
   databaseOK=true;authOK=false;
   assert.equal((await fetch(at+'/ready')).status,503);
   authOK=true;
   assert.equal((await fetch(at+'/validate',{method:'POST'})).status,200);
   const error=await fetch(at+'/portal/users/private-person?secret=private-arg',{headers:{'X-Request-ID':'private-provided'}});
   assert.match(error.headers.get('x-request-id'),/^[\da-f-]{36}$/);
   const anonymous=await fetch(at+'/internal/monitoring');assert.equal(anonymous.status,401);
   const response=await fetch(at+'/internal/monitoring',{headers:{authorization:'Bearer '+declaredToken}});
   const metrics=await response.json();
   assert.equal(metrics.ok,true); assert.equal(metrics.validationsApproved,1);
   assert.equal(metrics.http500,1);assert.equal(metrics.http503,3);
   assert.equal(metrics.pendingAudit,3);assert.equal(metrics.prolongedLocks,2);
   assert.ok(logs.some(x=>JSON.parse(x).route==='directory'));
   assert.doesNotMatch(JSON.stringify({logs,metrics}),/private-|Bearer|portal\/users/);
 }finally{await new Promise(r=>server.close(r));}
});

test('OBJ15 reports sampled uptime, P95, observed recovery and persistent-failure alert',async()=>{
 const points=[true,false,false,true,false,false,false].map((up,i)=>({at:'2026-12-01T00:0'+i+':00Z',up,latencyMs:10*(i+1)}));
 const result=summarize(points,new Date('2026-12-02T00:00:00Z'));
 assert.equal(result.observedChecks,7);
 assert.equal(result.sampleAvailabilityPct,100*2/7);
 assert.equal(result.successfulProbeP95Ms,40);
 assert.equal(result.meanObservedRecoveryMs,120000);
 assert.equal(result.alert,'persistent_failure');
 assert.equal(percentile95([1,2,3,4,100]),100);
 await assert.rejects(sampleHealth('https://example.org'),/Destino no permitido/);
 const fake=await sampleHealth('http://localhost:4000',{fetcher:async()=>new Response(JSON.stringify({ok:false}),{status:200,headers:{'content-type':'application/json'}})});
 assert.equal(fake.up,false);
});
