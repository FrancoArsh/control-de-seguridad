
import assert from 'node:assert/strict';
import test from 'node:test';
import { initializeApp,deleteApp } from 'firebase-admin/app';
import { getDatabase } from 'firebase-admin/database';
import { createAuthRate,trustedClientIp } from '../dist/auth-rate.js';
test('OBJ-09: cuota compartida, reinicio, 429 temporal y datos minimizados',async()=>{
 const host=process.env.FIREBASE_DATABASE_EMULATOR_HOST;
 assert.match(host||'',/^127\.0\.0\.1:\d+$/);
 const id='demo-auth-rate-'+Date.now(),opts={projectId:id,databaseURL:'http://'+host+'/?ns='+id};
 const a=initializeApp(opts,id+'-a'),b=initializeApp(opts,id+'-b');
 const db=getDatabase(a);
 let now=Date.now();
 const first=createAuthRate(db,'only-lab-key',()=>now),second=createAuthRate(getDatabase(b),'only-lab-key',()=>now);
 try{
  assert.equal(trustedClientIp('fake,left,1.0.0.0'),'unknown');
  assert.equal(trustedClientIp('::ffff:127.0.0.1'),'127.0.0.1');
  const options=['reset','127.0.0.1','Example+alias@example.test'];
  for(let i=0;i<3;i++)assert.equal((await (i%2?second:first).consume(...options)).allowed,true);
  const restarted=createAuthRate(db,'only-lab-key',()=>now);
  const blocked=await restarted.consume('reset','127.0.0.2','example+alias@example.test');
  assert.equal(blocked.allowed,false);assert.ok(blocked.retryAfter>0&&blocked.retryAfter<=900);
  assert.equal((await restarted.consume('reset','127.0.0.1','somebody.else@example.test')).allowed,true);
  const events=(await db.ref('securityEvents').get()).val();
  assert.equal(Object.values(events)[0].outcome,'blocked');
  assert.doesNotMatch(JSON.stringify(events),/example\.test|127\.0\.0/);
  now+=15*60_000;
  assert.equal((await second.consume(...options)).allowed,true);
 }finally{await db.ref().remove();await Promise.all([deleteApp(a),deleteApp(b)]);}
});
