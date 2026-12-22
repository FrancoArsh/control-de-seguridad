import test from 'node:test';
import assert from 'node:assert/strict';
import { setTimeout as delay } from 'node:timers/promises';
import { initializeApp, deleteApp } from 'firebase-admin/app';
import { getDatabase } from 'firebase-admin/database';
import { withGuardOperation, GuardOperationBusy } from '../dist/guard-operation.js';
import { commitDynamicAccess } from '../dist/access-transaction.js';
import { endShift } from '../dist/shifts.js';

test('two backend clients serialize access, closure and guard revocation', { timeout: 30000 }, async () => {
  const host = process.env.FIREBASE_DATABASE_EMULATOR_HOST;
  assert.match(host || '', /^(127\.0\.0\.1|localhost):\d+$/);
  const projectId = `demo-guard-lock-${Date.now()}`;
  const config = { projectId, databaseURL: `http://${host}?ns=${projectId}` };
  const first = initializeApp(config, `${projectId}-1`), second = initializeApp(config, `${projectId}-2`);
  const db = getDatabase(first), other = getDatabase(second);
  const command = nonce => ({ userId: 'person', nonce, eventId: nonce, type: 'entry', sessionId: 'test',
    cooldownMs: 0, issuedAt: Date.now(), expiresAt: Date.now() + 60000, audit: { guardId: 'guard', shiftId: 'shift' } });
  try {
    await db.ref().set({ students: { person: { active: true } }, guards: { guard: { active: true } },
      guardShifts: { shift: { guardId: 'guard', active: true, startTimestamp: 1 } } });
    let release, reached;
    const gate = new Promise(resolve => { release = resolve; });
    const entered = new Promise(resolve => { reached = resolve; });
    const paused = { ref(path) {
      if (path !== 'students/person') return db.ref(path);
      return { async get() { reached(); await gate; return db.ref(path).get(); } };
    } };
    const access = commitDynamicAccess(paused, command('first'));
    await entered;
    let closed = false, revoked = false;
    const closing = endShift(other, 'guard', 'shift', 'admin').then(value => { closed = true; return value; });
    const revoking = withGuardOperation(other, 'guard', 'disable', async () => {
      await other.ref('guards/guard/active').set(false); revoked = true;
    });
    await delay(150);
    assert.equal(closed, false); assert.equal(revoked, false);
    assert.equal(await withGuardOperation(other, 'another', 'independent', async () => 'ok'), 'ok');
    release();
    assert.equal((await access).ok, true);
    const closure = await closing;
    await revoking;
    assert.ok(closure.endTimestamp >= (await db.ref('accessHistory/first/timestamp').get()).val());
    assert.equal((await commitDynamicAccess(other, command('after-disable'))).reason, 'guard disabled');
    await db.ref('guards/guard/active').set(true);
    assert.equal((await commitDynamicAccess(other, command('after-close'))).reason, 'GUARD_NOT_ON_SHIFT');
    await assert.rejects(withGuardOperation(db, 'guard', 'failure', async () => { throw new Error('Injected'); }), /Injected/);
    assert.equal((await db.ref('guardOperationLocks/guard').get()).exists(), false);
    await db.ref('guardOperationLocks/guard').set({ owner: 'orphan', startedAt: 1, operation: 'crashed' });
    await assert.rejects(withGuardOperation(other, 'guard', 'must-not-steal', async () => assert.fail('Never run')), GuardOperationBusy);
    assert.equal((await db.ref('guardOperationLocks/guard/owner').get()).val(), 'orphan');
  } finally { await db.ref().remove(); await deleteApp(first); await deleteApp(second); }
});

test('OBJ-12: conexión que no responde queda acotada y no ejecuta la operación', { timeout: 10000 }, async () => {
  let complete, entered = false, transactions = 0;
  const ref = { on() {}, off() {}, get: () => new Promise(resolve => { complete = resolve; }),
    transaction() { transactions++; throw Error('No debe intentar adquirir después del plazo'); } };
  const start = Date.now();
  await assert.rejects(withGuardOperation({ref: () => ref}, 'timeout', 'pause', async () => { entered = true; }), GuardOperationBusy);
  assert.ok(Date.now() - start < 8000);
  complete({ val: () => null });
  await delay(100);
  assert.equal(entered, false);
  assert.equal(transactions, 0);
});

test('OBJ-12: muerte de escritor deja recibo, recuperación exige vista vigente y conserva operaciones separadas', { timeout: 60000 }, async () => {
  const { spawn, execFile } = await import('node:child_process');
  const { once } = await import('node:events');
  const { promisify } = await import('node:util');
  const host = process.env.FIREBASE_DATABASE_EMULATOR_HOST;
  assert.match(host || '', /^(127\.0\.0\.1|localhost):\d+$/);
  const project = 'demo-lock-crash-' + Date.now();
  const databaseURL = 'http://' + host + '/?ns=' + project;
  const app = initializeApp({ projectId: project,databaseURL },project);
  const db = getDatabase(app);
  const { getAuth } = await import('firebase-admin/auth');
  const labAuth = /^(127\.0\.0\.1|localhost):\d+$/.test(process.env.FIREBASE_AUTH_EMULATOR_HOST || '') ? getAuth(app) : null;
  const fixtureUid = 'orphan-before-publish';
  const env = { ...process.env, GCLOUD_PROJECT: project, GOOGLE_CLOUD_PROJECT: project, FIREBASE_DATABASE_URL: databaseURL,
                 FIREBASE_SERVICE_ACCOUNT: '', GOOGLE_APPLICATION_CREDENTIALS:'' };
  const script = [
    "import {initializeApp} from 'firebase-admin/app';",
    "import {getDatabase} from 'firebase-admin/database';",
    "import {getAuth} from 'firebase-admin/auth';",
    "import {withDirectoryOperation} from './dist/guard-operation.js';",
    "const app=initializeApp({projectId:process.env.GCLOUD_PROJECT,databaseURL:process.env.FIREBASE_DATABASE_URL});",
    "await withDirectoryOperation(getDatabase(app),async()=>{if(process.env.FIREBASE_AUTH_EMULATOR_HOST)await getAuth(app).createUser({uid:'orphan-before-publish',email:'lock-drill@example.test',password:'LocalOnly-1234!'});process.send({ready:true});await new Promise(()=>{setInterval(()=>{},500);});});"
  ].join('\n');
  const child = spawn(process.execPath,['--input-type=module','-e',script],{env,stdio:['ignore','ignore','ignore','ipc']});
  const call = async (...args) => {
    const { stdout } = await promisify(execFile)(process.execPath,['scripts/recover-staging-guard-lock.mjs',
      '--project='+project,'--directory=true',...args],{env,timeout:15000});
    return JSON.parse(stdout);
  };
  try {
    const fired = await Promise.race([once(child,'message'),once(child,'exit').then(([code]) => { throw Error('Writer exited: '+code); })]);
    assert.deepEqual(fired[0],{ready:true});
    const initial = await call();
    assert.ok(initial.occupied&&initial.owner&&initial.version!=='legacy');
    const stopped = once(child,'exit');
    child.kill();
    await stopped;
    if(labAuth) {
      assert.equal((await labAuth.getUser(fixtureUid)).uid,fixtureUid);
      assert.equal((await db.ref('portalProfiles/'+fixtureUid).get()).exists(),false);
    }
    const aliveApply = ['--apply=true','--writers-stopped=true','--incident=DRILL-OBJ12','--owner='+initial.owner,'--version='+initial.version,'--plan='+initial.plan];
    await assert.rejects(call(...aliveApply),/es reciente/);
    // Simulate the elapsed outage only after the real worker has terminated.
    await db.ref('directoryLocks/profiles/heartbeatAt').set(Date.now()-120000);
    const ready = await call();
    await assert.rejects(call(...aliveApply),/vista previa cambió/);
    await db.ref('portalProfiles/unrelated').set({role:'member',id:'existing'});
    const result = await call(...aliveApply.slice(0,-1),'--plan='+ready.plan);
    assert.equal(result.released,true);
    assert.equal((await db.ref('adminAuditLog/'+result.audit+'/version').get()).val(),ready.version);
    assert.equal((await db.ref('portalProfiles/unrelated/id').get()).val(),'existing');
    if(labAuth)assert.equal((await labAuth.getUser(fixtureUid)).uid,fixtureUid,'No borrar la cuenta Auth durante la recuperación del bloqueo');
    const {withDirectoryOperation} = await import('../dist/guard-operation.js');
    assert.equal(await withDirectoryOperation(db,async()=> 'new writer admitted'),'new writer admitted');
    assert.equal((await db.ref('directoryLocks/profiles').get()).exists(),false);
  } finally {
    if(child.exitCode===null&&!child.killed)child.kill();
    if(labAuth)await labAuth.deleteUser(fixtureUid).catch(()=>{});
    await db.ref().remove(); await deleteApp(app);
  }
});

test('OBJ-12: cierre ordenado acaba trabajo ya admitido y rechaza trabajo nuevo', { timeout: 15000 }, async () => {
  const {beginOperationDrain,waitForOperationDrain,withDirectoryOperation}=await import('../dist/guard-operation.js');
  const host = process.env.FIREBASE_DATABASE_EMULATOR_HOST;
  assert.match(host||'',/^(127\.0\.0\.1|localhost):\d+$/);
  const project='demo-operation-drain-'+Date.now();
  const app=initializeApp({projectId:project,databaseURL:'http://'+host+'/?ns='+project},project);
  const db=getDatabase(app);
  try {
    let entered,finish;
    const gate=new Promise(resolve=>{finish=resolve;});
    const atWork=new Promise(resolve=>{entered=resolve;});
    const work=withDirectoryOperation(db, async ()=>{entered(); await gate; return 'finished';});
    await atWork;
    beginOperationDrain();
    await assert.rejects(withGuardOperation(db,'never','shutdown', async()=>assert.fail('do not admit')),GuardOperationBusy);
    assert.equal(await waitForOperationDrain(20),false);
    assert.equal((await db.ref('directoryLocks/profiles').get()).exists(),true);
    finish();
    assert.equal(await waitForOperationDrain(5000),true);
    assert.equal(await work,'finished');
    assert.equal((await db.ref('directoryLocks/profiles').get()).exists(),false);
  } finally { await db.ref().remove();await deleteApp(app); }
});
