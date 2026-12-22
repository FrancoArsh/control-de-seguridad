import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { initializeApp, deleteApp } from 'firebase-admin/app';
import { getDatabase } from 'firebase-admin/database';
import { readHistoryPage } from '../dist/history.js';
import { accessIdentity, exceptionEvidenceId } from '../dist/registry.js';
import { commitManualAccess } from '../dist/manual-access.js';
import { ACCESS_COOLDOWN_MS, AccessAuditBlocked, commitDynamicAccess, AccessPublicationPending, flushPendingAccess, recoverPendingAccess } from '../dist/access-transaction.js';

test('manual exceptions preserve pending QR events and recover audit atomically', { timeout: 30000 }, async () => {
  const host = process.env.FIREBASE_DATABASE_EMULATOR_HOST;
  assert.match(host || '', /^127\.0\.0\.1:\d+$/);
  const project = `demo-manual-${Date.now()}`;
  const app = initializeApp({ projectId: project, databaseURL: `http://${host}?ns=${project}` }, project);
  const db = getDatabase(app);
  let failPublication = false;
  const controlled = { ref(path) {
    if (path) return db.ref(path);
    return { update(values) { if (failPublication) throw new Error('Injected publication outage'); return db.ref().update(values); } };
  } };
  const manual = (eventId, type, guardId = 'g1') => ({ actor: {uid:guardId,guardId,shiftId:guardId}, userId: 'person', eventId, type, sessionId: 'test', reason: 'Verified exception',
    audit: { guardId, shiftId: guardId, validatedById: guardId, validatedByName: 'Synthetic guard' } });
  try {
    const rules = await fetch(`http://${host}/.settings/rules.json?ns=${project}`, { method: 'PUT',
      headers: { Authorization: 'Bearer owner', 'Content-Type': 'application/json' },
      body: await readFile(new URL('../database.rules.json', import.meta.url), 'utf8') });
    assert.equal(rules.status, 200);
    await db.ref().set({ students: { person: { name: 'Synthetic person', active: true } },
      guards: { g1: { active: true, rut:'99999999-9' }, g2: { active: true, rut:'88888888-8' } },
      guardShifts: { g1: { guardId: 'g1', active: true }, g2: { guardId: 'g2', active: true } } });
    failPublication = true;
    await assert.rejects(commitDynamicAccess(controlled, { ...manual('qr-entry', 'entry'), nonce: 'pending-qr', cooldownMs: 0,
      issuedAt: Date.now(), expiresAt: Date.now() + 60000 }), AccessPublicationPending);
    const pendingQr = (await db.ref('accessState/person/_pendingAccess').get()).val();
    await assert.rejects(commitManualAccess(controlled, manual('must-not-overwrite', 'exit')), AccessAuditBlocked);
    assert.deepEqual((await db.ref('accessState/person/_pendingAccess').get()).val(), pendingQr);
    assert.equal((await db.ref('accessState/person/inside').get()).val(), true);
    failPublication = false;
    await db.ref('accessState/person').update({lastTimestamp:0,lastManualTimestamp:0});
    assert.equal((await commitManualAccess(controlled, manual('manual-repeat', 'entry'))).ok, true);
    assert.equal((await db.ref('accessHistory/qr-entry/validationMode').get()).val(), 'dynamic');
    assert.equal((await db.ref('dynamicQrNonces/pending-qr').get()).exists(), true);
    assert.equal((await db.ref('accessHistory/manual-repeat/validationMode').get()).val(), 'manual');
    assert.equal((await db.ref('adminAuditLog/manual-repeat/metadata/reason').get()).val(), 'Verified exception');
    await db.ref('accessState/person').update({lastTimestamp:0,lastManualTimestamp:0});
    failPublication = true;
    await assert.rejects(commitManualAccess(controlled, manual('manual-pending', 'entry')), AccessPublicationPending);
    assert.equal((await db.ref('accessState/person/inside').get()).val(), true);
    assert.equal((await db.ref('accessState/person/_pendingAccess/adminAudit').get()).exists(), true);
    assert.equal((await db.ref('adminAuditLog/manual-pending').get()).exists(), false);
    failPublication = false;
    await flushPendingAccess(db, 'person');
    assert.equal((await db.ref('accessHistory/manual-pending').get()).exists(), true);
    assert.equal((await db.ref('adminAuditLog/manual-pending').get()).exists(), true);
    assert.equal((await db.ref('adminAuditLog').get()).numChildren(), 2);
    assert.equal((await db.ref('accessState/person/_pendingAccess').get()).exists(), false);
    await db.ref('accessState/person').update({lastTimestamp:0,lastManualTimestamp:0});
    const races = await Promise.all(Array.from({ length: 8 }, (_, i) => commitManualAccess(controlled,
      manual(`race-${i}`, 'entry', i % 2 ? 'g1' : 'g2'))));
    assert.equal(races.filter(result => result.ok).length, 1);
    assert.equal((await db.ref('accessState/person/inside').get()).val(), true);
    const entries = Object.values((await db.ref('accessHistory').get()).val()).filter(row => row.validationMode === 'manual');
    assert.equal(entries.length, 3);
    await db.ref('accessState/person/accessDisabled').set(true);
    assert.equal((await commitManualAccess(controlled, manual('disabled', 'exit'))).reason, 'user disabled');
    assert.equal((await db.ref('accessHistory/disabled').get()).exists(), false);
    await db.ref('students/member').set({ rut: '12345678-5', tipoUsuario: 'Docente' });
    await db.ref('students/teacher').set({ rut: '22222222-2', role: 'profesor' });
    await db.ref('guards/g2/rut').set('33333333-3');
    await db.ref('admins/operator').set({ rut: '44444444-4', role: 'admin' });
    await db.ref('students/revoked').set({ rut: '55555555-5', active: false });
    const disabled = { ...manual('revoked', 'entry'), userId: 'visitor-disabled',
      visitor: { name: 'Inactivo', rut: '55555555-5' } };
    assert.equal((await commitManualAccess(db, disabled)).reason, 'user disabled');
    assert.equal((await db.ref('accessHistory/revoked').get()).exists(), false);
    await db.ref('students/new-student').set({rut:'95.873.624-k',role:'estudiante',active:true});
    for (const [key, rut, expected] of [
      ['student','95873624K','En padr\u00f3n \u00b7 Estudiante'],
      ['teacher', '22222222-2', 'En padrón · Docente'],
      ['security', '33333333-3', 'En padrón · Guardia'],
      ['admin', '44444444-4', 'En padrón · Administrador'],
      ['known', '12345678-5', 'En padrón · Docente'],
      ['unknown', '11111111-1', 'Sin coincidencia en el padrón']
    ]) {
      const command = { ...manual(key, 'entry'), userId: key, visitor: { name: 'Persona sintética', rut } };
      assert.equal((await commitManualAccess(db, command)).ok, true);
      for (const role of ['guard', 'admin']) {
        const page = await readHistoryPage(db, { uid: 'g1', id: 'g1', role }, {});
        assert.equal(page.data.find(row => row.key === key)?.tipoUsuario, expected);
      }
    }
  } finally { await db.ref().remove(); await deleteApp(app); }
});

test('QR y excepción por RUT comparten la espera entre dos guardias sin mezclar identidades', { timeout: 30000 }, async () => {
  const host = process.env.FIREBASE_DATABASE_EMULATOR_HOST;
  assert.match(host || '', /^127\.0\.0\.1:\d+$/);
  const projectId = `demo-mixed-${Date.now()}`;
  const options = { projectId, databaseURL: `http://${host}?ns=${projectId}` };
  const first = initializeApp(options, projectId + '-a'), second = initializeApp(options, projectId + '-b');
  const db = getDatabase(first), other = getDatabase(second);
  const exception = eventId => ({ actor:{uid:'g1',guardId:'g1',shiftId:'s1'}, eventId, userId: 'manual-' + 'a'.repeat(64), visitor: { name: 'Persona de prueba', rut: '12345678-5' },
    sessionId: 'trial', type: 'entry', reason: 'Falla de conexión', audit: { guardId: 'g1', shiftId: 's1', validatedById: 'g1' } });
  const qr = eventId => ({ eventId, userId: 'student', nonce: eventId, cooldownMs: 15000, issuedAt: Date.now(), expiresAt: Date.now() + 60000,
    sessionId: 'trial', type: 'entry', audit: { guardId: 'g2', shiftId: 's2', validatedById: 'g2' } });
  try {
    const rules = await fetch(`http://${host}/.settings/rules.json?ns=${projectId}`, { method: 'PUT',
      headers: { Authorization: 'Bearer owner', 'Content-Type': 'application/json' },
      body: await readFile(new URL('../database.rules.json', import.meta.url), 'utf8') });
    assert.equal(rules.status, 200);
    await db.ref().set({ students: { student: { rut: '12345678-5', active: true, name: 'Alumno de prueba' } },
      guards: { g1: { active: true, rut:'99999999-9' }, g2: { active: true, rut:'88888888-8' } },
      guardShifts: { s1: { guardId: 'g1', active: true }, s2: { guardId: 'g2', active: true } } });
    const manual = exception('first');
    assert.equal((await commitManualAccess(db, manual)).ok, true);
    const credential = qr('second');
    assert.equal((await commitDynamicAccess(other, credential)).reason, 'cooldown active');
    assert.equal((await db.ref('dynamicQrNonces/second').get()).exists(), false);
    assert.equal((await db.ref(`attendance/trial/${manual.userId}/first`).get()).exists(), true);
    assert.equal((await db.ref('attendance/trial/student/first').get()).exists(), false);
    assert.equal((await db.ref('accessHistory/first/id').get()).val(), manual.userId);
    assert.equal((await db.ref('accessHistory/first/studentUid').get()).exists(), false);
    await db.ref('accessState/student/lastManualTimestamp').set(Date.now() - 16000);
    assert.equal((await commitDynamicAccess(other, credential)).ok, true);
    assert.equal((await commitManualAccess(db, exception('third'))).reason, 'cooldown active');
    assert.equal((await db.ref('accessHistory/third').get()).exists(), false);
    await db.ref('accessState/student/lastTimestamp').set(Date.now() - 16000);
    const decision=work=>work.catch(e=>{
      // A concurrent writer may already have committed and be publishing. This is still one approval.
      if(e instanceof AccessPublicationPending)return {ok:true};
      if(e instanceof AccessAuditBlocked)return {ok:false,reason:'access pending'};
      throw e;
    });
    const race = await Promise.all([decision(commitManualAccess(db, exception('race-manual'))), decision(commitDynamicAccess(other, qr('race-qr')))]);
    assert.equal(race.filter(r => r.ok).length, 1, JSON.stringify(race));
    assert.ok(['cooldown active','access pending'].includes(race.find(r => !r.ok).reason));
    await recoverPendingAccess(db);
    assert.equal((await db.ref('accessHistory').get()).numChildren(), 3);
    assert.equal((await db.ref('accessState/student/_pendingAccess').get()).exists(), false);
    assert.equal((await commitDynamicAccess(other, credential)).reason, 'qr already used');
    await db.ref('admins/cross-role').set({rut:'12.345.678-5',active:true});
    assert.equal((await commitManualAccess(db, exception('cross-role'))).reason, 'ambiguous registry');
    await db.ref('admins/cross-role').remove();
    await db.ref('students/duplicate').set({ rut: '12.345.678-5', active: true });
    assert.equal((await commitManualAccess(db, exception('ambiguous'))).reason, 'ambiguous registry');
    assert.equal((await db.ref('accessHistory/ambiguous').get()).exists(), false);
    await db.ref('students/student').remove();
    const legacy = await commitManualAccess(db, exception('legacy'));
    assert.equal(legacy.tipoUsuario, 'En padrón · Estudiante');
    assert.equal((await commitDynamicAccess(other, { ...qr('legacy-qr'), userId: 'duplicate' })).reason, 'cooldown active');
    await db.ref('accessState/duplicate/lastManualTimestamp').set(0);
    const unavailable = { ref(path) {
      return path ? db.ref(path) : { update() { throw new Error('Injected audit outage'); } };
    } };
    await assert.rejects(commitManualAccess(unavailable, exception('delayed')), AccessPublicationPending);
    assert.equal((await db.ref('accessState/duplicate/_pendingAccess/event/id').get()).val(), manual.userId);
    await flushPendingAccess(other, 'duplicate');
    assert.equal((await db.ref(`attendance/trial/${manual.userId}/delayed`).get()).exists(), true);
    assert.equal((await db.ref('accessHistory/delayed/registryStatus').get()).val(), 'matched');
  } finally { await db.ref().remove(); await Promise.all([deleteApp(first), deleteApp(second)]); }
});

test('OBJ-05: identidad del guardia, supervisión y rechazo auditado sin tocar ingresos', { timeout: 30000 }, async () => {
  const host = process.env.FIREBASE_DATABASE_EMULATOR_HOST;
  assert.match(host || '', /^127\.0\.0\.1:\d+$/);
  const project = 'demo-obj05-' + Date.now();
  const app = initializeApp({ projectId: project, databaseURL: 'http://' + host + '?ns=' + project }, project);
  const db = getDatabase(app);
  const command = (eventId, subject, guardId='one', uid='auth-one') => ({
    actor: {guardId, uid, shiftId: 'shift-' + guardId}, userId: 'vis-' + eventId, eventId, sessionId: 'obj05', type:'entry',
    reason: 'Verificación presencial', audit:{ guardId:'fake', shiftId:'fake', validatedById:'fake' }, ...subject
  });
  const visitor = (rut,name='Persona de prueba') => ({visitor:{rut,name}});
  const read=async p=>(await db.ref(p).get()).val();
  try{
    const rules = await fetch('http://' + host + '/.settings/rules.json?ns=' + project, {
      method:'PUT',headers:{Authorization:'Bearer owner','Content-Type':'application/json'},
      body:await readFile(new URL('../database.rules.json',import.meta.url),'utf8')
    });
    assert.equal(rules.status,200);
    await db.ref().set({guards:{
      one:{authUid:'auth-one',active:true,rut:'95.873.624-k'},two:{authUid:'auth-two',active:true,rut:'22222222-2'},
      pending:{authUid:'auth-pending',active:true},off:{authUid:'auth-off',active:true,rut:'33333333-3'}
    },guardShifts:{
      'shift-one':{guardId:'one',active:true},'shift-two':{guardId:'two',active:true},'shift-pending':{guardId:'pending',active:true}
    },students:{legacy:{authUid:'auth-one',active:true},legacyRut:{rut:'95873624-K',active:true}},
    accessState:{'vis-self-rut':{inside:false,lastTimestamp:123}},staffAccessState:{guard:{one:{inside:false,lastTimestamp:456}}}});
    const before=await read('accessState'), staff=await read('staffAccessState');
    for (const [id,subject] of [
      ['self-rut',visitor('95873624K','Nombre diferente')],
      ['own-operational',{userId:'one'}],['own-auth',{userId:'auth-one'}],
      ['own-legacy',{userId:'legacy'}],['own-legacy-rut',{userId:'legacyRut'}]
    ]){
      assert.equal((await commitManualAccess(db,command(id,subject))).reason,'SELF_VALIDATION');
      const a=await read('adminAuditLog/'+id);
      assert.equal(a.actorId,'auth-one');
      assert.equal(a.entityId,'one');
      assert.equal(a.metadata.shiftId,'shift-one');
      assert.equal(a.metadata.reason,'SELF_VALIDATION');
      assert.equal(JSON.stringify(a).includes('95873624'),false);
    }
    assert.equal((await commitManualAccess(db,command('off',visitor('11111111-1'),'off','auth-off'))).reason,'GUARD_NOT_ON_SHIFT');
    assert.equal((await commitManualAccess(db,command('invalid',visitor('11111111-2')))).reason,'invalid rut');
    assert.equal((await commitManualAccess(db,command('review',visitor('11111111-1'),'pending','auth-pending'))).reason,'GUARD_IDENTITY_REVIEW');
    assert.equal((await read('adminAuditLog/review')).metadata.reason,'GUARD_IDENTITY_REVIEW');
    assert.equal(await read('accessHistory'),null);
    assert.equal(await read('attendance'),null);
    assert.deepEqual(await read('accessState'),before);
    assert.deepEqual(await read('staffAccessState'),staff);
    // El RUT histórico duplicado se retira de la simulación antes de probar un padrón no ambiguo.
    await db.ref('students/legacyRut').remove();
    const fromOther=await commitManualAccess(db,command('other-guard',visitor('95873624-K'),'two','auth-two'));
    assert.equal(fromOther.ok,true);
    assert.equal(fromOther.tipoUsuario,'En padrón · Guardia');
    assert.equal((await read('accessHistory/other-guard')).validatedById,'auth-two');
    assert.equal((await commitManualAccess(db,command('visitor-ok',visitor('11111111-1')))).ok,true);
    assert.equal((await read('accessHistory/visitor-ok')).registryStatus,'unmatched');
    const staffBeforeOwnQr=await read('staffAccessState');
    const qr = {subjectRole:'guard',userId:'one',nonce:'own-qr',eventId:'own-qr',type:'entry',sessionId:'obj05',cooldownMs:0,
      issuedAt:Date.now(),expiresAt:Date.now()+60000,audit:{guardId:'one',shiftId:'shift-one',validatedById:'auth-one'}};
    assert.equal((await commitDynamicAccess(db,qr)).reason,'SELF_VALIDATION');
    assert.equal((await read('adminAuditLog/own-qr')).metadata.validationMode,'qr');
    assert.equal(await read('dynamicQrNonces/own-qr'),null);
    assert.deepEqual(await read('staffAccessState'),staffBeforeOwnQr);
    const otherQr={...qr,eventId:'other-qr',audit:{guardId:'two',shiftId:'shift-two',validatedById:'auth-two'}};
    assert.equal((await commitDynamicAccess(db,otherQr)).ok,true);
  }finally{await db.ref().remove();await deleteApp(app);}
});

test('OBJ-06: QR y excepción comparten espera, evidencia y recuperación por persona en todos los roles', {timeout:60000}, async () => {
  const host=process.env.FIREBASE_DATABASE_EMULATOR_HOST;
  assert.match(host||'',/^127\.0\.0\.1:\d+$/);
  const project='demo-obj06-'+Date.now(), opts={projectId:project,databaseURL:'http://'+host+'?ns='+project};
  const first=initializeApp(opts,project+'-one'), second=initializeApp(opts,project+'-two');
  const one=getDatabase(first),two=getDatabase(second);
  const sessionId='obj06', roleT=[['member','shared','11111111-1'],['member','teacher','22222222-2'],['guard','shared','33333333-3'],['admin','shared','44444444-4']];
  const exception=(name,eventId,rut)=>({actor:{uid:name,guardId:name,shiftId:name},userId:exceptionEvidenceId(rut),visitor:{name:'Persona',rut},eventId,sessionId,type:'entry',reason:'Verificación presencial',audit:{}});
  const qr=(g,eventId,id,role)=>({userId:id,subjectRole:role==='member'?undefined:role,eventId,sessionId,type:'entry',nonce:eventId,
    cooldownMs:ACCESS_COOLDOWN_MS,issuedAt:Date.now()-100,expiresAt:Date.now()+59900,audit:{guardId:g,shiftId:g,validatedById:g}});
  const read=async(path,db=one)=>(await db.ref(path).get()).val();
  let outage=false;
  const interrupted=db=>({ref(path){if(path)return db.ref(path);return {update(v){if(outage)throw Error('Simulated publication unavailable');return db.ref().update(v);}};}});
  try{
    const rules=await fetch('http://'+host+'/.settings/rules.json?ns='+project,{method:'PUT',
      headers:{Authorization:'Bearer owner','Content-Type':'application/json'},body:await readFile(new URL('../database.rules.json',import.meta.url),'utf8')});
    assert.equal(rules.status,200);
    await one.ref().set({students:{shared:{active:true,rut:'11111111-1',tipoUsuario:'Estudiante'},teacher:{active:true,rut:'22222222-2',tipoUsuario:'Docente'}},
      guards:{shared:{active:true,rut:'33333333-3'},g1:{active:true,rut:'88888888-8'},g2:{active:true,rut:'99999999-9'}},
      admins:{shared:{active:true,rut:'44444444-4'}},guardShifts:{g1:{active:true,guardId:'g1'},g2:{active:true,guardId:'g2'}}});
    const firstCodes=roleT.map(([role,id],i)=>qr('g1','initial-'+i,id,role));
    for(const a of firstCodes) assert.equal((await commitDynamicAccess(one,a)).ok,true,'identidades distintas admitidas de inmediato');
    const settle=p=>p.catch(e=>{
      if(e instanceof AccessAuditBlocked)return {ok:false,reason:'access pending'};
      if(e instanceof AccessPublicationPending)return {ok:true,pending:true};
      throw e;
    });
    for(const [i,[role,id,rut]] of roleT.entries()){
      const identity=accessIdentity(role,id);
      const age=()=>one.ref(identity.statePath).update({lastTimestamp:0,lastManualTimestamp:0});
      const firstQr=firstCodes[i];
      assert.equal((await commitDynamicAccess(two,{...firstQr,eventId:'retry-'+i})).reason,'qr already used');
      const a=qr('g2','fresh-'+i,id,role);
      assert.equal((await commitDynamicAccess(two,a)).reason,'cooldown active');
      assert.equal(await read('dynamicQrNonces/'+a.nonce),null);
      const before=exception('g2','after-qr-'+i,rut);
      assert.equal((await commitManualAccess(two,before)).reason,'cooldown active');
      assert.equal(await read('accessHistory/'+before.eventId),null);
      await age();
      const manual=exception('g2','first-manual-'+i,rut);
      assert.equal((await commitManualAccess(two,manual)).ok,true);
      const event=await read('accessHistory/'+manual.eventId);
      assert.equal(event.id,manual.userId);
      assert.equal(event.studentUid,undefined);
      assert.equal(event.subjectRole,undefined);
      assert.equal((await read('attendance/'+sessionId+'/'+manual.userId+'/'+manual.eventId)).validationMode,'manual');
      assert.equal(await read(identity.statePath+'/inside'),true);
      assert.equal((await commitDynamicAccess(one,a)).reason,'cooldown active');
      assert.equal((await commitManualAccess(one,exception('g1','other-manual-'+i,rut))).reason,'cooldown active');
      await age();
      const raceQr=qr('g1','race-qr-'+i,id,role), raceManual=exception('g2','race-manual-'+i,rut);
      const outcomes=await Promise.all([settle(commitDynamicAccess(one,raceQr)),settle(commitManualAccess(two,raceManual))]);
      assert.equal(outcomes.filter(x=>x.ok).length,1);
      assert.ok(['cooldown active','access pending'].includes(outcomes.find(x=>!x.ok).reason));
      await recoverPendingAccess(one);
      assert.equal((await Promise.all([read('accessHistory/'+raceQr.eventId),read('accessHistory/'+raceManual.eventId)])).filter(Boolean).length,1);
      await age();
      await one.ref(identity.statePath+'/accessDisabled').set(true);
      assert.equal((await commitManualAccess(two,exception('g2','disabled-'+i,rut))).reason,'user disabled');
      assert.equal((await commitDynamicAccess(two,qr('g2','disabled-qr-'+i,id,role))).reason,'user disabled');
      await one.ref(identity.statePath+'/accessDisabled').remove();
      const expired=qr('g2','expired-'+i,id,role);
      expired.issuedAt-=60010;expired.expiresAt-=60010;
      assert.equal((await commitDynamicAccess(two,expired)).reason,'qr expired');
    }
    // The losing writer can see an outbox pointer before its peer publishes or acknowledges it.
    // Match the production contract, then prove the committed result and evidence on RTDB.
    const external='55555555-5';
    const externalA=exception('g1','external-a',external), externalB=exception('g2','external-b','55.555.555-5');
    const visitorRace=await Promise.all([settle(commitManualAccess(one,externalA)), settle(commitManualAccess(two,externalB))]);
    assert.equal(visitorRace.filter(x=>x.ok).length,1,JSON.stringify(visitorRace));
    assert.ok(['cooldown active','access pending'].includes(visitorRace.find(x=>!x.ok).reason));
    const winner=visitorRace[0].ok?externalA:externalB, loser=winner===externalA?externalB:externalA;
    await recoverPendingAccess(one);
    assert.equal(await read(accessIdentity('visitor',external).statePath+'/_pendingAccess'),null);
    for(const path of ['accessHistory/','adminAuditLog/','attendance/'+sessionId+'/'+winner.userId+'/']) {
      assert.ok(await read(path+winner.eventId),path+winner.eventId);
      assert.equal(await read(path+loser.eventId),null,path+loser.eventId);
    }
    const pendingRoles=[['guard','shared','33333333-3'],['admin','shared','44444444-4'],['visitor','unused','66666666-6']];
    outage=true;
    for(const [role,id,rut] of pendingRoles){
      const state=accessIdentity(role,role==='visitor'?rut:id).statePath;
      await one.ref(state).update({lastTimestamp:0,lastManualTimestamp:0});
      const e=exception('g1','pending-'+role,rut);
      await assert.rejects(commitManualAccess(interrupted(one),e),AccessPublicationPending);
      assert.equal(await read(state+'/_pendingAccess/event/id'),e.userId);
      assert.equal(await read('accessHistory/'+e.eventId),null);
      await assert.rejects(commitManualAccess(interrupted(two),exception('g2','not-committed-'+role,rut)),AccessAuditBlocked);
      assert.equal(await read(state+'/_pendingAccess/eventId'),e.eventId);
      if (role!=='visitor') await assert.rejects(commitDynamicAccess(interrupted(two),qr('g2','not-committed-qr-'+role,id,role)),AccessAuditBlocked);
    }
    outage=false;
    assert.equal(await recoverPendingAccess(two),pendingRoles.length);
    assert.equal(await recoverPendingAccess(one),0);
    for(const [role,,rut] of pendingRoles){
      assert.equal(await read('accessHistory/pending-'+role+'/validationMode'),'manual');
      assert.equal(await read('attendance/'+sessionId+'/'+exceptionEvidenceId(rut)+'/pending-'+role+'/validationMode'),'manual');
      assert.equal(await read('adminAuditLog/pending-'+role+'/action'),'guard.manual_exception');
      assert.equal(await read('accessHistory/not-committed-'+role),null);
    }
  } finally{await one.ref().remove();await Promise.all([deleteApp(first),deleteApp(second)]);}
});
