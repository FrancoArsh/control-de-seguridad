import test from 'node:test';
import assert from 'node:assert/strict';
import { scanQueue, HOLD_MS, cameraChoices, shouldTryFallback, squareRegion, observeDecoder } from '../../../frontend/js/camera-scan.mjs';

test('camera queues a different badge without delaying it and suppresses a held badge', () => {
  const q=scanQueue();
  assert.equal(q.offer('A',0,false).token,'A');
  assert.equal(q.offer('A',100,true),null);
  assert.equal(q.offer('B',150,true),null);
  assert.equal(q.waiting().token,'B');
  assert.equal(q.offer('C',200,true),null);
  assert.equal(q.take().token,'B');
  assert.equal(q.offer('C',250,true),null);
  assert.equal(q.take().token,'C');
  assert.equal(q.offer('A',500,false),null);
  assert.equal(q.offer('A',1000,false),null);
  assert.equal(q.offer('A',1000+HOLD_MS,false).token,'A');
  q.reset();assert.equal(q.take(),null);
});

test('camera uses a supported vendor selector format and modest preferences, with fallback', () => {
  const [named,preferred,loose]=cameraChoices('selected-external',true);
  assert.equal(named.input,'selected-external');
  assert.equal(named.constraints.deviceId.exact,'selected-external');
  assert.deepEqual(preferred.input,{facingMode:'environment'});
  assert.equal(preferred.constraints.facingMode.ideal,'environment');
  assert.deepEqual(loose,{input:{facingMode:'environment'}});
  assert.equal(shouldTryFallback('Unable to open: OverconstrainedError'),true);
  assert.equal(shouldTryFallback({name:'NotAllowedError'}),false);
  assert.deepEqual(squareRegion(120,240),{width:100,height:100});
});

test('decoder timings preserve behavior without recording QR contents', async () => {
  let tick=50;
  const scanner={qrcode:{async decodeAsync(frame){tick+=7;return frame;}}};
  const read=observeDecoder(scanner,()=>tick);
  assert.equal(await scanner.qrcode.decodeAsync('test sample'),'test sample');
  assert.deepEqual(read(),{started:50,duration:7});
  assert.equal(read(),null);
  assert.equal(observeDecoder({})(),null);
});
