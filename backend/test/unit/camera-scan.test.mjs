import test from 'node:test';
import assert from 'node:assert/strict';
import { scanQueue, HOLD_MS, cameraChoices, shouldTryFallback, squareRegion, sharperRegion, observeDecoder } from '../../../frontend/js/camera-scan.mjs';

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

test('camera uses a supported vendor selector format and high-resolution preferences, with fallback', () => {
  const [named,preferred,loose]=cameraChoices('selected-external',true);
  assert.equal(named.input,'selected-external');
  assert.equal(named.constraints.deviceId.exact,'selected-external');
  assert.deepEqual(preferred.input,{facingMode:'environment'});
  assert.equal(preferred.constraints.facingMode.ideal,'environment');
  assert.equal(preferred.constraints.width.ideal,1920);
  assert.equal(preferred.constraints.height.ideal,1080);
  assert.deepEqual(loose,{input:{facingMode:'environment'}});
  assert.equal(shouldTryFallback('Unable to open: OverconstrainedError'),true);
  assert.equal(shouldTryFallback({name:'NotAllowedError'}),false);
  assert.deepEqual(squareRegion(120,240),{width:108,height:108});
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

test('high-resolution decode crop maps preview coordinates to real pixels and bounds CPU cost', () => {
  const video = {videoWidth:1920,videoHeight:1080,clientWidth:320,clientHeight:180};
  const r={x:80,y:10,width:160,height:160};
  assert.deepEqual(sharperRegion(r,video,{width:160,height:160}),
    {x:480,y:60,width:960,height:960,outWidth:960,outHeight:960});
  assert.equal(sharperRegion(r,{...video,videoWidth:320,videoHeight:180},{width:160,height:160}),null);
  assert.equal(sharperRegion(r,{...video,videoWidth:0},{width:160,height:160}),null);
  assert.equal(sharperRegion({ ...r,x:500 },video,{width:160,height:160}),null);
});