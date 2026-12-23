import assert from 'node:assert/strict';
import express from 'express';
import path from 'node:path';
import {createRequire} from 'node:module';
const require=createRequire(import.meta.url);
const engines=require(require.resolve('playwright', { paths: [process.env.PLAYWRIGHT_MODULES || process.cwd()] }));
let active=true, signedIn=true;
const app=express();app.use(express.json());
app.get('/portal/me',(_q,r)=>signedIn?r.json({ok:true,user:{role:'guard',id:'guard-demo',uid:'guard-demo',name:'Guardia ficticio'}}):r.status(401).json({ok:false}));
app.get('/portal/summary',(_q,r)=>r.json({ok:true}));
app.get('/portal/guard/shift',(_q,r)=>r.json({ok:true,active,shift:active?{id:'shift-demo',startTimestamp:Date.now()-10000}:null}));
app.post('/portal/guard/shift/end',(_q,r)=>{active=false;r.json({ok:true,active:false})});
app.post('/portal/logout',(_q,r)=>active?r.status(409).json({ok:false,reason:'SHIFT_ACTIVE',error:'Debes finalizar tu turno antes de cerrar sesión.'}):(signedIn=false,r.json({ok:true})));
app.use(express.static(path.resolve('../frontend')));
const server=app.listen(0,'127.0.0.1');await new Promise(r=>server.once('listening',r));
try{
for(const engine of ['chromium','firefox','webkit']){
 const b=await engines[engine].launch({headless:true});
 try{
 for(const [width,height] of [[320,568],[390,844],[768,1024],[1366,900]]){
  active=true;signedIn=true;
  const p=await b.newPage({viewport:{width,height},hasTouch:width<800});const errors=[];p.on('pageerror',e=>errors.push(e.message));
  await p.goto('http://127.0.0.1:'+server.address().port+'/portal.html#scan');
  await p.locator('#workspace').waitFor({state:'visible'});
  if(width<=650)await p.locator('#menu').click();
  await p.locator('#logout').click();
  const modal=p.locator('#shift-logout-dialog');await modal.waitFor({state:'visible'});
  assert.equal(await modal.getAttribute('role'),'alertdialog');
  assert.match(await modal.locator('#shift-logout-message').innerText(),/Debes finalizar tu turno/);
  const box=await modal.boundingBox();assert(box);
  assert(Math.abs(box.x+box.width/2-width/2)<3,JSON.stringify(box));
  assert(Math.abs(box.y+box.height/2-height/2)<3,JSON.stringify(box));
  assert(box.x>=0 && box.y>=0 && box.x+box.width<=width+1 && box.y+box.height<=height+1);
  assert(signedIn && active);
  await modal.locator('#shift-logout-action').click();
  await p.locator('#end-shift').waitFor({state:'visible'});
  assert.equal(new URL(p.url()).hash,'#inicio');
  await p.waitForFunction(()=>!document.getElementById('end-shift').disabled);
  await p.locator('#end-shift').click();
  await p.waitForFunction(()=>document.getElementById('end-shift').disabled&&!document.getElementById('start-shift').disabled);
  if(width<=650)await p.locator('#menu').click();
  await p.locator('#logout').click();
  await p.locator('#login').waitFor({state:'visible'});
  assert(!signedIn);assert.deepEqual(errors,[]);
  await p.close();console.log('PASS',engine,width+'x'+height);
 }
 }finally{await b.close()}
}
}finally{server.close()}