import assert from 'node:assert/strict';
import path from 'node:path';
import { createRequire } from 'node:module';
import express from 'express';
const require=createRequire(import.meta.url);
const engines=require(require.resolve('playwright',{paths:[process.env.PLAYWRIGHT_MODULES||process.cwd()]}));
const app=express();
app.use(express.static(path.resolve('..','frontend')));
const server=app.listen(0,'127.0.0.1');
await new Promise(resolve=>server.once('listening',resolve));
const base='http://127.0.0.1:'+server.address().port;
try{
 for(const name of (process.env.CAMERA_TEST_BROWSERS||'chromium,firefox,webkit').split(',')){
  const browser=await engines[name].launch({headless:true});
  try{
   const page=await browser.newPage();
   const calls=[];
   let heardA,heardB;
   const arrivedA=new Promise(r=>{heardA=r;});
   const arrivedB=new Promise(r=>{heardB=r;});
   const until=(promise,label)=>{
    let timer;
    const timeout=new Promise((_,reject)=>{timer=setTimeout(()=>reject(Error(label)),5000);});
    return Promise.race([promise,timeout]).finally(()=>clearTimeout(timer));
   };
   let freeA,freeB;
   const pauseA=new Promise(r=>{freeA=r;});
   const pauseB=new Promise(r=>{freeB=r;});
   await page.route('**/*',async route=>{
    const u=new URL(route.request().url());
    if(u.origin!==base)return route.abort();
    const p=u.pathname;
    if(p==='/portal/me')return route.fulfill({json:{user:{id:'guard',uid:'guard',name:'Guardia simulado',role:'guard'}}});
    if(p==='/portal/summary')return route.fulfill({json:{insideCount:0,guardCounts:{total:1,active:1,inactive:0}}});
    if(p==='/portal/guard/shift')return route.fulfill({json:{active:true,shift:{startTimestamp:Date.now()}}});
    if(p==='/portal/history')return route.fulfill({json:{data:[],nextCursor:null}});
    if(p==='/portal/logout')return route.fulfill({json:{ok:true}});
    if(p==='/validate'){
      const {qr}=route.request().postDataJSON();
      calls.push(qr);
      if(qr==='A'){heardA();await pauseA;}
      if(qr==='B'){heardB();await pauseB;}
      const reasons={expired:[400,'qr expired'],used:[409,'qr already used'],recent:[409,'COOLDOWN_ACTIVE'],
       audit:[503,'ACCESS_PUBLICATION_PENDING'],revoked:[403,'QR_REVOKED'],server:[503,'TEST_SERVICE']};
      if(reasons[qr]){const [status,reason]=reasons[qr];return route.fulfill({status,json:{ok:false,reason}});}
      return route.fulfill({json:{ok:true,accessType:'entry',name:qr}});
    }
    return route.continue();
   });
   await page.goto(base+'/portal.html#scan',{waitUntil:'domcontentloaded'});
   await page.locator('#scan-view').waitFor();
   await page.evaluate(()=>{
    Object.defineProperty(navigator,'mediaDevices',{configurable:true,value:{
      getUserMedia(){throw Error('No physical camera should be used');},
      async enumerateDevices(){return [
       {kind:'videoinput',deviceId:'front',label:'Webcam A'},
       {kind:'videoinput',deviceId:'back',label:'Webcam B'}
      ];}
    }});
    window.fake={calls:[],stops:0,focus:0,fail:true,mode:'normal'};
    window.Html5Qrcode=class{
      constructor(){this.qrcode={async decodeAsync(sample){return sample;}};}
      async start(input,config,callback){
        window.fake.calls.push({input,config});
        if(window.fake.fail){window.fake.fail=false;throw new DOMException('Fallback','OverconstrainedError');}
        if(window.fake.mode==='denied')throw new DOMException('Denied','NotAllowedError');
        const track={stop(){},getSettings:()=>({width:640,height:480}),getCapabilities:()=>({focusMode:['continuous']}),
          async applyConstraints(){window.fake.focus++;}};
        const video=document.createElement('video');
        Object.defineProperty(video,'srcObject',{value:{getTracks:()=>[track],getVideoTracks:()=>[track]}});
        document.getElementById('reader').append(video);
        window.fake.push=async token=>callback(await this.qrcode.decodeAsync(token));
      }
      async stop(){window.fake.stops++;}
    };
   });
   await page.locator('#start-camera').click();
   await page.locator('#scanner-status').getByText(/Cámara activa/).waitFor();
   await page.locator('#camera-device').waitFor();
   const fallback=await page.evaluate(()=>({calls:window.fake.calls.length,focus:window.fake.focus}));
   assert.deepEqual(fallback,{calls:2,focus:1});
   await page.locator('#camera-device').selectOption('back');
   await page.waitForFunction(()=>window.fake.calls.at(-1).input==='back'&&window.fake.stops===1);
   assert.equal(await page.locator('#camera-capabilities').textContent(),'Resolución activa: 640 × 480');

   await page.locator('.scan-diagnostics summary').click();
   await page.locator('#mark-presentation').click();
   await page.evaluate(async()=>{await window.fake.push('A');await window.fake.push('A');await window.fake.push('B');});
   await until(arrivedA,'A did not reach the request route');
   assert.deepEqual(calls,['A'],'B must wait for A, not race with it');
   freeA();await until(arrivedB,'B did not start after A completed');
   assert.equal(await page.locator('#scan-result').textContent(),'Entrada autorizada: A');
   freeB();
   await page.locator('#scan-result').getByText('Entrada autorizada: B').waitFor();
   await page.evaluate(()=>window.fake.push('B'));
   assert.deepEqual(calls,['A','B']);
   assert.match(await page.locator('#scan-recent').textContent(),/Entrada autorizada: A/);
   assert.match(await page.locator('#scan-metrics').textContent(),/Decodificación de la imagen: \d+ ms/);

   for(const [code,msg] of [['expired',/QR venció/],['used',/ya se utilizó/],['recent',/ingreso reciente/],['audit',/auditoría está pendiente/],['revoked',/QR fue revocado/],['server',/Sin confirmación del servidor/]]){
    await page.evaluate(token=>window.fake.push(token),code);
    await page.locator('#scan-result').getByText(msg).waitFor();
   }
   await page.evaluate(()=>{
    Object.defineProperty(navigator,'onLine',{configurable:true,value:false});
    window.dispatchEvent(new Event('offline'));
   });
   assert.ok(!await page.locator('#qr-value').isVisible());
   await page.locator('#external-reader summary').click();
   assert.ok(await page.locator('#qr-value').isVisible());
   await page.locator('#qr-value').fill('offline');
   await page.locator('#validate-button').click();
   await page.locator('#scan-result').getByText(/Sin conexión/).waitFor();
   assert.ok(!calls.includes('offline'));
   await page.evaluate(()=>{location.hash='#history';});
   await page.waitForFunction(()=>window.fake.stops===2&&!document.querySelector('#reader video'));
   await page.evaluate(()=>{
    Object.defineProperty(navigator,'onLine',{configurable:true,value:true});
    window.dispatchEvent(new Event('online'));location.hash='#scan';
   });
   await page.locator('#scan-view').waitFor();
   await page.locator('#start-camera').click();
   await page.locator('#scanner-status').getByText(/Cámara activa/).waitFor();
   await page.evaluate(()=>{
     Object.defineProperty(document,'hidden',{configurable:true,value:true});
     document.dispatchEvent(new Event('visibilitychange'));
   });
   await page.waitForFunction(()=>window.fake.stops===3&&!document.querySelector('#reader video'));
   await page.close();
   console.log('PASS camera-browser '+name);
  }finally{await browser.close();}
 }
}finally{await new Promise(resolve=>server.close(resolve));}
