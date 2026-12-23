import assert from 'node:assert/strict';
import path from 'node:path';
import { createRequire } from 'node:module';
import crypto from 'node:crypto';
import express from 'express';
const require = createRequire(import.meta.url);
const {renderAccessQr}=require('../dist/qr-image.js');
const engines=require(require.resolve('playwright',{paths:[process.env.PLAYWRIGHT_MODULES||process.cwd()]}));
const payload={v:2,purpose:'access',kid:'primary',binding:{grant:'2f'.repeat(24),kind:'personal'},sub:'DEMO-001',iat:1760000000000,exp:1760000060000,nonce:'a1'.repeat(16)};
const encoded=Buffer.from(JSON.stringify(payload)).toString('base64url');
const token=encoded+'.'+crypto.createHmac('sha256','synthetic-key').update(encoded).digest('base64url');
const url=await renderAccessQr(token);
const app=express();
app.get('/fixture',(_req,res)=>res.type('html').send('<!doctype html><html><body><div id="reader"></div><script src="/js/html5-qrcode.min.js"></script></body></html>'));
app.use(express.static(path.resolve('..','frontend')));
const server=app.listen(0,'127.0.0.1');
await new Promise(r=>server.once('listening',r));
try{
 for(const name of (process.env.CAMERA_TEST_BROWSERS||'chromium,firefox,webkit').split(',')){
  const browser=await engines[name].launch({headless:true});
  try{
   const page=await browser.newPage({viewport:{width:390,height:844}});
   await page.goto('http://127.0.0.1:'+server.address().port+'/fixture');
   const result=await page.evaluate(async ({url,token})=>{
    const {observeDecoder}=await import('/js/camera-scan.mjs');
    const img=new Image();img.src=url;await img.decode();
    const reader=new Html5Qrcode('reader',{formatsToSupport:[Html5QrcodeSupportedFormats.QR_CODE],useBarCodeDetectorIfSupported:false});
    const full=document.createElement('canvas');full.width=img.width;full.height=img.height;
    full.getContext('2d').drawImage(img,0,0);
    let decoded; try { decoded=await reader.qrcode.decodeAsync(full); } catch(e){throw Error("Full image decode failed: "+e);}
    const source=document.createElement('canvas');source.width=1920;source.height=1080;
    const sc=source.getContext('2d');sc.fillStyle='#ffffff';sc.fillRect(0,0,1920,1080);
    // Emulate a credential occupying a small portion of a 1080p frame.
    const size=img.width/2;sc.imageSmoothingEnabled=false;sc.drawImage(img,Math.floor(960-size/2),Math.floor(540-size/2),size,size);
    Object.defineProperties(source,{videoWidth:{value:1920},videoHeight:{value:1080},clientWidth:{value:320},clientHeight:{value:180},readyState:{value:4}});
    const preview=document.createElement('canvas');preview.width=160;preview.height=160;
    const pc=preview.getContext('2d');pc.drawImage(source,480,60,960,960,0,0,160,160);
    let previewPass=false;
    try{previewPass=(await reader.qrcode.decodeAsync(preview)).text===token;}catch{}
    const sharp=new Html5Qrcode('reader',{formatsToSupport:[Html5QrcodeSupportedFormats.QR_CODE],useBarCodeDetectorIfSupported:false});
    sharp.canvasElement=preview;sharp.renderedCamera={getSurface:()=>source};sharp.qrRegion={x:80,y:10,width:160,height:160};
    let dims; const original=sharp.qrcode.decodeAsync; sharp.qrcode.decodeAsync=function(frame){dims=[frame.width,frame.height];return original.call(this,frame);}; const timing=observeDecoder(sharp);
    let scan; try { scan=await sharp.qrcode.decodeAsync(preview); } catch(e){throw Error("High resolution frame decode failed: "+e+" dims "+dims+" image "+img.width);}
        const decodeMs=timing()?.duration;
    {
      sc.fillRect(0,0,1920,1080);
      try { await sharp.qrcode.decodeAsync(preview); } catch {}
      try { await sharp.qrcode.decodeAsync(preview); } catch {}
    }
    return {fullPass:decoded.text===token,previewPass,sharpPass:scan.text===token,decodeMs,previewFallback:dims[0]===160};
   },{url,token});
   assert.equal(result.fullPass,true);assert.equal(result.sharpPass,true);assert.equal(result.previewFallback,true);
      console.log('PASS real QR decode '+name+' '+JSON.stringify(result));
   await page.route('**/portal/me',route=>route.fulfill({json:{user:{id:'DEMO-001',name:'Estudiante de demostración',role:'member',tipoUsuario:'estudiante'}}}));
   await page.route('**/portal/qr',route=>{const now=Date.now();return route.fulfill({json:{token,qrDataUrl:url,serverTime:now,expiresAt:now+60000}});});
   await page.route('**/portal/qr/status',route=>route.fulfill({json:{renew:false}}));
   await page.goto('http://127.0.0.1:'+server.address().port+'/portal.html#qr');
   await page.locator('#my-qr').waitFor();
   for(const width of [320,390,768,1366]){
    await page.setViewportSize({width,height:844});
    const box=await page.locator('#my-qr').boundingBox();
    assert.ok(box.width>=250 && box.width<=400 && Math.abs(box.width-box.height)<=1,JSON.stringify({name,width,box}));
    assert.ok(box.x>=0&&box.x+box.width<=width+1);
    assert.ok(await page.locator('#qr-countdown').isVisible());
    if(width===1366)assert.equal(Math.round(box.width),400);
   }
   console.log('PASS credential layout '+name+' (320, 390, 768, 1366)');
  }finally{await browser.close();}
 }
}finally{await new Promise(r=>server.close(r));}