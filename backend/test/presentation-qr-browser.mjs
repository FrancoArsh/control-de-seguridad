import assert from 'node:assert/strict';
import path from 'node:path';
import { createRequire } from 'node:module';
import express from 'express';
const require=createRequire(import.meta.url);
const {renderAccessQr}=require('../dist/qr-image.js');
const engines=require(require.resolve('playwright',{paths:[process.env.PLAYWRIGHT_MODULES||process.cwd()]}));
const target='https://control-seguridad-arias.onrender.com/portal.html';
const qrDataUrl=await renderAccessQr(target);
const app=express();
app.use(express.static(path.resolve('..','frontend')));
const server=app.listen(0,'127.0.0.1');
await new Promise(resolve=>server.once('listening',resolve));
try {
  for(const engine of (process.env.TEST_BROWSERS||'chromium,firefox,webkit').split(',')){
    const browser=await engines[engine].launch({headless:true});
    try{
      for(const [width,height] of [[320,568],[390,844],[1366,900]]){
        const page=await browser.newPage({viewport:{width,height}});
        const errors=[];page.on('pageerror',error=>errors.push(error.message));
        let role='admin';
        await page.route('**/portal/me',route=>route.fulfill({json:{user:{id:'synthetic',name:'Persona ficticia',role,tipoUsuario:'Estudiante'}}}));
        await page.route('**/portal/summary',route=>route.fulfill({json:{guardCounts:{total:1,active:0,inactive:1}}}));
        await page.route('**/portal/guard/shift',route=>route.fulfill({json:{active:false}}));
        await page.route('**/portal/qr',route=>route.fulfill({json:{qrDataUrl,serverTime:Date.now(),expiresAt:Date.now()+60000}}));
        await page.route('**/admin/presentation-qr',route=>route.fulfill({json:{ok:true,qrDataUrl}}));
        const address='http://127.0.0.1:'+server.address().port+'/portal.html#inicio';
        await page.goto(address);
        await page.locator('#presentation-qr-open').click();
        const img=page.locator('#presentation-qr-image');
        await img.waitFor();
        assert.equal(await page.locator('#presentation-qr-dialog a').count(),0);
        assert.ok(!(await page.locator('#presentation-qr-dialog').innerText()).includes(target));
        const box=await img.boundingBox();
        assert.ok(box.x>=0&&box.x+box.width<=width+1&&box.width>180);
        assert.equal(await img.evaluate(async el=>{
          await el.decode();
          const qr=new Html5Qrcode('reader',{formatsToSupport:[Html5QrcodeSupportedFormats.QR_CODE],useBarCodeDetectorIfSupported:false});
          const canvas=document.createElement('canvas');
          canvas.width=el.naturalWidth;canvas.height=el.naturalHeight;
          canvas.getContext('2d').drawImage(el,0,0);
          return (await qr.qrcode.decodeAsync(canvas)).text;
        }),target);
        await page.locator('#presentation-qr-close').click();
        assert.equal(await img.getAttribute('src'),null);
        role='guard';
        await page.reload();
        await page.locator('#home-view').waitFor();
        assert.equal(await page.locator('#presentation-qr-open').count(),0);
        assert.deepEqual(errors,[]);
        await page.close();
        console.log('PASS portal QR '+engine+' '+width+'x'+height);
      }
    }finally{await browser.close();}
  }
}finally{await new Promise(resolve=>server.close(resolve));}
