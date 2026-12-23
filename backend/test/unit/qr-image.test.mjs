import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { createRequire } from 'node:module';
const require = createRequire(import.meta.url);
const { renderAccessQr } = require('../../dist/qr-image.js');
const QRCode = require('qrcode');
const { PNG } = require('pngjs');

test('access QR has four white modules, integer module size and full signed payload', async () => {
  const payload = {v:2,purpose:'access',kid:'primary',binding:{grant:'a'.repeat(48),kind:'personal'},sub:'DEMO-001',iat:1760000000000,exp:1760000060000,nonce:'b'.repeat(32)};
  const data = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const token = data + '.' + crypto.createHmac('sha256','synthetic-key').update(data).digest('base64url');
  const url = await renderAccessQr(token);
  const png = PNG.sync.read(Buffer.from(url.split(',')[1], 'base64'));
  const matrix = QRCode.create(token,{errorCorrectionLevel:'M'}).modules;
  assert.equal(png.width,(matrix.size+8)*10);
  assert.equal(png.height,png.width);
  for (let y=0;y<png.height;y+=10) for(let x=0;x<png.width;x+=10){
    const module = x>=40 && y>=40 && x<png.width-40 && y<png.height-40;
    const ink = module && matrix.get(y/10-4,x/10-4) ? 0 : 255;
    const i=(y*png.width+x)*4;
    assert.deepEqual([...png.data.subarray(i,i+4)],[ink,ink,ink,255]);
  }
});