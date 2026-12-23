import test from 'node:test';
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
import {unzipSync,strFromU8} from 'fflate';
const require=createRequire(import.meta.url);
const {historyWorkbook,historyPdf}=require('../../dist/history-report');
const fixture=Array.from({length:100},(_,i)=>({id:'DEMO-'+i,name:i===0?'=2+3':'Persona de demostración '+i,sede:'Chillán',rut:'RUT_NO_EXPORTAR',
  timestamp:Date.UTC(2026,11,22,21,0-i),validationMode:i%3===0?'manual':'dynamic',method:i%3===0?'Excepción manual':'QR dinámico',
  tipoUsuario:'Docente',accessType:'entry',authorized:i%4!==0,reason:i===1?'Motivo completo: '+('Detalle de contingencia. '.repeat(20)):i%4===0?'qr already used':'ok',validatedBy:'Guardia demo'}));
test('Excel nativo conserva filas, filtros, fechas locales, estilos y cadenas no ejecutables',async()=>{
  const zip=unzipSync(await historyWorkbook(fixture,{search:'BUSQUEDA_NO_EXPORTAR',mode:'all'},Date.UTC(2026,11,22,21)));
  const sheet=strFromU8(zip['xl/worksheets/sheet1.xml']);
  const styles=strFromU8(zip['xl/styles.xml']);
  assert.match(sheet,/autoFilter ref="A7:J107"/);
  assert.match(sheet,/state="frozen"/);assert.match(sheet,/r="107"/);
  assert.match(sheet,/<c r="B8" s="\d+" t="inlineStr"><is><t xml:space="preserve">=2\+3<\/t>/);
  assert(!sheet.includes('<f>'));assert(!sheet.includes('RUT_NO_EXPORTAR'));assert(!sheet.includes('BUSQUEDA_NO_EXPORTAR'));
  assert(sheet.includes('QR ya utilizado'));assert.match(styles,/dd\/mm\/yyyy hh:mm:ss/);
});
test('PDF con múltiples páginas no crea páginas vacías al numerar pies',async()=>{
  const bytes=await historyPdf(fixture,{});const raw=bytes.toString('latin1');
  assert.equal(raw.slice(0,5),'%PDF-');
  const pageCount=(raw.match(/\/Type \/Page\b/g)||[]).length;
  assert(pageCount>1 && pageCount<20,'cantidad de páginas inesperada '+pageCount);
  const empty=await historyPdf([],{});assert.equal((empty.toString('latin1').match(/\/Type \/Page\b/g)||[]).length,1);
});