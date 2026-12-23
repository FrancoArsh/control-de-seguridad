import PDFDocument from 'pdfkit';
import { zipSync, strToU8 } from 'fflate';

const RED = 'C8102E', INK = '171A1F', GREY = 'EFF2F5', MUTED = '59636E';
const TZ = 'America/Santiago';
const formatter = new Intl.DateTimeFormat('es-CL', {timeZone: TZ, day:'2-digit',month:'2-digit',year:'numeric',hour:'2-digit',minute:'2-digit',second:'2-digit',hourCycle:'h23'});
const reasons: Record<string,string> = {
  'ok':'Acceso válido', 'qr expired':'QR vencido', 'qr already used':'QR ya utilizado',
  'cooldown active':'Ingreso reciente (espera mínima)', 'COOLDOWN_ACTIVE':'Ingreso reciente (espera mínima)',
  'user disabled':'Cuenta desactivada', 'guard disabled':'Guardia desactivado', 'user not found':'Usuario no encontrado',
  'invalid qr format':'Formato de QR inválido', 'invalid qr signature':'Firma del QR inválida', 'invalid qr payload':'Contenido del QR inválido',
  'invalid qr lifetime':'Vigencia del QR inválida','token expired':'Credencial vencida', 'QR_REVOKED':'QR revocado',
  'SELF_VALIDATION':'Autovalidación no permitida', 'GUARD_NOT_ON_SHIFT':'Guardia sin turno activo',
  'GUARD_IDENTITY_REVIEW':'Identidad del guardia requiere revisión', 'ambiguous registry':'Coincidencia ambigua en padrón',
  'access pending':'Autorización pendiente de auditoría', 'access state conflict':'Conflicto de estado de acceso',
  'registry changed':'Padrón modificado durante la operación', 'static qr disabled':'QR estático no habilitado'
};
function text(value: unknown, fallback = 'Sin registrar') {
  return value == null || value === '' ? fallback : String(value).replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g,'');
}
function localDate(value: number) {
  if (!Number.isFinite(value) || value <= 0 || !Number.isFinite(new Date(value).getTime())) return null;
  const parts=Object.fromEntries(formatter.formatToParts(new Date(value)).map(p=>[p.type,p.value]));
  return new Date(Date.UTC(+parts.year,+parts.month-1,+parts.day,+parts.hour,+parts.minute,+parts.second));
}
function dateLabel(value: number) {
  const d=localDate(value);
  if(!d) return 'Sin fecha';
  const s=d.toISOString();
  return s.slice(8,10)+'/'+s.slice(5,7)+'/'+s.slice(0,4)+' '+s.slice(11,19);
}
function movement(row:any) { return row.accessType==='entry'?'Entrada':row.accessType==='exit'?'Salida':'Sin movimiento'; }
function fields(row:any) {
  return {date:localDate(Number(row.timestamp)), dateLabel:dateLabel(Number(row.timestamp)), name:text(row.name),
    id:text(row.id), sede:text(row.sede), role:text(row.tipoUsuario), method:text(row.method),
    movement:movement(row), result:row.authorized===true?'Autorizado':'Rechazado',
    reason: Object.prototype.hasOwnProperty.call(reasons, String(row.reason)) ? reasons[String(row.reason)] : text(row.reason),
    validator:text(row.validatedBy)};
}
function stats(rows:any[]) {
  const approved=rows.filter(row=>row.authorized===true).length;
  return {total:rows.length,approved,rejected:rows.length-approved,manual:rows.filter(row=>row.validationMode==='manual').length,
    qr:rows.filter(row=>['dynamic','static'].includes(row.validationMode)).length};
}
function filterLabel(query:Record<string,any>) {
  // Search may contain a personal identifier; describe the presence of a filter without exporting its value.
  const labels:string[]=[];
  if(query.search) labels.push('Búsqueda');
  if(query.from) labels.push('Fecha');
  if(query.sede) labels.push('Sede');
  if(query.role) labels.push('Perfil');
  if(query.validator) labels.push('Guardia validador');
  if(query.outcome==='yes') labels.push('Autorizados');
  if(query.outcome==='no') labels.push('Rechazados');
  if(query.mode==='manual') labels.push('Excepción manual');
  if(query.mode==='qr') labels.push('QR');
  if(query.registry==='matched') labels.push('En padrón');
  if(query.registry==='unmatched') labels.push('Sin coincidencia');
  return labels.length?labels.join(' · '):'Sin filtros adicionales';
}
const summary=(s:ReturnType<typeof stats>)=>`Total: ${s.total}   |   Autorizados: ${s.approved}   |   Rechazados: ${s.rejected}   |   QR: ${s.qr}   |   Excepciones: ${s.manual}`;

const xmlHeader='<?xml version="1.0" encoding="UTF-8" standalone="yes"?>';
const sheetNs='http://schemas.openxmlformats.org/spreadsheetml/2006/main';
const relNs='http://schemas.openxmlformats.org/officeDocument/2006/relationships';
const pkgNs='http://schemas.openxmlformats.org/package/2006/relationships';
function xml(value:unknown) {
  return String(value??'').replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\ufffe\uffff]/g,'').replace(/[&<>"']/g,ch=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&apos;'}[ch]!));
}
const cell=(address:string,value:unknown,style:number)=>`<c r="${address}" s="${style}" t="inlineStr"><is><t xml:space="preserve">${xml(value)}</t></is></c>`;
const numericCell=(address:string,value:number,style:number)=>`<c r="${address}" s="${style}"><v>${value}</v></c>`;
const rowXml=(number:number,height:number,cells:string)=>`<row r="${number}" ht="${height}" customHeight="1">${cells}</row>`;
const solid=(color:string)=>`<fill><patternFill patternType="solid"><fgColor rgb="FF${color}"/><bgColor indexed="64"/></patternFill></fill>`;
const font=(size:number,color:string,bold=false)=>`<font>${bold?'<b/>':''}<sz val="${size}"/><color rgb="FF${color}"/><name val="Calibri"/><family val="2"/></font>`;
const xf=(fontId:number,fillId:number,borderId=0,numFmtId=0)=>`<xf numFmtId="${numFmtId}" fontId="${fontId}" fillId="${fillId}" borderId="${borderId}" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyNumberFormat="1" applyAlignment="1"><alignment vertical="center" wrapText="1"/></xf>`;
function workbookStyles() {
  const fonts=[font(11,INK),font(18,'FFFFFF',true),font(14,'FFFFFF',true),font(11,'FFFFFF',true),font(11,'16683B',true),font(11,'9E1932',true),font(10,MUTED)];
  const fills=['<fill><patternFill patternType="none"/></fill>','<fill><patternFill patternType="gray125"/></fill>',solid(RED),solid(INK),solid(GREY),solid('FFFFFF'),solid('E0F3E9'),solid('FCE6E8')];
  const styles=[xf(0,0),xf(1,2),xf(2,3),xf(0,4),xf(0,4,1),xf(0,5,1),xf(3,3),xf(0,5,1,164),xf(0,4,1,164),xf(4,6,1),xf(5,7,1),xf(6,5)];
  return xmlHeader+`<styleSheet xmlns="${sheetNs}"><numFmts count="1"><numFmt numFmtId="164" formatCode="dd/mm/yyyy hh:mm:ss"/></numFmts><fonts count="${fonts.length}">${fonts.join('')}</fonts><fills count="${fills.length}">${fills.join('')}</fills><borders count="2"><border><left/><right/><top/><bottom/><diagonal/></border><border><left/><right/><top/><bottom style="thin"><color rgb="FFDFE4E8"/></bottom><diagonal/></border></borders><cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs><cellXfs count="${styles.length}">${styles.join('')}</cellXfs><cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles></styleSheet>`;
}
export async function historyWorkbook(rows:any[], query:Record<string,any>, generated=Date.now()) {
  const cols=[23,32,22,20,28,22,17,18,55,30];
  const labels=['Fecha y hora (Chile)','Persona','Identificador','Sede','Perfil / padrón','Método','Movimiento','Resultado','Motivo','Validador'];
  const lines=[
    rowXml(1,34,cell('A1','CONTROL DE SEGURIDAD',1)),
    rowXml(2,28,cell('A2','Historial de ingresos | Informe de registros',2)),
    rowXml(3,24,cell('A3',`Generado: ${dateLabel(generated)} (hora de Chile) | Alcance: página consultada`,3)),
    rowXml(4,24,cell('A4',summary(stats(rows)),3)),
    rowXml(5,26,cell('A5','Filtros activos: '+filterLabel(query),3)),
    rowXml(6,22,cell('A6','Los registros mantienen su orden original. No se incluye el campo RUT ni datos de autenticación.',11)),
    rowXml(7,27,labels.map((v,i)=>cell(String.fromCharCode(65+i)+'7',v,6)).join(''))
  ];
  rows.forEach((r,i)=>{
    const f=fields(r), n=i+8, base=i%2?4:5;
    const values=[f.name,f.id,f.sede,f.role,f.method,f.movement,f.result,f.reason,f.validator];
    const lineCount=Math.max(...values.map((v,j)=>v.split(/\r?\n/).reduce((sum,s)=>sum+Math.max(1,Math.ceil(s.length/(cols[j+1]-4))),0)));
    const first=f.date?numericCell('A'+n,(f.date.getTime()-Date.UTC(1899,11,30))/86400000,i%2?8:7):cell('A'+n,'Sin fecha',base);
    const rest=values.map((v,j)=>cell(String.fromCharCode(66+j)+n,v,j===6?(f.result==='Autorizado'?9:10):base)).join('');
    lines.push(rowXml(n,Math.min(409,Math.max(27,17*lineCount+10)),first+rest));
  });
  const last=7+rows.length;
  const sheet=xmlHeader+`<worksheet xmlns="${sheetNs}" xmlns:r="${relNs}"><sheetPr><pageSetUpPr fitToPage="1"/></sheetPr><dimension ref="A1:J${last}"/><sheetViews><sheetView workbookViewId="0"><pane ySplit="7" topLeftCell="A8" activePane="bottomLeft" state="frozen"/><selection pane="bottomLeft" activeCell="A8" sqref="A8"/></sheetView></sheetViews><sheetFormatPr defaultRowHeight="16"/><cols>${cols.map((width,i)=>`<col min="${i+1}" max="${i+1}" width="${width}" customWidth="1"/>`).join('')}</cols><sheetData>${lines.join('')}</sheetData><autoFilter ref="A7:J${last}"/><mergeCells count="6">${Array.from({length:6},(_,i)=>`<mergeCell ref="A${i+1}:J${i+1}"/>`).join('')}</mergeCells><pageMargins left="0.3" right="0.3" top="0.5" bottom="0.5" header="0.2" footer="0.2"/><pageSetup paperSize="9" orientation="landscape" fitToWidth="1" fitToHeight="0"/><headerFooter><oddFooter>&amp;LControl de Seguridad&amp;C&amp;P de &amp;N&amp;RHistorial</oddFooter></headerFooter></worksheet>`;
  const entries:Record<string,string>={
    '[Content_Types].xml': xmlHeader+'<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/><Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/><Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/></Types>',
    '_rels/.rels':xmlHeader+`<Relationships xmlns="${pkgNs}"><Relationship Id="rId1" Type="${relNs}/officeDocument" Target="xl/workbook.xml"/></Relationships>`,
    'xl/workbook.xml':xmlHeader+`<workbook xmlns="${sheetNs}" xmlns:r="${relNs}"><bookViews><workbookView/></bookViews><sheets><sheet name="Historial" sheetId="1" r:id="rId1"/></sheets><definedNames><definedName name="_xlnm.Print_Titles" localSheetId="0">'Historial'!$7:$7</definedName></definedNames></workbook>`,
    'xl/_rels/workbook.xml.rels':xmlHeader+`<Relationships xmlns="${pkgNs}"><Relationship Id="rId1" Type="${relNs}/worksheet" Target="worksheets/sheet1.xml"/><Relationship Id="rId2" Type="${relNs}/styles" Target="styles.xml"/></Relationships>`,
    'xl/styles.xml':workbookStyles(),
    'xl/worksheets/sheet1.xml':sheet
  };
  return Buffer.from(zipSync(Object.fromEntries(Object.entries(entries).map(([name,value])=>[name,strToU8(value)])),{level:6}));
}


export async function historyPdf(rows:any[], query:Record<string,any>, generated=Date.now()) {
  return new Promise<Buffer>((resolve,reject)=>{
    const doc=new PDFDocument({size:'A4',layout:'landscape',margin:32,bufferPages:true,info:{Title:'Historial de ingresos | Control de Seguridad'}});
    const buffers:Buffer[]=[]; doc.on('data',chunk=>buffers.push(chunk));doc.on('end',()=>resolve(Buffer.concat(buffers)));doc.on('error',reject);
    const left=32, widths=[83,113,57,85,69,63,69,157,81], total=widths.reduce((a,b)=>a+b,0);
    const heads=['Fecha / hora','Persona','Sede','Perfil / padrón','Método','Movimiento','Resultado','Motivo','Validador'];
    const bottom=doc.page.height-47; let y=0;
    function heading() {
      doc.rect(left,25,total,5).fill('#'+RED);
      doc.fillColor('#'+INK).font('Helvetica-Bold').fontSize(18).text('CONTROL DE SEGURIDAD',left,40,{width:total,lineBreak:false});
      doc.fontSize(12).text('Historial de ingresos | Página consultada',left,64,{width:total,lineBreak:false});
      doc.fillColor('#'+MUTED).font('Helvetica').fontSize(9).text('Generado: '+dateLabel(generated)+' (hora de Chile)   |   No se incluye el campo RUT',left,82,{width:total,lineBreak:false});
      doc.rect(left,98,total,20).fill('#'+GREY);doc.fillColor('#'+INK).font('Helvetica-Bold').fontSize(9).text(summary(stats(rows)),left+8,104,{width:total-16,lineBreak:false});
      doc.fillColor('#'+MUTED).font('Helvetica').fontSize(8).text('Filtros activos: '+filterLabel(query),left,123,{width:total,height:20});
      y=145; let x=left; doc.rect(left,y,total,27).fill('#'+INK);
      heads.forEach((h,i)=>{doc.fillColor('#FFFFFF').font('Helvetica-Bold').fontSize(8.5).text(h,x+5,y+7,{width:widths[i]-10,height:22});x+=widths[i];});
      y+=27;
    }
    function height(value:string,i:number) {
      doc.font(i===6?'Helvetica-Bold':'Helvetica').fontSize(8.5);
      return doc.heightOfString(value,{width:widths[i]-10,lineGap:2});
    }
    function rowHeight(values:string[]) {return Math.max(27,Math.max(...values.map(height))+12);}
    heading();
    rows.forEach((row,index)=>{
      const f=fields(row);
      let values=[f.dateLabel,f.name,f.sede,f.role,f.method,f.movement,f.result,f.reason,f.validator];
      do {
        let h=rowHeight(values);
        if(y+h>bottom && y>172){doc.addPage();heading();}
        const max=bottom-y;
        let visible=values, leftover=values.map(()=>'');
        if(h>max) {
          visible=values.map((v,i)=>{
            if(height(v,i)+12<=max)return v;
            let lo=1,hi=v.length;
            while(lo<hi){const mid=Math.ceil((lo+hi)/2);if(height(v.slice(0,mid),i)+12<=max)lo=mid;else hi=mid-1;}
            leftover[i]=v.slice(lo); return v.slice(0,lo);
          });
          h=rowHeight(visible);
        }
        let x=left;
        doc.rect(left,y,total,h).fill(index%2?'#F1F4F7':'#FFFFFF');
        visible.forEach((v,i)=>{
          const approved=f.result==='Autorizado';
          if(i===6)doc.rect(x+1,y+1,widths[i]-2,h-2).fill(approved?'#E0F3E9':'#FCE6E8');
          doc.fillColor(i===6?approved?'#16683B':'#9E1932':'#'+INK).font(i===6?'Helvetica-Bold':'Helvetica').fontSize(8.5)
            .text(v,x+5,y+6,{width:widths[i]-10,height:h-10,lineGap:2});
          x+=widths[i];
        });
        doc.strokeColor('#DFE4E8').lineWidth(0.5).moveTo(left,y+h).lineTo(left+total,y+h).stroke();y+=h;
        values=leftover;
        if(values.some(Boolean)){doc.addPage();heading();}
      } while(values.some(Boolean));
    });
    if(!rows.length)doc.font('Helvetica').fontSize(11).fillColor('#'+MUTED).text('No hay registros para los filtros seleccionados.',left,y+15);
    const pages=doc.bufferedPageRange();
    for(let i=0;i<pages.count;i++){doc.switchToPage(pages.start+i);const fy=doc.page.height-32; const previousMargin=doc.page.margins.bottom; doc.page.margins.bottom=0;
      doc.strokeColor('#DFE4E8').moveTo(left,fy-8).lineTo(left+total,fy-8).stroke();
      doc.fillColor('#'+MUTED).font('Helvetica').fontSize(8).text('Control de Seguridad',left,fy-1,{width:total/2,lineBreak:false});
      doc.text('Página '+(i+1)+' de '+pages.count,left+total/2,fy-1,{width:total/2,align:'right',lineBreak:false}); doc.page.margins.bottom=previousMargin;
    }
    doc.end();
  });
}
