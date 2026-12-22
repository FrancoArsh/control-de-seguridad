import { createHash } from 'node:crypto';
import { appendFile, mkdir, readFile } from 'node:fs/promises';
import path from 'node:path';
import { performance } from 'node:perf_hooks';
import { fileURLToPath } from 'node:url';

function target(input, allowRemote){
 const url=new URL(input);
 const local=['127.0.0.1','localhost','[::1]'].includes(url.hostname);
 if(url.username||url.password||url.pathname!=='/'||url.search||url.hash||
   !['http:','https:'].includes(url.protocol)||!local&&(!allowRemote||url.protocol!=='https:'))throw Error('Destino no permitido');
 return url;
}
export async function sampleHealth(origin,{allowRemote=false,timeoutMs=3000,fetcher=fetch}={}){
 const url=target(origin,allowRemote), start=performance.now();
 const probe=async endpoint=>{
  try{
   const res=await fetcher(new URL(endpoint,url),{redirect:'error',signal:AbortSignal.timeout(timeoutMs)});
   const readable=res.headers.get('content-type')?.includes('application/json');
   if(!res.ok||!readable||!res.body){await res.body?.cancel();return {status:res.status,ok:false};}
   const reader=res.body.getReader();const chunks=[];let size=0;
   try{for(;;){const {done,value}=await reader.read();if(done)break;size+=value.byteLength;
     if(size>2048)return {status:res.status,ok:false};chunks.push(value);}
     const body=JSON.parse(Buffer.concat(chunks).toString('utf8'));
     return {status:res.status,ok:body?.ok===true};
   }catch{return {status:res.status,ok:false};}finally{await reader.cancel().catch(()=>{});}
  }catch{return {status:null,ok:false};}
 };
 const [health,ready]=await Promise.all(['/health','/ready'].map(probe));
 return {at:new Date().toISOString(),dest:createHash('sha256').update(url.origin).digest('hex'),
   healthStatus:health.status,readyStatus:ready.status,up:health.ok&&ready.ok,latencyMs:Math.round(performance.now()-start)};
}
const valid=row=>typeof row?.up==='boolean'&&Number.isFinite(Date.parse(row.at))&&Number.isFinite(row.latencyMs)&&row.latencyMs>=0;
export function summarize(samples,now=new Date()){
 const yy=now.getUTCFullYear(), mm=now.getUTCMonth();
 const min=Date.UTC(yy,mm,1),max=Date.UTC(yy,mm+1,1);
 const rows=samples.filter(row=>valid(row)&&Date.parse(row.at)>=min&&Date.parse(row.at)<max&&Date.parse(row.at)<=now.getTime()).sort((a,b)=>Date.parse(a.at)-Date.parse(b.at));
 const durations=rows.filter(r=>r.up).map(r=>r.latencyMs).sort((a,b)=>a-b);
 const recoveries=[];
 let incident=null, consecutives=0, largestProbeGapMs=0;
 for(let i=0;i<rows.length;i++){
  const row=rows[i], at=Date.parse(row.at);
  if(i>0)largestProbeGapMs=Math.max(largestProbeGapMs,at-Date.parse(rows[i-1].at));
  if(!row.up){if(i>0&&incident===null)incident=at;consecutives++;}
  else{if(incident!==null)recoveries.push(at-incident);incident=null;consecutives=0;}
 }
 return {monthUtc:now.toISOString().slice(0,7),observedChecks:rows.length,
  sampleAvailabilityPct:rows.length?100*rows.filter(r=>r.up).length/rows.length:null,
  successfulProbeP95Ms:durations.length?durations[Math.ceil(durations.length*.95)-1]:null,
  meanObservedRecoveryMs:recoveries.length?Math.round(recoveries.reduce((a,b)=>a+b,0)/recoveries.length):null,
  largestProbeGapMs,consecutiveFailures:consecutives,alert:consecutives>=3?'persistent_failure':'none'};
}
async function main() {
 const opts=new Map();
 for(const arg of process.argv.slice(2)){
  const item=/^--(origin|file|allow-remote|backup-receipt)=(.+)$/.exec(arg);
  if(!item||opts.has(item[1]))throw Error('Parámetros inválidos');
  opts.set(item[1],item[2]);
 }
 if(!opts.has('origin')||!opts.has('file'))throw Error('Se requieren --origin y --file');
 const sample=await sampleHealth(opts.get('origin'),{allowRemote:opts.get('allow-remote')==='true'});
 const output=path.resolve(opts.get('file'));
 let rows=[];
 try {
   rows=(await readFile(output,'utf8')).split(/\r?\n/).filter(Boolean).map(x=>JSON.parse(x));
 }catch(e){if(e.code!=='ENOENT')throw e;}
 if(rows.some(r=>r.dest!==sample.dest))throw Error('El archivo corresponde a otro destino');
 await mkdir(path.dirname(output),{recursive:true,mode:0o700});
 await appendFile(output,JSON.stringify(sample)+'\n',{encoding:'utf8',mode:0o600});
 let lastVerifiedBackupAt=null;
 if(opts.has('backup-receipt')){
  const b=JSON.parse(await readFile(path.resolve(opts.get('backup-receipt')),'utf8'));
  const ts=b.capturedAt;
  if(b.ok===true&&b.encrypted===true&&Number.isFinite(Date.parse(ts))&&Date.parse(ts)<=Date.now())lastVerifiedBackupAt=new Date(ts).toISOString();
 }
 const summary=summarize([...rows,sample]);
 console.log(JSON.stringify({ok:sample.up,healthStatus:sample.healthStatus,readyStatus:sample.readyStatus,...summary,lastVerifiedBackupAt}));
 if(summary.alert==='persistent_failure')process.exitCode=2;
}
if (process.argv[1]&&path.resolve(process.argv[1])===fileURLToPath(import.meta.url)) {
 main().catch(()=>{console.error(JSON.stringify({ok:false,error:'monitor_configuration_or_storage_failure'}));process.exitCode=1;});
}
