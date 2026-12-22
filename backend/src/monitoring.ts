import { randomUUID, timingSafeEqual } from 'node:crypto';
import { performance } from 'node:perf_hooks';
import type { Application, Request } from 'express';
import type { Auth } from 'firebase-admin/auth';
import type { Database } from 'firebase-admin/database';

const observeRoutes: Record<string,string> = { '/health':'health','/ready':'readiness',
  '/validate':'validation','/portal/guard/exception':'exception','/portal/login':'login',
  '/portal/password-reset':'password_reset','/portal/logout':'logout','/portal/me':'session' };
const MAX_EVENTS=4096;
const PENDING=['accessState','staffAccessState/guard','staffAccessState/admin'];
const MAX_QUERY=51;

type Options={isConfigured:()=>boolean; token?:string; cacheMs?:number; timeoutMs?:number;
  emit?:(line:string)=>void; now?:()=>number};
type Observation={at:number;durationMs:number;status:number;route:string};

function routeName(req:Request):string {
  if (req.path.startsWith('/portal/mfa/')) return 'mfa';
  if (req.path === '/portal/users' || req.path.startsWith('/portal/users/')) return 'directory';
  const label = Object.prototype.hasOwnProperty.call(observeRoutes,req.path) ? observeRoutes[req.path] : null;
  return label || 'other';
}

export function percentile95(numbers:number[]):number|null {
  if (!numbers.length) return null;
  const sorted=[...numbers].sort((a,b)=>a-b);
  return sorted[Math.ceil(sorted.length*.95)-1];
}

// An in-flight operation is shared even after an HTTP timeout. This bounds the
// upstream work to one group of reads during a hanging Firebase connection.
export function createCachedProbe<T>(load:()=>Promise<T>, fallback:()=>T, cacheMs:number, timeoutMs:number, now=Date.now) {
  let cache:{value:T;until:number}|undefined;
  let upstream:Promise<T>|undefined;
  let response:Promise<T>|undefined;
  function start() {
    upstream=Promise.resolve().then(load).catch(()=>fallback());
    void upstream.finally(()=>{upstream=undefined;});
  }
  return async ():Promise<T>=>{
    if (cache && cache.until>now()) return cache.value;
    if (response) return response;
    if (!upstream) start();
    const active=upstream!;
    response=new Promise<T>(resolve=>{
      const timer=setTimeout(()=>resolve(fallback()),timeoutMs);
      void active.then(value=>{clearTimeout(timer);resolve(value);});
    }).then(value=>{cache={value,until:now()+cacheMs};return value;})
      .finally(()=>{response=undefined;});
    return response;
  };
}

export function installMonitoring(app:Application,db:Database,auth:Auth,options:Options):void {
  const now=options.now||Date.now, emit=options.emit||console.info;
  const timeoutMs=options.timeoutMs??1500, cacheMs=options.cacheMs??15_000;
  const token=options.token && /^[a-zA-Z0-9_-]{32,200}$/.test(options.token) ? options.token : undefined;
  const events:Array<Observation|undefined>=Array(MAX_EVENTS);
  let offset=0, samples=0, droppedAt=-1, logged=0, logWindow=now();
  let http500=0,http503=0,validationsApproved=0,validationsRejected=0;
  const startedAt=now();

  app.use((req,res,next)=>{
    const requestId=randomUUID(), route=routeName(req), start=performance.now();
    res.setHeader('X-Request-ID',requestId);
    res.once('finish',()=>{
      if (req.path==='/internal/monitoring') return;
      const at=now(), status=res.statusCode, durationMs=Math.round(performance.now()-start);
      if(events[offset]) droppedAt=events[offset]!.at;
      events[offset]={at,durationMs,status,route};
      offset=(offset+1)%MAX_EVENTS;samples=Math.min(samples+1,MAX_EVENTS);
      if(status===500) http500++; if(status===503) http503++;
      if(route==='validation'||route==='exception'){
        if(status>=200&&status<300) validationsApproved++;
        if(status>=400&&status<500) validationsRejected++;
      }
      if(at-logWindow>=60_000){logWindow=at;logged=0;}
      if(route!=='other' && (route!=='health'&&route!=='readiness'||status>=500) && logged<300){
        logged++;
        emit(JSON.stringify({type:'http_observation',at:new Date(at).toISOString(),requestId,route,status,durationMs}));
      }
    });
    next();
  });

  const ready=createCachedProbe(async ()=>{
    if (!options.isConfigured()) return false;
    const checkAuth=auth.getUser('monitoring-probe-unassigned-v1').then(()=>true,(err:unknown)=>
      (err as {code?:string})?.code==='auth/user-not-found');
    const checkRtdb=db.ref('_readyProbe').get().then(async ()=> (await db.ref('.info/connected').once('value')).val()===true)
      .catch(()=>false);
    const health=await Promise.all([checkAuth,checkRtdb]);
    return health.every(Boolean);
  },()=>false,cacheMs,timeoutMs,now);

  app.get('/ready',async (_req,res)=>{
    const healthy=await ready();
    res.setHeader('Cache-Control','no-store');
    res.status(healthy?200:503).json({ok:healthy});
  });

  const operational=createCachedProbe<{pendingAudit:number|null;pendingCapped:boolean;prolongedLocks:number|null;locksCapped:boolean}>(async()=>{
    const [pending,...locks]=await Promise.all([
      Promise.all(PENDING.map(async path=>(await db.ref(path).orderByChild('_pendingAccess/status')
        .equalTo('pending').limitToFirst(MAX_QUERY).get()).numChildren())),
      ...['guardOperationLocks','directoryLocks'].map(async path=>{
        let count=0;
        const snap=await db.ref(path).orderByKey().limitToFirst(MAX_QUERY).get();
        snap.forEach(child=>{
          const start=Number(child.val()?.startedAt);
          if(Number.isFinite(start)&&start>0&&now()-start>=120_000)count++;
          return false;
        });
        return {count,sampled:snap.numChildren()};
      })
    ]);
    return {pendingAudit:pending.reduce((a,b)=>a+b,0), pendingCapped:pending.includes(MAX_QUERY),
      prolongedLocks:locks.reduce((a,b)=>a+b.count,0), locksCapped:locks.some(x=>x.sampled===MAX_QUERY)};
  },()=>({pendingAudit:null,pendingCapped:false,prolongedLocks:null,locksCapped:false}),
  Math.max(cacheMs,60_000),timeoutMs,now);

  app.get('/internal/monitoring',async(req,res)=>{
    res.setHeader('Cache-Control','no-store');
    if(!token)return res.sendStatus(404);
    const candidate=req.get('authorization')||'';
    const expected=Buffer.from('Bearer '+token), actual=Buffer.from(candidate);
    if(actual.length!==expected.length||!timingSafeEqual(actual,expected))return res.status(401).json({ok:false});
    const cutoff=now()-600_000;
    const window=events.filter((item):item is Observation=>!!item&&item.at>=cutoff &&
      item.route!=='health'&&item.route!=='readiness');
    const infra=await operational();
    const healthy=await ready();
    return res.json({ok:healthy,windowSeconds:600,startedAt,samples,sampleCapped:droppedAt>=cutoff,
      observedP95Ms:percentile95(window.map(x=>x.durationMs)),
      recent500:window.filter(x=>x.status===500).length,recent503:window.filter(x=>x.status===503).length,
      http500,http503,validationsApproved,validationsRejected,...infra});
  });
}
