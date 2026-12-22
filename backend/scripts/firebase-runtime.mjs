import fs from 'node:fs';
import { cert, initializeApp } from 'firebase-admin/app';
import { getDatabase } from 'firebase-admin/database';

export const primaryProject = 'control-de-seguridad-b4fa7';
export const stagingProject = 'control-seguridad-staging';
export const loopback = /^(?:127\.0\.0\.1|localhost):\d+$/;
export function argsFor(allowed) {
  const result = new Map();
  for (const part of process.argv.slice(2)) {
    const match = /^--([a-z-]+)(?:=(.*))?$/s.exec(part);
    if (!match || !allowed.includes(match[1]) || result.has(match[1])) throw Error('Argumento desconocido o repetido');
    result.set(match[1], match[2] ?? 'true');
  }
  return result;
}
const requireThat=(v,m)=>{if(!v)throw Error(m)};
export function createDatabaseClient(name, { expectedProject, explicit = false, write = false, isolatedWrite = false } = {}) {
  const { GCLOUD_PROJECT, GOOGLE_CLOUD_PROJECT, FIREBASE_DATABASE_URL: rawUrl,
    FIREBASE_DATABASE_EMULATOR_HOST: dbHost, FIREBASE_AUTH_EMULATOR_HOST: authHost } = process.env;
  const projectId=GCLOUD_PROJECT || GOOGLE_CLOUD_PROJECT;
  requireThat(projectId && !(GCLOUD_PROJECT && GOOGLE_CLOUD_PROJECT && GCLOUD_PROJECT!==GOOGLE_CLOUD_PROJECT)
    && (!explicit || expectedProject) && (!expectedProject || expectedProject===projectId) && rawUrl,'Proyecto y URL explícitos no coinciden');
  const uri=new URL(rawUrl), emulator=Boolean(dbHost);
  const config={projectId,databaseURL:uri.href};
  if(emulator){
    requireThat(/^demo-[a-z0-9-]+$/.test(projectId)&&loopback.test(dbHost)&&uri.protocol==='http:'&&uri.host===dbHost&&
      uri.pathname==='/'&&uri.searchParams.size===1&&uri.searchParams.get('ns')===projectId&&!uri.hash&&!uri.username&&!uri.password&&
      (!authHost||loopback.test(authHost)), 'El emulador debe ser local y su namespace demo debe coincidir');
  } else {
    requireThat(!authHost && [primaryProject,stagingProject].includes(projectId) &&
      uri.href==='https://'+projectId+'-default-rtdb.firebaseio.com/', 'Proyecto remoto o URL no autorizados');
    requireThat(!isolatedWrite && (!write || projectId===stagingProject), 'Esta escritura no está habilitada en el proyecto principal');
    const raw=process.env.FIREBASE_SERVICE_ACCOUNT?.trim();
    const file=process.env.GOOGLE_APPLICATION_CREDENTIALS;
    requireThat(raw || file,'Falta la credencial explícita');
    let account;
    try { account=JSON.parse(raw ? (raw.startsWith('{') ? raw : Buffer.from(raw,'base64').toString('utf8')) : fs.readFileSync(file,'utf8')); }
    catch { throw Error('No se pudo leer la credencial configurada'); }
    requireThat(account.project_id===projectId && account.private_key && account.client_email,'La credencial no corresponde al proyecto');
    config.credential=cert(account);
  }
  const app=initializeApp(config,name+'-'+Date.now());
  return {app,db:getDatabase(app),projectId,emulator,databaseURL:uri.href};
}
