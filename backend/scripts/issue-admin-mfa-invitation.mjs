
import fs from 'node:fs/promises';
import path from 'node:path';
import { randomBytes,createHash,randomUUID } from 'node:crypto';
import { getAuth } from 'firebase-admin/auth';
import { deleteApp } from 'firebase-admin/app';
import { argsFor,createDatabaseClient } from './firebase-runtime.mjs';
import { withDirectoryOperation } from '../dist/guard-operation.js';

const args=argsFor(['project','uid','output','approval']);
const uid=args.get('uid'),output=args.get('output'),approval=args.get('approval');
if(!uid||!/^[-\w]{1,128}$/.test(uid)||!output||!/^[\w.-]{4,120}$/.test(approval||'')||
 !/^127\.0\.0\.1:\d+$/.test(process.env.FIREBASE_AUTH_EMULATOR_HOST||''))throw Error('Indique UID, salida privada, autorización y emuladores demo');
const {app,db}=createDatabaseClient('mfa-invite',{expectedProject:args.get('project'),explicit:true,write:true,isolatedWrite:true});
try{
 await withDirectoryOperation(db,async()=>{
  const user=await getAuth(app).getUser(uid),m=(await db.ref('portalProfiles/'+uid).get()).val();
  if(user.disabled||!user.emailVerified||m?.role!=='admin'||m.active!==true||!/^[\w-]{1,128}$/.test(m.id||''))throw Error('Administrador de demo no habilitado con correo verificado');
  const profile=(await db.ref('admins/'+m.id).get()).val();
  const prev=(await db.ref('adminMfa/'+uid).get()).val();
  if(profile?.authUid!==uid||profile.active!==true||profile.role!=='admin'||prev?.secret)throw Error('Falta un vínculo válido o ya hay un factor activo');
  const value=randomBytes(32).toString('hex'), until=Date.now()+15*60000;
  const target=path.resolve(output);
  await fs.writeFile(target,JSON.stringify({invitation:value,expiresAt:new Date(until).toISOString()}),{mode:0o600,flag:'wx'});
  const event=db.ref('adminAuditLog').push().key;
  await db.ref().update({['adminMfa/'+uid]:{required:true,version:randomUUID(),invitation:{hash:createHash('sha256').update(value).digest('hex'),until}},
    ['portalActiveSessions/'+uid]:null,['adminAuditLog/'+event]:{entityType:'admin',entityId:m.id,action:'admin.mfa.invitation_issued',
      timestamp:Date.now(),approvalRef:approval}});
  console.log(JSON.stringify({issued:true,expiresInMinutes:15,isolated:true}));
 });
}finally{await deleteApp(app);}
