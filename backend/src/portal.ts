import { auditRecord } from './security-audit';
import { createQrSessionService, newPortalQrGrant, staff, type QrBinding } from './qr-session';
import { createAuthRate } from './auth-rate';
import { adminMfa, MfaFailure } from './admin-mfa';
import { inspectDirectory } from './identity-directory';
import { authEndpoint, localMailbox, requestPasswordReset, normalizeEmail, validEmail } from './portal-auth';
import { collections, isRole, normalizeRut, exceptionEvidenceId, writeProfile, DuplicateRut } from './registry';
import { Router, Request, Response, NextFunction } from 'express';
import { getAuth } from 'firebase-admin/auth';
import type { Database } from 'firebase-admin/database';
import crypto from 'crypto';
import axios from 'axios';
import { historyPdf, historyWorkbook } from './history-report';
import { startShift, endShift, activeShiftForGuard, GuardSessionEnded } from './shifts';
import { withDirectoryOperation, withGuardOperation, GuardOperationBusy } from './guard-operation';
import { resolvePortalIdentity } from './portal-roles';
import { readGuardReport } from './guard-report';
import { readGuardSummary } from './guard-summary';
import { HistoryInputError, readHistoryPage } from './history';
import { commitManualAccess } from './manual-access';
import { SELF_VALIDATION_MESSAGE, GUARD_IDENTITY_REVIEW_MESSAGE } from './access-transaction';
import { AccessAuditBlocked, AccessPublicationPending, validDatabaseKey, credentialStatePath, type StaffCredentialRole } from './access-transaction';

type Profile = { uid: string; id: string; role: 'admin' | 'guard' | 'member'; name: string; tipoUsuario?: 'Estudiante' | 'Docente'; demonstration?: boolean };
function publicProfile({ uid, id, role, name, tipoUsuario, demonstration }: Profile): Profile {
  return { uid, id, role, name, ...(tipoUsuario ? { tipoUsuario } : {}), ...(demonstration ? { demonstration: true } : {}) };
}
class DirectoryAuthorizationLost extends Error {}
const cookieName = 'control_session';
const digest = (value: string) => crypto.createHash('sha256').update(value).digest('hex');
function sessionCookie(req: Request) {
  const tab = req.get('X-Portal-Tab');
  if (tab === undefined) return cookieName;
  return /^[A-Za-z0-9.-]{1,64}$/.test(tab) ? cookieName + '_' + tab : null;
}

function sessionKey(req: Request) {
  const name = sessionCookie(req);
  if (!name) return null;
  const prefix = name + '=';
  const raw = (req.headers.cookie || '').split(';').map(v => v.trim()).find(v => v.startsWith(prefix))?.slice(prefix.length);
  return raw && /^[a-f0-9]{64}$/.test(raw) ? digest(raw) : null;
}

// Recheck a guard's current session inside the shared operation lock.
export async function guardPortalSessionCurrent(db: Database, req: Request, profile: Profile) {
  const key = sessionKey(req);
  if (!key || profile.role !== 'guard') return false;
  const [sessionSnap, activeSnap] = await Promise.all([
    db.ref('portalSessions/'+key).get(), db.ref('portalActiveSessions/'+profile.uid).get()
  ]);
  const session = sessionSnap.val();
  return activeSnap.val() === key && session?.uid === profile.uid && session?.id === profile.id &&
    session?.role === 'guard' && session.expiresAt > Date.now();
}
export function installPortal(app: Router, db: Database, qr: (id: string, role: StaffCredentialRole | undefined, binding: QrBinding) => Promise<any>, qrStatus: (id: string, token: string, role?: StaffCredentialRole) => Promise<{ renew: boolean }>) {
  const router = Router();
  const mfa=adminMfa(db);
  const qrSession=createQrSessionService(db);
  const cookieOptions = { httpOnly: true, secure: ['production', 'staging'].includes(process.env.NODE_ENV || ''), sameSite: 'strict' as const, path: '/' };
  const rate=createAuthRate(db,process.env.AUTH_RATE_KEY || process.env.JWT_SECRET || '');
  const SESSION_MAX_AGE_MS=6*60*60_000;
  const rateTimer=setInterval(()=>void rate.cleanup().catch(()=>undefined),5*60_000);
  rateTimer.unref?.();
  async function budget(req:Request,res:Response,operation:Parameters<typeof rate.consume>[0],account:string){
    try{
      const limit=await rate.consume(operation,req.ip||'unknown',account);
      if(limit.allowed)return true;
      res.status(429).set('Retry-After',String(limit.retryAfter)).json({ok:false,error:'Demasiadas solicitudes. Intenta nuevamente más tarde.'});
    }catch{
      void rate.refused().catch(()=>undefined);
      res.status(503).json({ok:false,error:'Operación temporalmente no disponible. Intenta nuevamente.'});
    }
    return false;
  }
  const sessionCleanupTimer = setInterval(() => {
    void db.ref('portalSessions').orderByChild('expiresAt').endAt(Date.now()).limitToFirst(500).get()
      .then(snapshot => {
        const updates: Record<string, null> = {};
        const now = Date.now();
        for (const [key, value] of Object.entries(snapshot.val() || {})) {
          if (Number((value as any)?.expiresAt || 0) <= now) updates[`portalSessions/${key}`] = null;
        }
        if (Object.keys(updates).length) return db.ref().update(updates);
      })
      .catch(error => console.error('portal session cleanup error:', error));
  }, 5 * 60_000);
  sessionCleanupTimer.unref?.();

  app.use(async (req: Request, res: Response, next: NextFunction) => {
    const key = sessionKey(req);
    if (!key) return next();
    res.setHeader('Cache-Control', 'no-store');
    if (!['GET', 'HEAD', 'OPTIONS'].includes(req.method) && req.headers['x-portal-request'] !== '1') {
      return res.status(403).json({ ok: false, error: 'Solicitud no autorizada.' });
    }
    try {
      const session = (await db.ref(`portalSessions/${key}`).get()).val();
      if (session?.expiresAt > Date.now() && validDatabaseKey(session.uid)) {
        const activeKey = (await db.ref(`portalActiveSessions/${session.uid}`).get()).val();
        if (activeKey !== key) {
          // Keep the old record until it expires so all clients get the same reason.
          // Do not clear the cookie here: a delayed response could clear a newer cookie.
          if (activeKey) res.locals.portalSessionReplaced = true;
          return next();
        }
        const current = await resolvePortalIdentity(db, session.uid);
        if (current && current.id === session.id && current.role === session.role && current.sessionVersion === session.sessionVersion &&
            current.validSince === session.validSince && await mfa.permits(current,session.mfaVersion)) {
          (req as any).portal = publicProfile(current);
          if (current.role === 'admin') (req as any).admin = { uid: current.uid, name: current.name };
          if (current.role === 'guard') (req as any).guard = { id: current.id, name: current.name };
        } else {
          await db.ref(`portalSessions/${key}`).remove();
          res.clearCookie(sessionCookie(req)!, cookieOptions);
        }
      } else if (session) await db.ref(`portalSessions/${key}`).remove();
      next();
    } catch { res.status(503).json({ ok: false, error: 'No se pudo verificar la sesion. Intenta nuevamente.' }); }
  });

  router.use((_req, res, next) => { res.setHeader('Cache-Control', 'no-store'); next(); });
  router.post('/login', async (req, res) => {
    if (req.headers['x-portal-request'] !== '1') return res.status(403).json({ ok: false, error: 'Solicitud no autorizada.' });
    const name = sessionCookie(req);
    if (!name) return res.status(400).json({ ok: false, error: 'Identificador de pestaña inválido.' });
    const email = typeof req.body?.email === 'string' ? req.body.email.trim() : '';
    const password = req.body?.password;
    if (!validEmail(email) || typeof password !== 'string' || !password || password.length > 1024) {
      return res.status(400).json({ ok: false, error: 'Completa el correo y la contraseña.' });
    }
    if(!await budget(req,res,'login',email))return;
    const endpoint = authEndpoint('signInWithPassword');
    if (!endpoint) return res.status(503).json({ ok: false, error: 'El administrador debe configurar Firebase Authentication.' });
    try {
      const result = await axios.post(endpoint, { email, password, returnSecureToken: true }, { timeout: 10000, maxRedirects: 0 });
      const identity = await getAuth().verifyIdToken(result.data.idToken, true);
      const current = await resolvePortalIdentity(db, identity.uid);
      if (!current) return res.status(403).json({ ok: false, error: 'Tu cuenta no tiene un perfil habilitado. Contacta al administrador.' });
      if (identity.auth_time * 1000 < current.validSince) return res.status(401).json({ ok: false, error: 'Vuelve a iniciar sesión.' });
      const mfaVersion=await mfa.login(current,req.body?.otp);
      const value = crypto.randomBytes(32).toString('hex');
      const maxAge = SESSION_MAX_AGE_MS;
      const key = digest(value);
      const oldKey = sessionKey(req);
      // Publish the session and change the account's active key in one atomic write.
      // Competing logins cannot leave two active keys; the last committed login wins.
      await db.ref().update({
        [`portalSessions/${key}`]: { ...current, ...(mfaVersion?{mfaVersion}:{}), expiresAt: Date.now() + maxAge },
        [`portalActiveSessions/${current.uid}`]: key,
        [credentialStatePath(current.id,staff(current.role))+'/qrGrant']:newPortalQrGrant(current,key),
        [credentialStatePath(current.id,staff(current.role))+'/qrReplacement']:null,
        ...(oldKey && oldKey !== key ? { [`portalSessions/${oldKey}`]: null } : {})
      });
      res.cookie(name, value, { ...cookieOptions, maxAge });
      await rate.clearSuccessfulLogin(email).catch(()=>undefined);
      return res.json({ ok: true, user: publicProfile(current) });
    } catch (error: any) {
      if(error instanceof MfaFailure){
        if(error.status===429)res.set('Retry-After','300');
        return res.status(error.status).json({ok:false,reason:error.reason,error:error.message});
      }
      const code = error.response?.data?.error?.message || '';
      if (['INVALID_LOGIN_CREDENTIALS', 'EMAIL_NOT_FOUND', 'INVALID_PASSWORD', 'USER_DISABLED'].includes(code)) {
        return res.status(401).json({ ok: false, error: 'Correo o contraseña incorrectos, o cuenta deshabilitada.' });
      }
      return res.status(503).json({ ok: false, error: 'No fue posible iniciar sesion. Intenta nuevamente.' });
    }
  });


  router.post('/mfa/:operation', async (req,res)=>{
    if(req.headers['x-portal-request']!=='1')return res.status(403).json({ok:false,error:'Solicitud no autorizada.'});
    const email=normalizeEmail(req.body?.email),password=req.body?.password;
    if(!email||typeof password!=='string'||!password||password.length>1024)return res.status(400).json({ok:false,error:'Ingresa tu correo y contraseña.'});
    const endpoint=authEndpoint('signInWithPassword');
    if((process.env.ADMIN_MFA_MODE||'off')==='off'||!endpoint)return res.status(503).json({ok:false,error:'La configuración del segundo factor no está activa aquí.'});
    if(!await budget(req,res,'mfa',email))return;
    const invalid=()=>res.status(401).json({ok:false,error:'No se pudo validar la identidad administrativa.'});
    try{
      const result=await axios.post(endpoint,{email,password,returnSecureToken:true},{timeout:10000,maxRedirects:0});
      const identity=await getAuth().verifyIdToken(result.data.idToken,true);
      const current=await resolvePortalIdentity(db,identity.uid);
      const age=Date.now()-identity.auth_time*1000;
      if(!current||current.role!=='admin'||identity.email_verified!==true||age< -2000||age>60_000||
        identity.auth_time*1000<current.validSince)return invalid();
      const fields=await mfa.operate(current,req.params.operation,req.body||{});
      return res.json({ok:true,...fields});
    }catch(error:any){
      if(error instanceof MfaFailure){
        if(error.status===429)res.set('Retry-After','300');
        return res.status(error.status).json({ok:false,reason:error.reason,error:error.message});
      }
      if(error.response?.status===400||error.code==='auth/id-token-revoked')return invalid();
      // Never log the body, provider response or secret-bearing errors.
      return res.status(503).json({ok:false,error:'No se pudo procesar el segundo factor.'});
    }
  });
  router.post('/password-reset', async (req, res) => {
    if (req.headers['x-portal-request'] !== '1') return res.status(403).json({ ok: false, error: 'Solicitud no autorizada.' });
    const email = normalizeEmail(req.body?.email) || '';
    if (!validEmail(email)) return res.status(400).json({ ok: false, error: 'Ingresa un correo electrónico válido.' });
    const generic = { ok: true, message: process.env.FIREBASE_AUTH_EMULATOR_HOST
      ? 'Modo local. Si la cuenta existe, el enlace estará en el emulador de Firebase. No se envían correos reales.'
      : 'Si el correo corresponde a una cuenta habilitada y podemos procesar la solicitud, recibirás un enlace. Revisa también la carpeta de spam.' };
    const unavailable = () => res.status(503).json({ ok: false, error: 'La recuperación no está disponible. Intenta más tarde o contacta a administración.' });
    if(!await budget(req,res,'reset',email))return;
    const endpoint = authEndpoint('sendOobCode');
    if (!endpoint) return unavailable();
    if (!process.env.FIREBASE_AUTH_EMULATOR_HOST && localMailbox(email)) {
      return res.status(400).json({ ok: false, error: 'Este dominio de demostración no recibe correo. Solicita a administración un buzón habilitado.' });
    }
    const outcome = await requestPasswordReset(email, endpoint);
    if (outcome === 'unavailable') return unavailable();
    return res.json(generic);
  });
  router.post('/logout', async (req, res) => {
    if (req.headers['x-portal-request'] !== '1') return res.sendStatus(403);
    try {
      const key = sessionKey(req);
      if (key) {
        const revoke = async () => {
          const old=(await db.ref('portalSessions/'+key).get()).val();
          if(validDatabaseKey(old?.id)&&isRole(old?.role))await qrSession.dropIfOwned(old.id,staff(old.role),key);
          await db.ref('portalSessions/'+key).remove();
        };
        const profile: Profile | undefined = (req as any).portal;
        if (profile?.role === 'guard') {
          const closed = await withGuardOperation(db, profile.id, 'guard-logout', async () => {
            // An expired/replaced session may always be cleared; it cannot prevent security revocation.
            if (await guardPortalSessionCurrent(db, req, profile) && await activeShiftForGuard(db, profile.id)) return false;
            await revoke();
            return true;
          });
          if (!closed) return res.status(409).json({ok:false,reason:'SHIFT_ACTIVE',
            error:'Debes finalizar tu turno antes de cerrar sesión.'});
        } else await revoke();
      }
      const name = sessionCookie(req);
      if (name) res.clearCookie(name, cookieOptions);
      return res.json({ ok: true });
    } catch {
      return res.status(503).json({ ok: false, error: 'No se pudo comprobar el turno o cerrar la sesión. Reintenta.' });
    }
  });
  router.use((req, res, next) => {
    if ((req as any).portal) return next();
    if (res.locals.portalSessionReplaced) {
      return res.status(401).json({ ok: false, reason: 'SESSION_REPLACED', error: 'Tu cuenta inició sesión en otro navegador o dispositivo.' });
    }
    return res.status(401).json({ ok: false, error: 'Inicia sesion para continuar.' });
  });
  router.get('/me', (req, res) => res.json({ ok: true, user: (req as any).portal }));

  router.use('/users', async (req, res, next) => {
    const admin=(req as any).portal;
    if(admin?.role !== 'admin') return res.status(403).json({ok:false,error:'Solo administradores pueden gestionar usuarios.'});
    if(await budget(req,res,req.method==='GET'?'admin-read':'admin-write',admin.uid))next();
  });

  router.get('/users', async (_req, res) => {
    try {
      const data = (await inspectDirectory(db, getAuth())).map(({ profile, authEmail, ...row }) => ({
        ...row, email: row.email || (row.linkOk ? authEmail : null)
      }));
      res.setHeader('Cache-Control', 'no-store');
      return res.json({ ok: true, count: data.length, data });
    } catch { return res.status(503).json({ ok: false, error: 'No se pudo cargar la lista de usuarios.' }); }
  });

  router.get('/guards', async (req, res) => {
    if ((req as any).portal?.role !== 'admin') return res.status(403).json({ ok: false, error: 'Solo administradores pueden consultar guardias.' });
    try {
      const [guardsSnap, shiftsSnap] = await Promise.all([db.ref('guards').get(), db.ref('guardShifts').get()]);
      const shifts = Object.entries(shiftsSnap.val() || {}).map(([id, value]: [string, any]) => ({ ...value, id }));
      const data = await Promise.all(Object.entries(guardsSnap.val() || {}).map(async ([id, value]: [string, any]) => {
        const uid = value?.authUid || null;
        let email = value?.email || null;
        if (!email && uid) { try { email = (await getAuth().getUser(uid)).email || null; } catch {} }
        const activeShift = shifts.filter(shift => shift.guardId === id && shift.active !== false && !shift.endTimestamp)
          .sort((a, b) => Number(b.startTimestamp || 0) - Number(a.startTimestamp || 0))[0] || null;
        return { id, name: value?.name || id, email, active: value?.active !== false, lastLogin: value?.lastLogin || null, activeShift: activeShift ? { id: activeShift.id || null, startTimestamp: activeShift.startTimestamp || null } : null };
      }));
      return res.json({ ok: true, count: data.length, data });
    } catch { return res.status(503).json({ ok: false, error: 'No se pudo cargar el panel de guardias.' }); }
  });

  router.get('/guard-report', async (req, res) => {
    if ((req as any).portal?.role !== 'admin') return res.status(403).json({ ok: false, error: 'Solo administradores pueden consultar el historial de guardias.' });
    try {
      return res.json({ ok: true, ...await readGuardReport(db, req.query) });
    } catch (error) {
      if (error instanceof HistoryInputError) return res.status(400).json({ ok: false, error: error.message });
      return res.status(503).json({ ok: false, error: 'No se pudo cargar el historial de guardias.' });
    }
  });

  router.post('/users', async (req, res) => {
    const email = normalizeEmail(req.body?.email) || '';
    const name = String(req.body?.name || '').trim();
    const role = String(req.body?.role || 'member').trim().toLowerCase();
    const password = req.body?.password;
    const demoInput = req.body?.demonstration;
    if (demoInput !== undefined && typeof demoInput !== 'boolean') {
      return res.status(400).json({ ok: false, error: 'La marca de demostración debe ser verdadera o falsa.' });
    }
    const demonstration = demoInput === true;
    const rut = normalizeRut(req.body?.rut);
    if (!rut) return res.status(400).json({ ok: false, error: 'El RUT es obligatorio y debe incluir un dígito verificador válido.' });
    if (!process.env.FIREBASE_AUTH_EMULATOR_HOST && localMailbox(email)) {
      return res.status(400).json({ ok: false, error: 'Usa una dirección que pueda recibir correos de recuperación.' });
    }
    const memberType = req.body?.tipoUsuario ?? 'Estudiante';
    if (role === 'member' && !['Estudiante', 'Docente'].includes(memberType)) {
      return res.status(400).json({ ok: false, error: 'Tipo de credencial inválido.' });
    }
    if (typeof req.body?.email !== 'string' || !validEmail(email) || typeof req.body?.name !== 'string' || name.length < 2 || name.length > 120 || !isRole(role) || typeof password !== 'string' || password.length < 12 || password.length > 1024) {
      return res.status(400).json({ ok: false, error: 'Correo, nombre, rol y una contraseña de al menos 12 caracteres son obligatorios.' });
    }
    if (req.body?.id) return res.status(400).json({ ok: false, error: 'El identificador se genera automaticamente.' });
    try {
      const id = await writeProfile(db, rut, null, async () => {
        if ((await resolvePortalIdentity(db, (req as any).portal.uid))?.role !== 'admin') throw new DirectoryAuthorizationLost();
        const authUser = await getAuth().createUser({ email, password, displayName: name, disabled: false });
        const id = authUser.uid;
        const collection = collections[role];
        const timestamp = Date.now();
        const auditKey = db.ref('adminAuditLog').push().key!;
        const records = {
          [`${collection}/${id}`]: { name, email, role: role === 'member' ? memberType.toLowerCase() : role,
            ...(role === 'member' ? { tipoUsuario: memberType } : {}), rut, active: true, ...(demonstration ? { demonstration: true } : {}), authUid: id, createdAt: timestamp },
          [`portalProfiles/${id}`]: { id, role, active: true },
          [`adminAuditLog/${auditKey}`]: { actorId: (req as any).portal.uid, action: 'portal.user.create', entityType: role, entityId: id, demonstration, timestamp, ip: req.ip || null }
        };
        try {
          await db.ref().update(records);
        } catch (writeError) {
          // Resolve an ambiguous acknowledgement before compensating in Auth.
          const mapping = await db.ref(`portalProfiles/${id}`).get();
          if (!mapping.exists()) {
            await getAuth().deleteUser(id);
            throw writeError;
          }
          if (mapping.child('id').val() !== id || mapping.child('role').val() !== role) throw writeError;
        }
        return id;
      });
      return res.status(201).json({ ok: true, user: { id, uid: id, email, name, role, rut, active: true, demonstration } });
    } catch (error: any) {
      if (error instanceof DuplicateRut) return res.status(409).json({ ok: false, error: 'El RUT ya está asociado a otro perfil.' });
      if (error instanceof DirectoryAuthorizationLost) return res.status(403).json({ ok: false, error: 'Sin permisos.' });
      if (error?.code === 'auth/invalid-email') return res.status(400).json({ ok: false, error: 'Correo electrónico inválido.' });
      if (error?.code === 'auth/email-already-exists') return res.status(409).json({ ok: false, error: 'El correo ya está registrado.' });
      console.error('No fue posible crear la cuenta.', error?.code || 'unavailable');
      return res.status(503).json({ ok: false, error: 'No se pudo confirmar el alta. Revisa la cuenta en Firebase Authentication y su perfil antes de repetir.' });
    }
  });

  router.patch('/users/:role/:id/profile', async (req, res) => {
    const { role, id } = req.params;
    const { name, sede, tipoUsuario, rut } = req.body || {};
    const normalizedRut = normalizeRut(rut);
    if (!normalizedRut) return res.status(400).json({ ok: false, error: 'RUT inválido.' });
    if (!isRole(role) || !validDatabaseKey(id) ||
        typeof name !== 'string' || name.trim().length < 2 || name.length > 120 ||
        typeof sede !== 'string' || sede.length > 120 ||
        role === 'member' && !['Estudiante', 'Docente'].includes(tipoUsuario)) {
      return res.status(400).json({ ok: false, error: 'Datos del perfil invalidos.' });
    }
    try {
      const path = `${collections[role]}/${id}`;
      const update = async () => {
        if ((await resolvePortalIdentity(db, (req as any).portal.uid))?.role !== 'admin') throw new DirectoryAuthorizationLost();
        if (!(await db.ref(path).get()).exists()) return false;
        const auditKey = db.ref('adminAuditLog').push().key!;
        await db.ref().update({
          [path + '/name']: name.trim(),
          [path + '/sede']: sede.trim(),
          [path + '/rut']: normalizedRut,
          ...(role === 'member' ? { [path + '/tipoUsuario']: tipoUsuario, [path + '/role']: tipoUsuario.toLowerCase() } : {}),
          [`adminAuditLog/${auditKey}`]: { actorId: (req as any).portal.uid, action: 'portal.profile.update', entityId: id, entityType: role, timestamp: Date.now() }
        });
        return true;
      };
      const saved = await writeProfile(db, normalizedRut, path, () => role === 'guard'
        ? withGuardOperation(db, id, 'identity-update', update) : update());
      if (!saved) return res.status(404).json({ ok: false, error: 'Perfil no encontrado.' });
      return res.json({ ok: true });
    } catch (error) {
      if (error instanceof DuplicateRut) return res.status(409).json({ ok: false, error: 'El RUT ya está asociado a otro perfil.' });
      if (error instanceof DirectoryAuthorizationLost) return res.status(403).json({ ok: false, error: 'Sin permisos.' });
      return res.status(503).json({ ok: false, error: 'No se pudo editar el perfil.' });
    }
  });

  router.patch('/users/:uid', async (req, res) => {
    const uid = String(req.params.uid || '').trim();
    if (!uid || !/^[A-Za-z0-9_-]{1,128}$/.test(uid)) return res.status(400).json({ ok: false, error: 'Identificador invalido.' });
    const active = req.body?.active;
    if (typeof active !== 'boolean') return res.status(400).json({ ok: false, error: 'El estado active debe ser booleano.' });
    if (uid === (req as any).portal.uid && !active) return res.status(409).json({ ok: false, error: 'No puedes desactivar tu propia cuenta.' });
    try {
      let mapping = (await db.ref(`portalProfiles/${uid}`).get()).val();
      if (!mapping) {
        for (const [role, collection] of [['guard', 'guards'], ['member', 'students']]) {
          if ((await db.ref(`${collection}/${uid}`).get()).exists()) { mapping = { role, id: uid }; break; }
        }
      }
      if (!validDatabaseKey(mapping?.id) || !['admin', 'guard', 'member'].includes(mapping.role)) return res.status(409).json({ ok: false, error: 'Perfil no vinculado.' });
      const updateAccount = async () => {
        const actor = (req as any).portal.uid;
        if (mapping.role === 'admin') {
          const [reviewedMapping, actorProfile] = await Promise.all([
            db.ref(`portalProfiles/${uid}`).get(), resolvePortalIdentity(db, actor)
          ]);
          const fresh = reviewedMapping.val();
          if (actorProfile?.role !== 'admin' || fresh?.role !== 'admin' || fresh.id !== mapping.id) return null;
        }
        const collection = mapping.role === 'admin' ? 'admins' : mapping.role === 'guard' ? 'guards' : 'students';
        const currentProfile = (await db.ref(`${collection}/${mapping.id}`).get()).val();
        if (!currentProfile || (currentProfile.authUid && currentProfile.authUid !== uid) ||
            (mapping.role === 'admin' && (currentProfile.authUid !== uid || currentProfile.role !== 'admin'))) return null;
        const auditKey = db.ref('adminAuditLog').push().key!;
        const updates: Record<string, any> = {
          [`portalProfiles/${uid}/id`]: mapping.id,
          [`portalProfiles/${uid}/role`]: mapping.role,
          [`portalProfiles/${uid}/active`]: active,
          // Re-enabling an account never revalidates pre-revocation cookies.
          ...(!active ? { [`portalProfiles/${uid}/sessionVersion`]: crypto.randomUUID(),
            [`portalActiveSessions/${uid}`]: null } : {}),
          [`adminAuditLog/${auditKey}`]: { actorId: actor, entityId: uid, entityType: mapping.role,
            action: active ? 'portal.user.activate' : 'portal.user.deactivate', timestamp: Date.now(), ip: req.ip || null },
          [`${collection}/${mapping.id}/active`]: active
        };
        // Revocation participates in the same per-person transaction as QR use.
        const credentialPath=credentialStatePath(mapping.id,staff(mapping.role));
        updates[credentialPath+'/accessDisabled']=!active;
        if(!active){updates[credentialPath+'/qrGrant']=null;updates[credentialPath+'/qrReplacement']=null;}
        // Fail closed if Firebase Auth is unavailable after revocation.
        if (!active) await db.ref().update(updates);
        const authUser = await getAuth().updateUser(uid, { disabled: !active });
        if (active) await db.ref().update(updates);
        return authUser;
      };
      const authUser = mapping.role === 'guard'
        ? await withGuardOperation(db, mapping.id, 'account-status', updateAccount)
        : mapping.role === 'admin' ? await withDirectoryOperation(db, updateAccount) : await updateAccount();
      if (!authUser) return res.status(409).json({ ok: false, error: 'La cuenta y el perfil no coinciden.' });

      return res.json({ ok: true, uid: authUser.uid, active });
    } catch (error: any) {
      if (error instanceof GuardOperationBusy) return res.status(503).json({ ok: false, error: 'Guardia ocupado o bloqueo pendiente de revision. No se cambio el estado.' });
      if (error?.code === 'auth/user-not-found') return res.status(404).json({ ok: false, error: 'Usuario no encontrado.' });
      return res.status(503).json({ ok: false, error: 'No se pudo actualizar el usuario.' });
    }
  });

  router.get('/history', async (req, res) => {
    if ((req as any).portal?.role === 'member') return res.status(403).json({ ok: false, error: 'El historial no está disponible para estudiantes.' });
    try { res.json({ ok: true, ...await readHistoryPage(db, (req as any).portal, req.query) }); }
    catch (error) {
      if (error instanceof HistoryInputError) return res.status(400).json({ ok: false, error: error.message });
      console.error('portal history error:', error); res.status(503).json({ ok: false, error: 'No se pudo cargar el historial.' });
    }
  });
  for (const format of ['pdf', 'xlsx'] as const) {
    router.get('/history.' + format, async (req, res) => {
      if ((req as any).portal?.role === 'member') return res.status(403).json({ ok: false, error: 'El historial no está disponible para estudiantes.' });
      try {
        const { data: rows } = await readHistoryPage(db, (req as any).portal, req.query);
        const buffer = format === 'pdf' ? await historyPdf(rows, req.query) : await historyWorkbook(rows, req.query);
        res.setHeader('Content-Type', format === 'pdf' ? 'application/pdf' : 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet');
        res.setHeader('Content-Disposition', 'attachment; filename="historial-accesos.' + format + '"');
        return res.send(buffer);
      } catch (error) {
        if (error instanceof HistoryInputError) return res.status(400).json({ ok: false, error: error.message });
        console.error('portal history export error:', error);
        return res.status(503).json({ ok: false, error: 'No se pudo exportar el historial.' });
      }
    });
  }
  router.get('/summary', async (req, res) => {
    try {
      const user: Profile = (req as any).portal;
      if (user.role === 'guard') return res.json({ ok: true });
      if (user.role === 'member') {
        const state = (await db.ref(`accessState/${user.id}`).get()).val();
        return res.json({ ok: true, lastTimestamp: state?.lastTimestamp || null });
      }
      res.json({ ok: true, guardCounts: await readGuardSummary(db) });
    } catch { res.status(503).json({ ok: false, error: 'No se pudo cargar el resumen.' }); }
  });
  router.get('/guard/shift', async (req, res) => {
    const user: Profile = (req as any).portal;
    if (user.role !== 'guard') return res.status(403).json({ ok: false, error: 'Solo guardias pueden consultar su turno.' });
    try {
      const active = await activeShiftForGuard(db, user.id);
      res.json({ ok: true, active: Boolean(active), shift: active });
    } catch { res.status(503).json({ ok: false, error: 'No se pudo consultar el turno.' }); }
  });
  router.post('/guard/shift/start', async (req, res) => {
    const user: Profile = (req as any).portal;
    if (user.role !== 'guard') return res.status(403).json({ ok: false, error: 'Solo guardias pueden iniciar turno.' });
    try {
      const shift = await startShift(db, user.id, user.uid, String(req.body?.notes || ''), () => guardPortalSessionCurrent(db, req, user));
      if (!shift) return res.status(409).json({ ok: false, error: 'Ya tienes un turno activo.' });
      res.status(201).json({ ok: true, active: true, shift });
    } catch (error) { if (error instanceof GuardSessionEnded) return res.status(401).json({ok:false,error:'Inicia sesión para continuar.'}); res.status(503).json({ ok: false, error: 'No se pudo iniciar el turno.' }); }
  });
  router.post('/guard/shift/end', async (req, res) => {
    const user: Profile = (req as any).portal;
    if (user.role !== 'guard') return res.status(403).json({ ok: false, error: 'Solo guardias pueden finalizar turno.' });
    try {
      const active = await activeShiftForGuard(db, user.id);
      if (!active) return res.status(404).json({ ok: false, error: 'No tienes un turno activo.' });
      const shift = await endShift(db, user.id, active.id, user.uid, req.body?.notes === undefined ? undefined : String(req.body.notes));
      if (!shift) return res.status(409).json({ ok: false, error: 'El turno ya fue cerrado o modificado. Actualiza su estado.' });
      res.json({ ok: true, active: false, shift });
    } catch { res.status(503).json({ ok: false, error: 'No se pudo finalizar el turno.' }); }
  });
  router.post('/guard/exception', async (req, res) => {
    const user: Profile = (req as any).portal;
    if (user.role !== 'guard') return res.status(403).json({ ok: false, error: 'Solo guardias pueden registrar excepciones.' });
    const eventId=db.ref('accessHistory').push().key!;
    let shiftId:string|null=null;
    const reject=async(status:number,reason:string,body:object)=>{
      try{await db.ref('accessHistory/'+eventId).set(auditRecord(eventId,{validationMode:'manual',authorized:false,
        outcome:'denied',publication:'published',reason,validatedById:user.uid,validatedByName:user.name,validatedByRole:'guard',guardId:user.id,shiftId,
        accessPoint:process.env.ACCESS_POINT_LABEL||null}));}
      catch{return res.status(503).json({ok:false,reason:'AUDIT_UNAVAILABLE',error:'No se registró el ingreso. No se pudo registrar el rechazo.'});}
      return res.status(status).json(body);
    };
    const isVisitor = req.body?.rut !== undefined || req.body?.name !== undefined;
    const name = typeof req.body?.name === 'string' ? req.body.name.trim() : '';
    const rut = normalizeRut(req.body?.rut);
    if (isVisitor && (!rut || name.length < 2 || name.length > 160)) {
      return reject(400,'INVALID_REQUEST',{ ok: false, error: 'Ingresa el nombre y un RUT válido con dígito verificador.' });
    }
    const visitor = isVisitor && rut ? { name, rut } : undefined;
    const userId = visitor ? exceptionEvidenceId(visitor.rut)
      : typeof req.body?.userId === 'string' ? req.body.userId.trim() : '';
    const type = req.body?.type === undefined ? 'entry' :
      typeof req.body.type === 'string' ? req.body.type.trim().toLowerCase() : '';
    const reason = typeof req.body?.reason === 'string' ? req.body.reason.trim() : '';
    const sessionId = req.body?.sessionId === undefined ? 'default' :
      typeof req.body.sessionId === 'string' ? req.body.sessionId.trim() : '';
    if (!userId || userId.length > 160 || /[.#$\[\]/\u0000-\u001f\u007f]/.test(userId) || !['entry', 'auto'].includes(type)) {
      return reject(400,'INVALID_REQUEST',{ ok: false, error: 'Identificador o movimiento invalido.' });
    }
    if (!validDatabaseKey(sessionId)) return reject(400,'INVALID_REQUEST',{ ok: false, error: 'Sesión inválida.' });
    if (reason.length < 3 || reason.length > 500) {
      return reject(400,'INVALID_REQUEST',{ ok: false, error: 'El motivo es obligatorio y debe tener entre 3 y 500 caracteres.' });
    }
    try {
      const shift = await activeShiftForGuard(db, user.id);
      if (!shift) return reject(403,'GUARD_NOT_ON_SHIFT',{ok:false,error:'Debes iniciar tu turno antes de registrar una excepción.',reason:'GUARD_NOT_ON_SHIFT'});
      shiftId=shift.id;
      const result = await commitManualAccess(db, {
        actor: { uid: user.uid, guardId: user.id, shiftId: shift.id },
        userId, visitor, type: type as 'entry' | 'auto', sessionId, eventId, reason,
        audit: { validatedById: user.uid, validatedByName: user.name, validatedByRole: 'guard', guardId: user.id, shiftId: shift.id, validatorIp: req.ip || null, validatorUserAgent: req.headers['user-agent'] || null }
      });
      if (!result.ok) {
        if (result.reason === 'access pending') throw new AccessAuditBlocked();
        if (result.reason === 'SELF_VALIDATION' || result.reason === 'GUARD_IDENTITY_REVIEW') {
          return reject(403,result.reason,{ ok: false, reason: result.reason,
            error: result.reason === 'SELF_VALIDATION' ? SELF_VALIDATION_MESSAGE : GUARD_IDENTITY_REVIEW_MESSAGE });
        }
        const status = result.reason === 'GUARD_NOT_ON_SHIFT' || result.reason === 'guard disabled' || result.reason === 'user disabled' ? 403 : result.reason === 'user not found' ? 404 : 409;
        return reject(status,result.reason,{ ok: false, error: result.reason, reason: result.reason });
      }
      return res.status(201).json({ ok: true, studentUid: userId, name: result.name, tipoUsuario: result.tipoUsuario, accessType: result.accessType, inside: result.newInside, reason });
    } catch (error) {
      if (error instanceof AccessAuditBlocked) return res.status(503).json({ ok: false, reason: 'ACCESS_AUDIT_BLOCKED',
        error: 'No se registró un nuevo ingreso. Hay un movimiento anterior pendiente de auditoría.' });
      if (error instanceof AccessPublicationPending) return res.status(503).json({ ok: false, reason: 'ACCESS_PUBLICATION_PENDING', eventId: error.eventId,
        error: 'Movimiento registrado; auditoria pendiente. Consulta el historial y el estado antes de repetir.' });
      if (error instanceof GuardOperationBusy) return res.status(503).json({ ok: false, reason: 'GUARD_OPERATION_BUSY',
        error: 'Hay otra operación en curso. Espera antes de volver a intentar.' });
      console.error('portal guard exception error:', error);
      return res.status(503).json({ ok: false, error: 'No se pudo registrar la excepcion.' });
    }
  });
  router.get('/qr', async (req,res)=>{
    const user:Profile=(req as any).portal, key=sessionKey(req);
    try{
      const role=staff(user.role),binding=key&&await qrSession.personal(user.id,role,user.uid,key);
      if(!binding)return res.status(409).json({ok:false,reason:'QR_REVOKED',error:'Vuelve a iniciar sesión para renovar la credencial.'});
      return res.json({ok:true,...await qr(user.id,role,binding)});
    }catch{return res.status(503).json({ok:false,error:'No se pudo generar el QR.'});}
  });
  router.post('/qr/revoke',async(req,res)=>{
    const user:Profile=(req as any).portal,key=sessionKey(req);
    try{
      if(!key||!await qrSession.revoke(user.id,staff(user.role),user.uid,key))return res.status(409).json({ok:false,reason:'QR_REVOKED',error:'Sesión no vigente.'});
      return res.json({ok:true});
    }catch{return res.status(503).json({ok:false,error:'No se pudo revocar la credencial.'});}
  });
  async function replacement(req:Request,res:Response) {
    const user:Profile=(req as any).portal,key=sessionKey(req);
    if(user.role!=='admin')return res.status(403).json({ok:false,error:'Solo administradores pueden emitir reemplazos.'});
    const id=String(req.params.id||'').trim();
    if(!validDatabaseKey(id)||id.length>160)return res.status(400).json({ok:false,error:'Identificador inválido.'});
    try{
      const student=(await db.ref('students/'+id).get()).val();
      if(!student)return res.status(404).json({ok:false,error:'Perfil no encontrado.'});
      if(student.active===false)return res.status(403).json({ok:false,error:'Credencial desactivada.'});
      if(req.method!=='POST'&&process.env.NODE_ENV!=='test')return res.status(405).json({ok:false,error:'Indica el motivo para emitir un reemplazo.'});
      const reason=typeof req.body?.reason==='string'?req.body.reason.trim():req.method==='GET'?'Prueba automatizada':'';
      if(reason.length<3||reason.length>160)return res.status(400).json({ok:false,error:'Indica el motivo del reemplazo (3 a 160 caracteres).'});
      if(!await budget(req,res,'admin-write',user.uid))return;
      const binding=key&&await qrSession.issueReplacement(id,student,user.uid,key,reason);
      if(!binding)return res.status(409).json({ok:false,error:'El perfil o la sesión no permite emitir una credencial.'});
      return res.json({ok:true,id,name:student.name||id,...await qr(id,undefined,binding)});
    }catch{return res.status(503).json({ok:false,error:'No se pudo emitir el reemplazo.'});}
  }
  router.get('/student-qr/:id',replacement);
  router.post('/student-qr/:id',replacement);
  router.post('/qr/status', async (req, res) => {
    const user: Profile = (req as any).portal;
    const token = req.body?.token;
    if (typeof token !== 'string' || token.length > 4096) return res.status(400).json({ ok: false, error: 'QR invalido' });
    try { res.json({ ok: true, ...await qrStatus(user.id, token, user.role === 'member' ? undefined : user.role) }); }
    catch { res.status(503).json({ ok: false, error: 'No se pudo consultar el QR.' }); }
  });
  app.use('/portal', router);
  return ()=>{clearInterval(rateTimer);clearInterval(sessionCleanupTimer);};
}
