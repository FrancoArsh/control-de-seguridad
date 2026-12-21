import { authEndpoint, localMailbox, requestPasswordReset, validEmail } from './portal-auth';
import { collections, isRole, normalizeRut, writeProfile, DuplicateRut } from './registry';
import { Router, Request, Response, NextFunction } from 'express';
import { getAuth } from 'firebase-admin/auth';
import type { Database } from 'firebase-admin/database';
import crypto from 'crypto';
import axios from 'axios';
import PDFDocument from 'pdfkit';
import { startShift, endShift, activeShiftForGuard } from './shifts';
import { withGuardOperation, GuardOperationBusy } from './guard-operation';
import { readGuardReport } from './guard-report';
import { readGuardSummary } from './guard-summary';
import { HistoryInputError, readHistoryPage } from './history';
import { commitManualAccess } from './manual-access';
import { AccessPublicationPending, validDatabaseKey } from './access-transaction';

type Profile = { uid: string; id: string; role: 'admin' | 'guard' | 'member'; name: string; demonstration?: boolean };
type SessionIdentity = Profile & { sessionVersion?: string; validSince: number };
function publicProfile({ uid, id, role, name, demonstration }: Profile): Profile {
  return { uid, id, role, name, ...(demonstration ? { demonstration: true } : {}) };
}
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

export function installPortal(app: Router, db: Database, qr: (id: string) => Promise<any>, qrStatus: (id: string, token: string) => Promise<{ renew: boolean }>) {
  const router = Router();
  const cookieOptions = { httpOnly: true, secure: ['production', 'staging'].includes(process.env.NODE_ENV || ''), sameSite: 'strict' as const, path: '/' };
  const attempts = new Map<string, { count: number; until: number }>();
  const RESET_WINDOW_MS = 15 * 60_000;
  const SESSION_MAX_AGE_MS = 6 * 60 * 60_000;

  function requestKey(req: Request, email = '') {
    return `${req.ip || 'unknown'}:${email.toLowerCase()}`;
  }

  function registerAttempt(key: string, max = 10) {
    const now = Date.now();
    for (const [storedKey, value] of attempts) if (value.until <= now) attempts.delete(storedKey);
    const current = attempts.get(key) || { count: 0, until: now + RESET_WINDOW_MS };
    if (current.count >= max || attempts.size > 10000) return false;
    current.count += 1;
    attempts.set(key, current);
    return true;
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

  async function profile(uid: string): Promise<SessionIdentity | null> {
    let mapping, validSince: number;
    try {
      const [identity, snapshot] = await Promise.all([getAuth().getUser(uid), db.ref(`portalProfiles/${uid}`).get()]);
      if (identity.disabled) return null;
      validSince = identity.tokensValidAfterTime ? Date.parse(identity.tokensValidAfterTime) : 0;
      mapping = snapshot.val();
    } catch (error: any) {
      if (error.code === 'auth/user-not-found') return null;
      throw error;
    }
    // Existing accounts use their Auth UID as the database key. Migrations can supply an explicit mapping.
    if (mapping?.active === false) return null;
    const candidates = mapping ? [[mapping.role, mapping.id]] : [['admin', uid], ['guard', uid], ['member', uid]];
    for (const [role, id] of candidates) {
      if (!isRole(role) || !validDatabaseKey(id)) continue;
      const collection = collections[role];
      const value = (await db.ref(`${collection}/${id}`).get()).val();
      if (value && value.active !== false && (!value.authUid || value.authUid === uid) && (role !== 'admin' || value.role === 'admin')) {
        return { uid, id, role, validSince, name: String(value.name || id),
          demonstration: value.demonstration === true,
          ...(mapping?.sessionVersion ? { sessionVersion: mapping.sessionVersion } : {}) };
      }
    }
    return null;
  }

  app.use(async (req: Request, res: Response, next: NextFunction) => {
    const key = sessionKey(req);
    if (!key) return next();
    res.setHeader('Cache-Control', 'no-store');
    if (!['GET', 'HEAD', 'OPTIONS'].includes(req.method) && req.headers['x-portal-request'] !== '1') {
      return res.status(403).json({ ok: false, error: 'Solicitud no autorizada.' });
    }
    try {
      const session = (await db.ref(`portalSessions/${key}`).get()).val();
      if (session?.expiresAt > Date.now()) {
        const current = await profile(session.uid);
        if (current && current.id === session.id && current.role === session.role && current.sessionVersion === session.sessionVersion &&
            current.validSince === session.validSince) {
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
    const now = Date.now();
    const attemptKey = requestKey(req, email);
    if (!registerAttempt(attemptKey)) return res.status(429).json({ ok: false, error: 'Demasiados intentos. Espera 15 minutos.' });
    const endpoint = authEndpoint('signInWithPassword');
    if (!endpoint) return res.status(503).json({ ok: false, error: 'El administrador debe configurar Firebase Authentication.' });
    try {
      const result = await axios.post(endpoint, { email, password, returnSecureToken: true }, { timeout: 10000, maxRedirects: 0 });
      const identity = await getAuth().verifyIdToken(result.data.idToken, true);
      const current = await profile(identity.uid);
      if (!current) return res.status(403).json({ ok: false, error: 'Tu cuenta no tiene un perfil habilitado. Contacta al administrador.' });
      if (identity.auth_time * 1000 < current.validSince) return res.status(401).json({ ok: false, error: 'Vuelve a iniciar sesión.' });
      const value = crypto.randomBytes(32).toString('hex');
      const maxAge = SESSION_MAX_AGE_MS;
      await db.ref(`portalSessions/${digest(value)}`).set({ ...current, expiresAt: now + maxAge });
      const oldKey = sessionKey(req);
      if (oldKey) await db.ref(`portalSessions/${oldKey}`).remove();
      res.cookie(name, value, { ...cookieOptions, maxAge });
      attempts.delete(attemptKey);
      return res.json({ ok: true, user: publicProfile(current) });
    } catch (error: any) {
      const code = error.response?.data?.error?.message || '';
      if (['INVALID_LOGIN_CREDENTIALS', 'EMAIL_NOT_FOUND', 'INVALID_PASSWORD', 'USER_DISABLED'].includes(code)) {
        return res.status(401).json({ ok: false, error: 'Correo o contraseña incorrectos, o cuenta deshabilitada.' });
      }
      return res.status(503).json({ ok: false, error: 'No fue posible iniciar sesion. Intenta nuevamente.' });
    }
  });

  router.post('/password-reset', async (req, res) => {
    if (req.headers['x-portal-request'] !== '1') return res.status(403).json({ ok: false, error: 'Solicitud no autorizada.' });
    const email = typeof req.body?.email === 'string' ? req.body.email.trim().toLowerCase() : '';
    if (!validEmail(email)) return res.status(400).json({ ok: false, error: 'Ingresa un correo electrónico válido.' });
    const generic = { ok: true, message: process.env.FIREBASE_AUTH_EMULATOR_HOST
      ? 'Modo local. Si la cuenta existe, el enlace estará en el emulador de Firebase. No se envían correos reales.'
      : 'Si la cuenta está habilitada, recibirás un enlace para cambiar tu contraseña. Revisa también la carpeta de spam.' };
    const unavailable = () => res.status(503).json({ ok: false, error: 'La recuperación no está disponible. Intenta más tarde o contacta a administración.' });
    const limited = () => res.status(429).set('Retry-After', '900').json({ ok: false, error: 'Demasiadas solicitudes. Intenta de nuevo en 15 minutos.' });
    if (!registerAttempt(requestKey(req, 'reset'), 20) || !registerAttempt('reset-email:' + digest(email), 3)) return limited();
    const endpoint = authEndpoint('sendOobCode');
    if (!endpoint) return unavailable();
    if (!process.env.FIREBASE_AUTH_EMULATOR_HOST && localMailbox(email)) {
      return res.status(400).json({ ok: false, error: 'Este dominio de demostración no recibe correo. Solicita a administración un buzón habilitado.' });
    }
    const outcome = await requestPasswordReset(email, endpoint);
    if (outcome === 'unavailable') return unavailable();
    if (outcome === 'limited') return limited();
    return res.json(generic);
  });
  router.post('/logout', async (req, res) => {
    if (req.headers['x-portal-request'] !== '1') return res.sendStatus(403);
    try {
      const key = sessionKey(req);
      if (key) await db.ref(`portalSessions/${key}`).remove();
      const name = sessionCookie(req);
      if (name) res.clearCookie(name, cookieOptions);
      res.json({ ok: true });
    } catch { res.status(503).json({ ok: false, error: 'No se pudo cerrar la sesion. Reintenta.' }); }
  });
  router.use((req, res, next) => (req as any).portal ? next() : res.status(401).json({ ok: false, error: 'Inicia sesion para continuar.' }));
  router.get('/me', (req, res) => res.json({ ok: true, user: (req as any).portal }));

  router.use('/users', (req, res, next) => {
    if ((req as any).portal?.role !== 'admin') return res.status(403).json({ ok: false, error: 'Solo administradores pueden gestionar usuarios.' });
    next();
  });

  router.get('/users', async (_req, res) => {
    try {
      const [students, guards, admins] = await Promise.all([
        db.ref('students').get(), db.ref('guards').get(), db.ref('admins').get()
      ]);
      const data: any[] = [];
      for (const [snapshot, role] of [[students, 'member'], [guards, 'guard'], [admins, 'admin']] as const) {
        snapshot.forEach(child => {
          const row = child.val() || {}, id = child.key!;
          data.push({ id, name: row.name || id, rut: row.rut || '', sede: row.sede || '',
            tipoUsuario: row.tipoUsuario || row.role || '', email: row.email || null, demonstration: row.demonstration === true,
            role, active: row.active !== false, uid: row.authUid || (role === 'admin' ? id : null) });
        });
      }
      // Resolve legacy records in bounded Auth batches, never one remote request per row.
      const missing = [...new Set<string>(data.filter(row => !row.email && row.uid).map(row => row.uid))];
      const emails = new Map<string, string>();
      for (let offset = 0; offset < missing.length; offset += 100) {
        try {
          const result = await getAuth().getUsers(missing.slice(offset, offset + 100).map(uid => ({ uid })));
          for (const account of result.users) if (account.email) emails.set(account.uid, account.email);
        } catch { console.warn('No se pudieron consultar los correos de un lote de perfiles.'); }
      }
      for (const row of data) {
        if (!row.email) row.email = emails.get(row.uid) || null;
        row.recoverable = Boolean(row.uid && validEmail(row.email) && !localMailbox(row.email));
      }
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
    const email = String(req.body?.email || '').trim().toLowerCase();
    const name = String(req.body?.name || '').trim();
    const role = String(req.body?.role || 'member').trim().toLowerCase();
    const password = req.body?.password;
    const rut = normalizeRut(req.body?.rut);
    if (!rut) return res.status(400).json({ ok: false, error: 'El RUT es obligatorio y debe incluir un dígito verificador válido.' });
    if (!process.env.FIREBASE_AUTH_EMULATOR_HOST && localMailbox(email)) {
      return res.status(400).json({ ok: false, error: 'Usa una dirección que pueda recibir correos de recuperación.' });
    }
    const memberType = req.body?.tipoUsuario ?? 'Estudiante';
    if (role === 'member' && !['Estudiante', 'Docente'].includes(memberType)) {
      return res.status(400).json({ ok: false, error: 'Tipo de credencial inválido.' });
    }
    if (typeof req.body?.email !== 'string' || !validEmail(email) || typeof req.body?.name !== 'string' || !name || name.length > 120 || !isRole(role) || typeof password !== 'string' || password.length < 12 || password.length > 1024) {
      return res.status(400).json({ ok: false, error: 'Correo, nombre, rol y una contraseña de al menos 12 caracteres son obligatorios.' });
    }
    if (req.body?.id) return res.status(400).json({ ok: false, error: 'El identificador se genera automaticamente.' });
    try {
      const id = await writeProfile(db, rut, null, async () => {
        const authUser = await getAuth().createUser({ email, password, displayName: name, disabled: false });
        const id = authUser.uid;
        const collection = collections[role];
        const timestamp = Date.now();
        const auditKey = db.ref('adminAuditLog').push().key!;
        const records = {
          [`${collection}/${id}`]: { name, email, role: role === 'member' ? memberType.toLowerCase() : role,
            ...(role === 'member' ? { tipoUsuario: memberType } : {}), rut, active: true, authUid: id, createdAt: timestamp },
          [`portalProfiles/${id}`]: { id, role, active: true },
          [`adminAuditLog/${auditKey}`]: { actorId: (req as any).portal.uid, action: 'portal.user.create', entityType: role, entityId: id, timestamp, ip: req.ip || null }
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
      return res.status(201).json({ ok: true, user: { id, uid: id, email, name, role, rut, active: true } });
    } catch (error: any) {
      if (error instanceof DuplicateRut) return res.status(409).json({ ok: false, error: 'El RUT ya está asociado a otro perfil.' });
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
        typeof name !== 'string' || !name.trim() || name.length > 120 ||
        typeof sede !== 'string' || sede.length > 120 ||
        role === 'member' && !['Estudiante', 'Docente'].includes(tipoUsuario)) {
      return res.status(400).json({ ok: false, error: 'Datos del perfil invalidos.' });
    }
    try {
      const path = `${collections[role]}/${id}`;
      const saved = await writeProfile(db, normalizedRut, path, async () => {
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
      });
      if (!saved) return res.status(404).json({ ok: false, error: 'Perfil no encontrado.' });
      return res.json({ ok: true });
    } catch (error) {
      if (error instanceof DuplicateRut) return res.status(409).json({ ok: false, error: 'El RUT ya está asociado a otro perfil.' });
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
        for (const [role, collection] of [['admin', 'admins'], ['guard', 'guards'], ['member', 'students']]) {
          if ((await db.ref(`${collection}/${uid}`).get()).exists()) { mapping = { role, id: uid }; break; }
        }
      }
      if (!validDatabaseKey(mapping?.id) || !['admin', 'guard', 'member'].includes(mapping.role)) return res.status(409).json({ ok: false, error: 'Perfil no vinculado.' });
      const updateAccount = async () => {
        const collection = mapping.role === 'admin' ? 'admins' : mapping.role === 'guard' ? 'guards' : 'students';
        const currentProfile = (await db.ref(`${collection}/${mapping.id}`).get()).val();
        if (!currentProfile || (currentProfile.authUid && currentProfile.authUid !== uid)) return null;
        const updates: Record<string, any> = {
          [`portalProfiles/${uid}/id`]: mapping.id,
          [`portalProfiles/${uid}/role`]: mapping.role,
          [`portalProfiles/${uid}/active`]: active,
          // Re-enabling an account never revalidates pre-revocation cookies.
          ...(!active ? { [`portalProfiles/${uid}/sessionVersion`]: crypto.randomUUID() } : {}),
          [`${collection}/${mapping.id}/active`]: active
        };
        // Revocation participates in the same per-person transaction as QR use.
        if (mapping.role === 'member') updates[`accessState/${mapping.id}/accessDisabled`] = !active;
        // Fail closed if Firebase Auth is unavailable after revocation.
        if (!active) await db.ref().update(updates);
        const authUser = await getAuth().updateUser(uid, { disabled: !active });
        if (active) await db.ref().update(updates);
        return authUser;
      };
      const authUser = mapping.role === 'guard'
        ? await withGuardOperation(db, mapping.id, 'account-status', updateAccount) : await updateAccount();
      if (!authUser) return res.status(409).json({ ok: false, error: 'La cuenta y el perfil no coinciden.' });
      await db.ref('adminAuditLog').push({ actorId: (req as any).portal.uid, action: active ? 'portal.user.activate' : 'portal.user.deactivate', entityType: 'user', entityId: uid, timestamp: Date.now(), ip: req.ip || null });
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
  router.get('/history.pdf', async (req, res) => {
    if ((req as any).portal?.role === 'member') return res.status(403).json({ ok: false, error: 'El historial no está disponible para estudiantes.' });
    try {
      const { data: rows } = await readHistoryPage(db, (req as any).portal, req.query);
      res.setHeader('Content-Type', 'application/pdf');
      res.setHeader('Content-Disposition', 'attachment; filename="historial-accesos.pdf"');
      const document = new PDFDocument({ size: 'A4', margin: 36 });
      document.pipe(res);
      document.fontSize(16).text('Historial de control de accesos - página consultada');
      document.fontSize(9).text(`Generado: ${new Date().toLocaleString('es-CL')} | Registros: ${rows.length}`);
      document.moveDown();
      rows.forEach((row, index) => {
        if (document.y > 760) document.addPage();
        document.fontSize(8).text(`${index + 1}. ${new Date(row.timestamp).toLocaleString('es-CL')} | ${row.name} | ${row.tipoUsuario} | ${row.sede} | ${row.method} | ${row.accessType || '-'} | ${row.authorized ? 'AUTORIZADO' : 'RECHAZADO'} | ${row.reason} | Validó: ${row.validatedBy}`);
      });
      document.end();
    } catch (error) {
      if (error instanceof HistoryInputError) return res.status(400).json({ ok: false, error: error.message });
      console.error('portal history PDF error:', error); res.status(503).json({ ok: false, error: 'No se pudo exportar el historial.' });
    }
  });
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
      const shift = await startShift(db, user.id, user.uid, String(req.body?.notes || ''));
      if (!shift) return res.status(409).json({ ok: false, error: 'Ya tienes un turno activo.' });
      res.status(201).json({ ok: true, active: true, shift });
    } catch { res.status(503).json({ ok: false, error: 'No se pudo iniciar el turno.' }); }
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
    const isVisitor = req.body?.rut !== undefined || req.body?.name !== undefined;
    const name = typeof req.body?.name === 'string' ? req.body.name.trim() : '';
    const rut = normalizeRut(req.body?.rut);
    if (isVisitor && (!rut || name.length < 2 || name.length > 160)) {
      return res.status(400).json({ ok: false, error: 'Ingresa el nombre y un RUT válido con dígito verificador.' });
    }
    const visitor = isVisitor && rut ? { name, rut } : undefined;
    const userId = visitor ? 'manual-' + digest(visitor.rut)
      : typeof req.body?.userId === 'string' ? req.body.userId.trim() : '';
    const type = req.body?.type === undefined ? 'entry' :
      typeof req.body.type === 'string' ? req.body.type.trim().toLowerCase() : '';
    const reason = typeof req.body?.reason === 'string' ? req.body.reason.trim() : '';
    const sessionId = req.body?.sessionId === undefined ? 'default' :
      typeof req.body.sessionId === 'string' ? req.body.sessionId.trim() : '';
    if (!userId || userId.length > 160 || /[.#$\[\]/\u0000-\u001f\u007f]/.test(userId) || !['entry', 'auto'].includes(type)) {
      return res.status(400).json({ ok: false, error: 'Identificador o movimiento invalido.' });
    }
    if (!validDatabaseKey(sessionId)) return res.status(400).json({ ok: false, error: 'Sesión inválida.' });
    if (reason.length < 3 || reason.length > 500) {
      return res.status(400).json({ ok: false, error: 'El motivo es obligatorio y debe tener entre 3 y 500 caracteres.' });
    }
    try {
      const shift = await activeShiftForGuard(db, user.id);
      if (!shift) return res.status(403).json({ ok: false, error: 'Debes iniciar tu turno antes de registrar una excepcion.', reason: 'GUARD_NOT_ON_SHIFT' });
      const eventId = db.ref('accessHistory').push().key!;
      const result = await commitManualAccess(db, {
        userId, visitor, type: type as 'entry' | 'auto', sessionId, eventId, reason,
        audit: { validatedById: user.uid, validatedByName: user.name, validatedByRole: 'guard', guardId: user.id, shiftId: shift.id, validatorIp: req.ip || null, validatorUserAgent: req.headers['user-agent'] || null }
      });
      if (!result.ok) {
        const status = result.reason === 'GUARD_NOT_ON_SHIFT' || result.reason === 'guard disabled' || result.reason === 'user disabled' ? 403 : result.reason === 'user not found' ? 404 : 409;
        return res.status(status).json({ ok: false, error: result.reason, reason: result.reason });
      }
      return res.status(201).json({ ok: true, studentUid: userId, name: result.name, tipoUsuario: result.tipoUsuario, accessType: result.accessType, inside: result.newInside, reason });
    } catch (error) {
      if (error instanceof AccessPublicationPending) return res.status(503).json({ ok: false, reason: 'ACCESS_PUBLICATION_PENDING', eventId: error.eventId,
        error: 'Movimiento registrado; auditoria pendiente. Consulta el historial y el estado antes de repetir.' });
      if (error instanceof GuardOperationBusy) return res.status(503).json({ ok: false, reason: 'GUARD_OPERATION_BUSY',
        error: 'Hay otra operación en curso. Espera antes de volver a intentar.' });
      console.error('portal guard exception error:', error);
      return res.status(503).json({ ok: false, error: 'No se pudo registrar la excepcion.' });
    }
  });
  router.get('/qr', async (req, res) => {
    const user: Profile = (req as any).portal;
    if (user.role !== 'member') return res.status(403).json({ ok: false, error: 'Esta opcion corresponde a usuarios con credencial.' });
    try { res.json({ ok: true, ...await qr(user.id) }); }
    catch { res.status(503).json({ ok: false, error: 'No se pudo generar el QR.' }); }
  });
  router.get('/student-qr/:id', async (req, res) => {
    const user: Profile = (req as any).portal;
    if (user.role !== 'admin') return res.status(403).json({ ok: false, error: 'Solo administradores pueden consultar credenciales.' });
    const id = String(req.params.id || '').trim();
    if (!validDatabaseKey(id) || id.length > 160) return res.status(400).json({ ok: false, error: 'Identificador invalido.' });
    try {
      const student = (await db.ref(`students/${id}`).get()).val();
      if (!student) return res.status(404).json({ ok: false, error: 'Estudiante no encontrado.' });
      if (student.active === false) return res.status(403).json({ ok: false, error: 'Credencial desactivada.' });
      res.json({ ok: true, id, name: student.name || id, ...await qr(id) });
    } catch { res.status(503).json({ ok: false, error: 'No se pudo generar el QR.' }); }
  });
  router.post('/qr/status', async (req, res) => {
    const user: Profile = (req as any).portal;
    if (user.role !== 'member') return res.sendStatus(403);
    const token = req.body?.token;
    if (typeof token !== 'string' || token.length > 4096) return res.status(400).json({ ok: false, error: 'QR invalido' });
    try { res.json({ ok: true, ...await qrStatus(user.id, token) }); }
    catch { res.status(503).json({ ok: false, error: 'No se pudo consultar el QR.' }); }
  });
  app.use('/portal', router);
}
