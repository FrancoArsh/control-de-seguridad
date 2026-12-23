import { profileLabel, displayRut, movementLabel, scanRejectionMessage } from './portal-format.mjs';
import { installAuthUi } from './portal-auth.mjs';
/* Portal navigation is driven by the server-authorized profile. */
const $ = id => document.getElementById(id);
let user, scanner, scanning = false, busy = false, viewVersion = 0, qrTimer;
let sessionTimer, sessionCheck;
let cameraStarting = false, cameraStopping = false, cameraGeneration = 0, cameraQueue, presentationMarkedAt = null;
let history = [], guards = [];
let guardCursors = [''], guardPage = 0, guardNext = null, guardTo = 0, guardRequest = 0;
let historyCursors = [''], historyPage = 0, historyNext = null, historyQuery = '', historyRequest = 0, historyTimer;
let editingUser, userDirectory = [];
const historyFields = ['history-filter','history-date','history-sede','history-role','history-validator','history-result','history-mode','history-registry'];
function clearHistoryFilters() {
  for (const id of historyFields) $(id).value = $(id).tagName === 'SELECT' ? 'all' : '';
  $('history-registry').disabled = false;
}
let adminQrRequest = 0, adminQrTimer, creatingUser = false;
document.body.insertAdjacentHTML('beforeend', '<dialog id="admin-qr-dialog" aria-labelledby="admin-qr-title"><h2 id="admin-qr-title">Credencial de acceso</h2><img id="admin-qr-image" width="400" height="400" alt="Código QR de acceso" hidden><p id="admin-qr-status" role="status"></p><button id="admin-qr-close" type="button">Cerrar</button></dialog>');
function clearAdminQr() {
  adminQrRequest++; clearInterval(adminQrTimer);
  $('admin-qr-image').hidden = true; $('admin-qr-image').removeAttribute('src');
}
$('admin-qr-close').onclick = () => $('admin-qr-dialog').close();
$('admin-qr-dialog').addEventListener('close', clearAdminQr);
// A shareable QR for the public portal; not an access credential.
const presentationDialog = document.createElement('dialog');
presentationDialog.id = 'presentation-qr-dialog';
presentationDialog.setAttribute('aria-labelledby', 'presentation-qr-title');
presentationDialog.innerHTML = '<h2 id="presentation-qr-title">QR del portal</h2><p>Escanea para abrir el portal de Control de Seguridad.</p><img id="presentation-qr-image" alt="QR para abrir el portal" width="330" height="330" hidden><p id="presentation-qr-status" role="status"></p><button id="presentation-qr-close" type="button">Cerrar</button>';
document.body.append(presentationDialog);
let presentationVersion = 0;
function resetPresentationQr() {
  presentationVersion++;
  $('presentation-qr-image').hidden = true;
  $('presentation-qr-image').removeAttribute('src');
  $('presentation-qr-status').textContent = '';
}
function closePresentationQr() {
  resetPresentationQr();
  if (presentationDialog.open) presentationDialog.close();
}
presentationDialog.addEventListener('close', resetPresentationQr);
$('presentation-qr-close').onclick = closePresentationQr;
function addPresentationShortcut() {
  const button = document.createElement('button');
  button.id = 'presentation-qr-open';
  button.type = 'button';
  button.textContent = 'QR del portal';
  button.onclick = async () => {
    if (user?.role !== 'admin') return;
    resetPresentationQr();
    const version = presentationVersion;
    if (!presentationDialog.open) presentationDialog.showModal();
    $('presentation-qr-status').textContent = 'Cargando QR...';
    try {
      const result = await api('/admin/presentation-qr');
      if (version !== presentationVersion || !presentationDialog.open || user?.role !== 'admin') return;
      if (!/^data:image\/png;base64,/.test(result.qrDataUrl)) throw new Error('QR no disponible.');
      $('presentation-qr-image').src = result.qrDataUrl;
      $('presentation-qr-image').hidden = false;
      $('presentation-qr-status').textContent = '';
    } catch (error) {
      if (version === presentationVersion && presentationDialog.open) $('presentation-qr-status').textContent = error.message;
    }
  };
  $('stats').append(button);
}

$('history-count').setAttribute('aria-live', 'polite');
$('history-count').insertAdjacentHTML('afterend', '<nav class="history-pagination" aria-label="Páginas del historial"><button id="history-prev" type="button" title="Página anterior" aria-label="Página anterior" disabled>←</button><button id="history-next" type="button" title="Página siguiente" aria-label="Página siguiente" disabled>→</button></nav>');
$('guards-view').querySelector('.section-intro').insertAdjacentHTML('afterend', '<div id="guard-stats" class="stats"></div>');
$('guards-view').querySelector('#guard-report-groups').insertAdjacentHTML('beforebegin', '<p id="guard-count" role="status"></p><nav class="history-pagination" aria-label="Páginas de turnos"><button id="guard-prev" type="button" aria-label="Página anterior" title="Página anterior" disabled>←</button><button id="guard-next" type="button" aria-label="Página siguiente" title="Página siguiente" disabled>→</button></nav>');
$('guard-prev').onclick = () => loadGuardReport(false, guardPage - 1);
$('guard-next').onclick = () => { if (guardNext) { guardCursors[guardPage + 1] = guardNext; loadGuardReport(false, guardPage + 1); } };
$('download-xlsx').textContent = 'Excel (.xlsx) de esta página';
$('download-pdf').textContent = 'PDF de esta página';
const historyFilters = document.createElement('details');
historyFilters.className = 'history-filter-panel';
historyFilters.open = !matchMedia('(max-width: 650px)').matches;
matchMedia('(max-width: 650px)').addEventListener('change', event => { historyFilters.open = !event.matches; });
historyFilters.innerHTML = '<summary>Filtros del historial</summary>';
const filterFields = $('history-view').querySelector('.filters');
filterFields.before(historyFilters); historyFilters.append(filterFields);
$('history-view').insertAdjacentHTML('beforeend', '<div id="history-mobile" class="history-mobile"></div>');
$('status').insertAdjacentHTML('afterend', '<p id="connection-status" role="status" hidden></p>');
document.querySelectorAll('.table-scroll').forEach(element => {
  element.tabIndex = 0;
  element.setAttribute('role', 'region');
  element.setAttribute('aria-label', 'Tabla de registros');
});
const links = { inicio: ['Inicio', '⌂'], scan: ['Escanear QR', '▣'], history: ['Historial', '≡'], qr: ['Mi código QR', '▦'], users: ['Usuarios', '♙'], guards: ['Guardias', '♜'] };
const views = { inicio: 'home', scan: 'scan', history: 'history', qr: 'qr', users: 'users', guards: 'guards' };
const allowed = () => user?.role === 'member' ? ['qr'] : user?.role === 'guard' ? ['inicio', 'scan', 'history', 'qr'] : ['inicio', 'history', 'users', 'guards', 'qr'];
const date = value => value ? new Date(value).toLocaleString('es-CL') : 'Sin registros';
const escape = value => String(value ?? '').replace(/[&<>"']/g, v => ({ '&':'&amp;', '<':'&lt;', '>':'&gt;', '"':'&quot;', "'":'&#39;' })[v]);
sessionStorage.removeItem('control_portal_session'); // Remove credentials saved by earlier portal versions.
const portalTabKey = 'control_portal_tab';
const portalTab = sessionStorage.getItem(portalTabKey) || (crypto.randomUUID ? crypto.randomUUID() : `${Date.now()}-${Math.random()}`);
sessionStorage.setItem(portalTabKey, portalTab);

function portalHeaders() {
  return { 'X-Portal-Request': '1', 'X-Portal-Tab': portalTab };
}

async function api(path, body, method, signal) {
  const requestUser = user;
  const verb = method || (body === undefined ? 'GET' : 'POST');
  const controller = new AbortController(), timeout = setTimeout(() => controller.abort(), 20000);
  let response, data;
  try {
    response = await fetch(path, { method: verb, credentials: 'same-origin', headers: { ...portalHeaders(), 'Content-Type': 'application/json' }, body: body === undefined ? undefined : JSON.stringify(body), cache: 'no-store', signal: signal ? AbortSignal.any([controller.signal, signal]) : controller.signal });
    data = await response.json();
  } catch {
    throw new Error(verb === 'GET' ? 'No se pudo consultar el servidor. Revisa la conexión y vuelve a intentar.' : 'Sin confirmación del servidor. Consulta el estado antes de repetir la operación.');
  } finally { clearTimeout(timeout); }
  if (!response.ok) {
    if (!signal?.aborted && response.status === 401 && path !== '/portal/login' && requestUser && requestUser === user) {
      await showLogin(data?.reason === 'SESSION_REPLACED' ? data.error : '');
    }
    const error = new Error(data?.error || 'No fue posible completar la solicitud.');
    error.status = response.status;
    error.reason = data?.reason;
    throw error;
  }
  return data;
}
async function refreshCameraDevices() {
  if (!navigator.mediaDevices?.enumerateDevices) return;
  try {
    const devices = (await navigator.mediaDevices.enumerateDevices()).filter(item => item.kind === 'videoinput' && item.deviceId);
    const select = $('camera-device'), selection = select.value;
    select.replaceChildren(new Option('Selección automática', ''), ...devices.map((device, i) => new Option(device.label || ('Cámara ' + (i + 1)), device.deviceId)));
    if (devices.some(device => device.deviceId === selection)) select.value = selection;
    $('camera-picker').hidden = devices.length < 2;
  } catch { /* Manual and automatic camera selection remain available. */ }
}
function releaseVideoTracks() {
  document.querySelectorAll('#reader video').forEach(video => {
    video.srcObject?.getTracks().forEach(track => track.stop());
  });
}
async function stopCamera() {
  cameraGeneration++; presentationMarkedAt = null; cameraQueue?.reset();
  $('stop-camera').disabled = true;
  $('mark-presentation').disabled = true;
  $('camera-device').disabled = true;
  if (scanner && scanning) {
    const owned = scanner;
    scanner = null; scanning = false; cameraStopping = true;
    $('start-camera').disabled = true;
    try { await owned.stop(); } catch { releaseVideoTracks(); }
    finally { cameraStopping = false; $('reader').replaceChildren(); }
  } else if (cameraStarting) {
    // A permission prompt cannot be cancelled by JavaScript. Close any stream
    // already attached and let startCamera discard a late successful resolution.
    releaseVideoTracks();
  }
  $('start-camera').disabled = cameraStarting || cameraStopping;
  $('camera-device').disabled = cameraStarting || cameraStopping;
  $('scanner-status').textContent = '';
}

async function checkSession() {
  if (!user || document.hidden || !navigator.onLine || sessionCheck === user) return;
  const checkedUser = user;
  sessionCheck = checkedUser;
  try { await api('/portal/me'); }
  catch { /* api handles a confirmed 401; a network error is not a logout. */ }
  finally { if (sessionCheck === checkedUser) sessionCheck = null; }
}
async function showLogin(message = '') {
  closePresentationQr();
  if ($('shift-logout-dialog').open) $('shift-logout-dialog').close();
  clearInterval(sessionTimer);
  $('workspace').hidden = true;
  stopGuardRefresh(); guardRequest++; guardCursors = ['']; guardNext = null; guardPage = 0; guardTo = 0;
  for (const id of ['guard-rows', 'guard-active-rows', 'guard-idle-rows', 'guard-stats']) $(id).replaceChildren();
  for (const id of ['guard-count', 'guard-active-note']) $(id).textContent = '';
  clearAdminQr(); $('admin-qr-dialog').close(); $('edit-dialog').close(); editingUser = null;
  historyRequest++; clearTimeout(historyTimer); historyQuery = '';
  user = null; viewVersion++; stopStudentQr(); await stopCamera();
  $('workspace').hidden = true; $('login').hidden = false; $('boot').hidden = true;
  $('login-form').reset();
  $('login-otp').required=false;$('login-otp-box').hidden=true;$('mfa-open').hidden=true; $('password').type = 'password'; $('password').value = '';
  $('show-password').checked = false; $('my-qr').removeAttribute('src');
  $('user-form').reset(); $('edit-form').reset(); clearHistoryFilters();
  userDirectory = []; $('user-filter').value = ''; $('user-state').value = 'all';
  for (const id of ['user-count', 'user-form-status', 'edit-status', 'credential-name', 'username',
    'history-count', 'login-error', 'shift-status', 'admin-qr-title', 'admin-qr-status']) $(id).textContent = '';
  $('scan-result').removeAttribute('data-ok'); delete $('scan-result').dataset.scanState;
  $('scan-recent').replaceChildren(); $('scan-recent-details').hidden = true;
  $('scan-metrics').textContent = ''; $('camera-capabilities').textContent = ''; cameraQueue?.reset();
  $('history-rows').replaceChildren();
  $('history-mobile').replaceChildren();
  $('user-rows').replaceChildren(); $('guard-rows').replaceChildren();
  $('guard-stats').replaceChildren();
  for (const id of ['active', 'finished', 'idle']) $('guard-' + id + '-group').hidden = true;
  $('scan-result').textContent = ''; $('external-reader').open = false; $('qr-value').value = ''; $('user-password').value = '';
  $('exception-form').reset(); $('exception-status').textContent = '';
  history = []; guards = [];
  if (message) $('login-error').textContent = message;
}
function navLink(key) { return `<a href="#${key}"><span class="nav-symbol" aria-hidden="true">${links[key][1]}</span>${links[key][0]}</a>`; }
async function enter(profile) {
  user = profile;
  clearInterval(sessionTimer);
  sessionTimer = setInterval(checkSession, 30_000);
  $('user-state').value = 'active';
  $('login').hidden = true; $('workspace').hidden = false; $('boot').hidden = true;
  $('workspace').dataset.role = user.role;
  $('guard-shift-panel').hidden = user.role !== 'guard';
  lockShiftControls();
  $('shift-title').textContent = 'Turno';
  $('shift-status').textContent = 'Consultando turno…';
  $('guard-exception-panel').hidden = user.role !== 'guard';
  $('history-validator-box').hidden = user.role !== 'admin';
  $('report-actions').hidden = false;
  $('download-pdf').hidden = false;
  $('username').textContent = user.name;
  const accountLabel = profileLabel(user);
  $('role').textContent = accountLabel;
  $('portal-type').textContent = 'Portal de acceso · ' + accountLabel;
  $('nav').innerHTML = allowed().map(navLink).join('');
  $('shortcuts').innerHTML = allowed().filter(k => k !== 'inicio').map(navLink).join('');
  await navigate();
}
// Count down from the issuing server's clock even on devices with a wrong wall clock.
function credentialDeadline(result) {
  const now = Number.isFinite(result.serverTime) ? result.serverTime : Date.now();
  if (!Number.isFinite(result.expiresAt) || !/^data:image\/png;base64,/.test(result.qrDataUrl)) {
    throw new Error('Credencial no válida. Vuelve a intentar.');
  }
  return performance.now() + Math.max(0, result.expiresAt - now);
}
function stat(label, value) { return `<div class="stat"><p>${escape(label)}</p><strong>${escape(value)}</strong></div>`; }
function stopStudentQr() {
  clearTimeout(qrTimer);
  qrTimer = null;
  const image = $('my-qr');
  image.hidden = true;
  image.removeAttribute('src');
  $('qr-countdown').hidden = true;
}
async function navigate() {
  if (!user) return;
  closePresentationQr();
  clearAdminQr(); $('admin-qr-dialog').close();
  stopGuardRefresh();
  const version = ++viewVersion;
  let key = location.hash.slice(1) || 'inicio';
  if (!allowed().includes(key)) key = allowed()[0] || 'inicio';
  await stopCamera();
  if (version !== viewVersion) return;
  stopStudentQr();
  $('external-reader').open = false; $('qr-value').value = '';
  for (const value of Object.values(views)) $(`${value}-view`).hidden = true;
  $(`${views[key]}-view`).hidden = false;
  closeMenu();
  $('title').textContent = links[key][0]; $('title').focus();
  $('status').textContent = 'Cargando…';
  document.querySelectorAll('#nav a').forEach(a => { if (a.hash === `#${key}`) a.setAttribute('aria-current', 'page'); else a.removeAttribute('aria-current'); });
  try {
    if (key === 'inicio') {
      if (user.role === 'guard') lockShiftControls();
      $('stats').replaceChildren();
      const result = await api('/portal/summary');
      if (version !== viewVersion) return;
      $('stats').innerHTML = user.role === 'guard'
        ? stat('Guardia', user.name)
        : guardStats(result.guardCounts);
      if (user.role === 'admin') {
        addPresentationShortcut();
        const button = document.createElement('button');
        button.type = 'button';
        button.textContent = 'Consultar indicadores de las últimas 24 horas';
        $('stats').append(button);
        button.onclick = async () => {
          button.disabled = true;
          try {
            const { kpis } = await api('/admin/metrics');
            if (version !== viewVersion) return;
            const percent = ratio => ratio == null ? 'Sin muestra' : ratio.toLocaleString('es-CL', { style: 'percent', maximumFractionDigits: 2 });
            button.insertAdjacentHTML('beforebegin', stat('Ingresos con validador identificado', percent(kpis.validatorCoverage24h))
              + stat('Ingresos identificados / aprobados', kpis.entriesWithValidator24h + ' / ' + kpis.approvedEntries24h)
              + stat('Rechazos sobre decisiones', percent(kpis.rejectionRate24h))
              + stat('Excepciones en padrón', kpis.manualMatched24h ?? 'Sin dato')
              + stat('Excepciones sin coincidencia', kpis.manualUnmatched24h ?? 'Sin dato')
              + stat('Excepciones sin clasificación', kpis.manualUnclassified24h ?? 'Sin dato'));
            button.remove();
          } catch (error) {
            if (version === viewVersion) { $('status').textContent = error.message; button.disabled = false; }
          }
        };
      }
      if (user.role === 'guard') await loadGuardShift();
    } else if (key === 'history') {
      await loadHistory(true);
    } else if (key === 'qr') {
      const live = $('qr-live');
      const current = () => version === viewVersion && user && !document.hidden && navigator.onLine;
      live.textContent = '';
      if (document.hidden) return;
      if (!navigator.onLine) {
        live.textContent = 'Sin conexión. El QR volverá cuando se restablezca.';
        $('status').textContent = '';
        return;
      }
      const startedAt = performance.now();
      let result;
      try {
        result = await api('/portal/qr');
      } catch (error) {
        if (current() && (!error.status || error.status >= 500)) {
          qrTimer = setTimeout(() => { if (current()) navigate(); }, 5000);
        }
        throw error;
      }
      if (!current()) return;
      // A slow response must not extend the time the image is shown.
      const deadline = credentialDeadline(result) - (performance.now() - startedAt);
      const lifetime = result.expiresAt - (Number.isFinite(result.serverTime) ? result.serverTime : Date.now());
      const image = $('my-qr'), countdown = $('qr-countdown'), progress = $('qr-progress');
      let checking = false, nextCheck = performance.now() + 3000, lastSecond = -1;
      let statusAvailable = true, renewing = false;
      $('credential-name').textContent = user.name;
      if (deadline > performance.now()) image.src = result.qrDataUrl;
      const renew = message => {
        if (renewing) return;
        renewing = true;
        stopStudentQr();
        live.textContent = message;
        qrTimer = setTimeout(() => { if (current()) navigate(); }, 300);
      };
      const tick = () => {
        if (!current() || renewing) return;
        const now = performance.now();
        const remaining = deadline - now;
        if (remaining <= 0) return renew('Renovando el QR…');
        const seconds = Math.ceil(remaining / 1000);
        if (seconds !== lastSecond) {
          lastSecond = seconds;
          $('qr-seconds').textContent = seconds + ' s';
          countdown.dataset.urgency = seconds <= 4 ? 'now' : seconds <= 8 ? 'soon' : 'normal';
        }
        progress.value = Math.min(100, remaining / Math.max(1, lifetime) * 100);
        countdown.hidden = image.hidden = !statusAvailable;
        if (!checking && now >= nextCheck) {
          checking = true;
          nextCheck = now + 3000;
          api('/portal/qr/status', { token: result.token }).then(state => {
            if (!current() || renewing || performance.now() >= deadline) return;
            if (state.renew) renew('QR utilizado. Generando otro…');
            else {
              statusAvailable = true;
              live.textContent = '';
            }
          }).catch(() => {
            if (!current() || renewing || performance.now() >= deadline) return;
            statusAvailable = false;
            image.hidden = countdown.hidden = true;
            live.textContent = 'No se pudo verificar el QR. Reintentando…';
          }).finally(() => { checking = false; });
        }
        qrTimer = setTimeout(tick, Math.min(100, remaining));
      };
      tick();
    } else if (key === 'users') {
      const result = await api('/portal/users');
      if (version !== viewVersion) return;
      userDirectory = result.data; filterUsers();
    } else if (key === 'guards') {
      await loadGuardReport(true);
    }
    if (version === viewVersion) $('status').textContent = '';
  } catch (error) { if (version === viewVersion) $('status').textContent = error.message; }
}
function filterUsers() {
  const normalize = value => value.normalize('NFD').replace(/[\u0300-\u036f]/g, '').toLowerCase().trim();
  const search = normalize($('user-filter').value), state = $('user-state').value;
  const rut = /^[\d.k -]+$/.test(search) && search.replace(/[.\s-]/g, '');
  const rows = userDirectory.filter(row => {
    if (state === 'active' && !row.active || state === 'inactive' && row.active) return false;
    return normalize([row.name, row.email, profileLabel(row)].join(' ')).includes(search) ||
      (rut && String(row.rut || '').toLowerCase().replace(/[.\s-]/g, '').includes(rut));
  });
  $('user-count').textContent = `${rows.length} de ${userDirectory.length} cuentas`;
  renderUsers(rows);
}
$('user-filter').oninput = filterUsers;
$('user-state').onchange = filterUsers;
function renderUsers(rows) {
  const issueLabels = {rut_faltante:'Falta RUT',rut_invalido:'RUT inválido',rut_no_canonico:'Formato de RUT pendiente',rut_duplicado:'RUT duplicado',correo_faltante:'Falta correo',correo_invalido:'Correo inválido',correo_no_canonico:'Formato de correo pendiente',correo_no_coincide:'Correo no coincide con Firebase',correo_duplicado:'Correo duplicado',sin_auth:'Sin cuenta de acceso',uid_ambiguo:'Cuenta ambigua',vinculo_incompleto:'Vínculo incompleto',nombre_invalido:'Falta nombre válido',rol_invalido:'Tipo o rol pendiente'};
  $('user-rows').innerHTML = rows.map(v => `<tr><td>${escape(v.name)}<small class="subvalue">${escape(displayRut(v.rut))}</small>${v.issues?.length ? '<small class="subvalue">' + escape(v.issues.map(i => issueLabels[i] || i).join(' · ')) + '</small>' : ''}${v.demonstration ? '<small class="subvalue">Demostración</small>' : ''}</td><td>${escape(v.email || 'Sin correo asociado')}${v.recoverable === false && v.email ? '<small class="subvalue">Recuperación no disponible</small>' : ''}</td><td>${escape(profileLabel(v))}</td><td><span class="badge ${v.active ? '' : 'bad'}">${v.active ? 'Activo' : 'Desactivado'}</span></td><td>${v.role === 'member' && v.active ? `<button type="button" data-qr-id="${escape(v.id)}">Ver QR</button> ` : ''}${v.uid ? `<button type="button" title="${v.active ? 'Impide el acceso de esta cuenta' : 'Permite nuevamente el acceso de esta cuenta'}" data-user-uid="${escape(v.uid)}" data-user-active="${v.active ? 'false' : 'true'}">${v.active ? 'Desactivar' : 'Activar'}</button>` : 'Sin cuenta'}</td></tr>`).join('') || '<tr><td colspan="5" class="empty">No hay cuentas que coincidan con esta búsqueda.</td></tr>';
  Array.from($('user-rows').rows).forEach((tr, index) => {
    if (!rows[index]) return;
    const button = document.createElement('button'); button.textContent = 'Editar'; button.type = 'button';
    button.onclick = () => {
      editingUser = rows[index];
      $('edit-rut').value = editingUser.rut || ''; $('edit-name').value = editingUser.name; $('edit-sede').value = editingUser.sede || ''; $('edit-type').hidden = $('edit-type-label').hidden = editingUser.role !== 'member';
      $('edit-type').value = profileLabel(editingUser) === 'Docente' ? 'Docente' : 'Estudiante';
      $('edit-status').textContent = ''; $('edit-dialog').showModal();
    };
    tr.lastElementChild.append(button);
  });
  document.querySelectorAll('[data-qr-id]').forEach(button => button.addEventListener('click', async () => {
    const input = window.prompt('Motivo para emitir un QR de reemplazo (entre 3 y 200 caracteres):');
    if (input === null) return;
    const reason = input.trim();
    if (reason.length < 3 || reason.length > 200) { $('status').textContent = 'Indica un motivo de reemplazo entre 3 y 200 caracteres.'; return; }
    const request = ++adminQrRequest, version = viewVersion;
    button.disabled = true;
    clearInterval(adminQrTimer); $('admin-qr-image').hidden = true; $('admin-qr-image').removeAttribute('src');
    $('admin-qr-title').textContent = 'Credencial de acceso'; $('admin-qr-status').textContent = 'Cargando…';
    if (!$('admin-qr-dialog').open) $('admin-qr-dialog').showModal();
    try {
      const result = await api(`/portal/student-qr/${encodeURIComponent(button.dataset.qrId)}`, { reason });
      if (request !== adminQrRequest || version !== viewVersion || user?.role !== 'admin') return;
      const deadline = credentialDeadline(result);
      $('admin-qr-title').textContent = result.name || 'Credencial de acceso';
      $('admin-qr-image').src = result.qrDataUrl;
      const tick = () => {
        const seconds = Math.max(0, Math.ceil((deadline - performance.now()) / 1000));
        $('admin-qr-image').hidden = seconds === 0;
        $('admin-qr-status').textContent = seconds ? `Válido por ${seconds} segundos` : 'QR vencido. Cierra esta ventana y solicita uno nuevo.';
        if (!seconds) { clearInterval(adminQrTimer); $('admin-qr-image').removeAttribute('src'); }
      };
      tick(); if (deadline > performance.now()) adminQrTimer = setInterval(tick, 1000);
    } catch (error) { if (request === adminQrRequest) $('admin-qr-status').textContent = error.message; }
    finally { button.disabled = false; }
  }));
  document.querySelectorAll('[data-user-uid]').forEach(button => button.addEventListener('click', async () => {
    button.disabled = true;
    try { await api(`/portal/users/${encodeURIComponent(button.dataset.userUid)}`, { active: button.dataset.userActive === 'true' }, 'PATCH'); await navigate(); }
    catch (error) { $('status').textContent = error.message; button.disabled = false; }
  }));
}
async function loadHistory(reset = false, target = historyPage) {
  const request = ++historyRequest, version = viewVersion;
  if (reset) { historyCursors = ['']; target = 0; }
  const params = reset ? new URLSearchParams({ limit: '100', search: $('history-filter').value, sede: $('history-sede').value, role: $('history-role').value, validator: user.role === 'admin' ? $('history-validator').value : '', outcome: $('history-result').value, mode: $('history-mode').value, registry: $('history-registry').value }) : new URLSearchParams(historyQuery);
  if (reset && $('history-date').value) {
    const start = new Date(`${$('history-date').value}T00:00:00`), end = new Date(start);
    end.setDate(end.getDate() + 1);
    params.set('from', String(start.getTime())); params.set('to', String(end.getTime() - 1));
  }
  params.delete('cursor');
  if (historyCursors[target]) params.set('cursor', historyCursors[target]);
  for (const id of ['history-prev', 'history-next', 'download-xlsx', 'download-pdf']) $(id).disabled = true;
  $('history-count').textContent = 'Cargando movimientos…';
  try {
    const result = await api(`/portal/history?${params}`);
    if (request !== historyRequest || version !== viewVersion || !user) return;
    if (Number.isFinite(result.to)) params.set('to', String(result.to));
    historyQuery = params.toString(); historyPage = target; historyNext = result.nextCursor;
    history = result.data; renderHistory();
    $('history-prev').disabled = target === 0; $('history-next').disabled = !historyNext;
    $('download-xlsx').disabled = $('download-pdf').disabled = !history.length;
  } catch (error) {
    if (request === historyRequest && version === viewVersion) {
      history = []; $('history-rows').replaceChildren();
      $('history-mobile').replaceChildren();
      $('history-count').textContent = error.message;
    }
  }
}
const historyDayFormat = new Intl.DateTimeFormat('es-CL', {day:'2-digit',month:'short',year:'numeric'});
const historyHourFormat = new Intl.DateTimeFormat('es-CL', {hour:'2-digit',minute:'2-digit',second:'2-digit',hourCycle:'h23'});
function historyDateMarkup(value) {
  const instant = new Date(value);
  if (!value || !Number.isFinite(instant.getTime())) return '<span class="history-date-empty">Sin fecha registrada</span>';
  const parts = Object.fromEntries(historyDayFormat.formatToParts(instant).map(part => [part.type,part.value]));
  const day = [parts.day,parts.month.replace(/\.$/,''),parts.year].join(' ');
  return `<time class="history-date" datetime="${instant.toISOString()}"><span class="history-date-day">${escape(day)}</span><span class="history-date-hour">${escape(historyHourFormat.format(instant))}</span></time>`;
}
function renderHistory() {
  const rows = history;
  $('history-count').textContent = `Página ${historyPage + 1} · ${rows.length} ${rows.length === 1 ? 'registro' : 'registros'}${!rows.length && historyNext ? ' · Hay más movimientos por consultar' : ''}`;
  $('history-mobile').innerHTML = rows.map(v => `<details class="history-item"><summary><span><strong>${escape(v.name)}</strong>${historyDateMarkup(v.timestamp)}${v.validationMode === 'manual' ? `<small class="subvalue">Excepción · ${escape(v.tipoUsuario || 'Sin clasificación')}</small>` : ''}</span><span class="badge ${v.authorized ? '' : 'bad'}">${v.authorized ? 'Autorizado' : 'Rechazado'}</span></summary><dl><dt>${v.rut ? 'RUT' : 'Identificador'}</dt><dd>${escape(v.rut || v.id)}</dd><dt>Movimiento</dt><dd>${movementLabel(v)}</dd><dt>Sede</dt><dd>${escape(v.sede)}</dd><dt>Tipo</dt><dd>${escape(v.tipoUsuario)}</dd><dt>Motivo</dt><dd>${escape(v.reason === 'ok' ? 'Acceso válido' : v.reason)}</dd><dt>Validó</dt><dd>${escape(v.validatedBy)}</dd></dl></details>`).join('') || '<p class="empty">No hay movimientos para mostrar en esta página.</p>';
  $('history-rows').innerHTML = rows.map(v => `<tr><td>${historyDateMarkup(v.timestamp)}</td><td>${escape(v.name)}<small class="subvalue">${escape(v.rut ? 'RUT ' + v.rut : v.id)}</small></td><td>${escape(v.sede || 'Sin sede')}</td><td>${escape(v.tipoUsuario || 'Sin tipo')}</td><td>${movementLabel(v)}</td><td><span class="badge ${v.authorized ? '' : 'bad'}">${v.authorized ? 'Autorizado' : 'Rechazado'}</span></td><td>${escape(v.reason === 'ok' ? 'Acceso válido' : v.reason)}</td><td>${escape(v.validatedBy || 'Sin registrar')}</td></tr>`).join('') || '<tr><td colspan="8" class="empty">No hay movimientos para estos filtros.</td></tr>';
}
let guardRefreshTimer, guardController;
function stopGuardRefresh() {
  clearTimeout(guardRefreshTimer);
  guardController?.abort();
  guardController = undefined;
}
function guardPanelVisible() {
  return user?.role === 'admin' && !$('guards-view').hidden && !document.hidden;
}
function scheduleGuardRefresh() {
  clearTimeout(guardRefreshTimer);
  if (guardPanelVisible()) guardRefreshTimer = setTimeout(refreshGuardRoster, 45_000);
}
async function refreshGuardRoster() {
  if (!guardPanelVisible()) return;
  if (guardController || !navigator.onLine) { scheduleGuardRefresh(); return; }
  const controller = guardController = new AbortController(), version = viewVersion;
  const current = () => !controller.signal.aborted && version === viewVersion && guardPanelVisible();
  try {
    const response = await api('/portal/guards', undefined, 'GET', controller.signal);
    if (current()) renderGuards(Array.isArray(response.data) ? response.data : null, true);
  } catch {
    if (current()) $('guard-active-note').textContent = 'No se pudo actualizar la lista de turnos activos. Puede estar desactualizada.';
  } finally {
    if (guardController === controller) {
      guardController = undefined;
      if (current()) scheduleGuardRefresh();
    }
  }
}
async function loadGuardReport(reset = false, target = guardPage) {
  const request = ++guardRequest, version = viewVersion;
  if (reset) { guardCursors = ['']; target = 0; guardTo = Date.now(); }
  if (target < 0) return;
  stopGuardRefresh();
  const controller = guardController = new AbortController();
  const params = new URLSearchParams({ limit: '5', to: String(guardTo), enabledOnly: 'true' });
  if (guardCursors[target]) params.set('cursor', guardCursors[target]);
  $('guard-prev').disabled = $('guard-next').disabled = true;
  $('guard-count').textContent = 'Cargando turnos…';
  $('guard-stats').replaceChildren();
  try {
    const [report, roster] = await Promise.allSettled([
      api(`/portal/guard-report?${params}`, undefined, 'GET', controller.signal),
      api('/portal/guards', undefined, 'GET', controller.signal),
    ]);
    if (controller.signal.aborted || request !== guardRequest || version !== viewVersion || !user) return;
    const rosterData = roster.status === 'fulfilled' && Array.isArray(roster.value.data) ? roster.value.data : null;
    if (report.status === 'rejected') {
      guards = [];
      renderGuards(rosterData);
      $('guard-finished-group').hidden = true;
      $('guard-count').textContent = report.reason.message;
      return;
    }
    const result = report.value;
    guards = result.data; guardPage = target; guardNext = result.nextCursor;
    $('guard-stats').innerHTML = guardStats(result.guardCounts);
    renderGuards(rosterData);
    $('guard-count').textContent = `Página ${target + 1} · ${guards.length} turnos${guards.some(v => v.countsComplete === false) ? ' · Conteo parcial: se muestran mínimos, no totales definitivos.' : ''}`;
    $('guard-prev').disabled = target === 0; $('guard-next').disabled = !guardNext;
  } catch (error) {
    if (request === guardRequest && version === viewVersion) {
      guards = []; $('guard-count').textContent = error.message;
    }
  } finally {
    if (guardController === controller) {
      guardController = undefined;
      scheduleGuardRefresh();
    }
  }
}
function renderGuards(roster, activeOnly = false) {
  const enabledRoster = roster === null ? null : roster.filter(guard => guard.active !== false);
  const enabledIds = enabledRoster && new Set(enabledRoster.map(guard => guard.id));
  const rows = guards.filter(v => v.active !== false && (!enabledIds || enabledIds.has(v.id))).map(v => v.countsComplete === false ? { ...v, approvedAccesses: `≥ ${v.approvedAccesses}`, rejectedAccesses: `≥ ${v.rejectedAccesses}`, totalAccesses: `≥ ${v.totalAccesses} (parcial)` } : v);
  const renderRows = records => records.map(v => `<tr><td>${escape(v.name)}<small class="subvalue">${escape(v.id)}</small></td><td>${escape(v.email || 'Sin correo asociado')}</td><td>${v.shiftActive ? '<span class="badge">Activo</span>' : v.shiftId ? '<span class="badge bad">Finalizado</span>' : 'Sin turno'}</td><td>${v.startTimestamp ? historyDateMarkup(v.startTimestamp) : '<span class="history-date-empty">Sin registro</span>'}</td><td>${v.endTimestamp ? historyDateMarkup(v.endTimestamp) : '<span class="history-date-empty">'+(v.shiftActive ? 'En curso' : 'Sin registro')+'</span>'}</td><td>${escape(v.approvedAccesses)}</td><td>${escape(v.rejectedAccesses)}</td><td>${escape(v.totalAccesses)}</td></tr>`).join('');
  const buckets = { active: [], finished: [], idle: [] };
  for (const row of rows) {
    buckets[row.shiftActive ? 'active' : row.shiftId ? 'finished' : 'idle'].push(row);
  }
  const empty = text => `<tr><td colspan="8" class="empty">${text}</td></tr>`;
  const isSameShift = (guard, row) => guard.id === row.id &&
    (guard.activeShift.id && row.shiftId
      ? guard.activeShift.id === row.shiftId
      : guard.activeShift.startTimestamp != null && guard.activeShift.startTimestamp === row.startTimestamp);
  const active = enabledRoster === null ? buckets.active : enabledRoster.filter(guard => guard.activeShift).map(guard => {
    const counts = buckets.active.find(row => isSameShift(guard, row));
    return {
      ...guard, shiftId: guard.activeShift.id, startTimestamp: guard.activeShift.startTimestamp,
      shiftActive: true, approvedAccesses: counts?.approvedAccesses ?? '—',
      rejectedAccesses: counts?.rejectedAccesses ?? '—', totalAccesses: counts?.totalAccesses ?? '—',
    };
  });
  $('guard-active-note').textContent = roster === null
    ? 'No se pudo consultar la lista completa de turnos activos. Solo se muestran los disponibles en esta página.'
    : active.some(row => row.totalAccesses === '—') ? '—: conteo no disponible en esta página del historial.' : '';
  $('guard-active-rows').innerHTML = renderRows(active) ||
    (roster === null ? '' : empty('No hay turnos activos.'));
  $('guard-active-group').hidden = false;
  const idle = enabledRoster === null ? buckets.idle : enabledRoster.filter(guard => !guard.activeShift).map(guard => ({
    ...guard, shiftActive: false, shiftId: null, approvedAccesses: '-', rejectedAccesses: '-', totalAccesses: '-',
  }));
  $('guard-idle-rows').innerHTML = renderRows(idle);
  $('guard-idle-group').hidden = !idle.length;
  $('guard-rows').innerHTML = renderRows(buckets.finished) || empty('No hay turnos finalizados de guardias habilitados.');
  if (!activeOnly) $('guard-finished-group').hidden = false;
}
function guardStats(counts) {
  return stat('Guardias registrados', counts?.total ?? 'No disponible')
    + stat('Guardias habilitados', counts?.active ?? 'No disponible')
    + stat('Guardias desactivados', counts?.inactive ?? 'No disponible');
}
let shiftRequest = 0, shiftOperator, exceptionOperator, shiftActive = false;
function syncExceptionButton() {
  $('exception-form').querySelector('[type=submit]').disabled =
    !shiftActive || !navigator.onLine || user?.role !== 'guard' || exceptionOperator === user;
}
function lockShiftControls() {
  shiftActive = false;
  syncExceptionButton();
  $('start-shift').disabled = true;
  $('end-shift').disabled = true;
}
async function loadGuardShift(message = '') {
  const operator = user, version = viewVersion, request = ++shiftRequest;
  lockShiftControls();
  if (operator?.role !== 'guard' || shiftOperator === operator) return;
  const current = () => user === operator && version === viewVersion && request === shiftRequest;
  try {
    const result = await api('/portal/guard/shift');
    if (!current()) return;
    const state = result.active ? `Turno activo desde ${date(result.shift.startTimestamp)}. Puedes validar accesos.` : 'Sin turno activo.';
    $('shift-status').textContent = [message, state].filter(Boolean).join(' ');
    shiftActive = result.active === true;
    syncExceptionButton();
    $('start-shift').disabled = result.active;
    $('end-shift').disabled = !result.active;
    $('shift-title').textContent = result.active ? 'Turno activo' : 'Turno cerrado';
  } catch {
    if (!current()) return;
    $('shift-title').textContent = 'Estado de turno sin confirmar';
    $('shift-status').textContent = 'Usa Actualizar datos para consultar tu turno antes de continuar.';
  }
}
async function changeShift(action) {
  const operator = user;
  if (operator?.role !== 'guard' || shiftOperator === operator || $(action + '-shift').disabled) return;
  shiftOperator = operator;
  ++shiftRequest;
  lockShiftControls();
  $('shift-status').textContent = 'Actualizando turno…';
  let message = '';
  try {
    await api('/portal/guard/shift/' + action, {});
  } catch (error) {
    message = error.message;
  } finally {
    if (shiftOperator === operator) shiftOperator = undefined;
  }
  if (user === operator && !$('home-view').hidden) await loadGuardShift(message);
}
function showScanResult(message, state) {
  const notice = $('scan-result'), previous = $('scan-recent');
  if (notice.textContent && notice.dataset.scanState) {
    const entry = document.createElement('li');
    entry.textContent = notice.textContent;
    previous.prepend(entry);
    while (previous.children.length > 6) previous.lastElementChild.remove();
    $('scan-recent-details').hidden = false;
  }
  notice.textContent = message;
  notice.dataset.scanState = state;
  if (state === 'accepted' || state === 'rejected') notice.dataset.ok = String(state === 'accepted');
  else notice.removeAttribute('data-ok');
}
function normalizeScanToken(value) {
  let token = String(value || '').trim();
  if (token.length > 4096) return '';
  if (/^https?:\/\//i.test(token)) {
    try { const url = new URL(token); token = url.searchParams.get('token') || url.searchParams.get('qr') || token; }
    catch { return ''; }
  }
  return token && token.length <= 4096 ? token : '';
}
function showScanTiming(sample, started, responded) {
  if (!sample || !Number.isFinite(responded)) return;
  const details = $('scan-metrics');
  const show = n => Number.isFinite(n) ? Math.max(0, Math.round(n)) + ' ms' : 'No medido';
  const delay = sample.timing && Number.isFinite(sample.timing.markedAt) ? sample.timing.started - sample.timing.markedAt : null;
  const rendered = performance.now();
  details.textContent = [
    'Presentación a inicio de decodificación: ' + show(delay),
    'Decodificación de la imagen: ' + show(sample.timing?.duration),
    'Espera en cola: ' + show(started - sample.receivedAt),
    'Solicitud y respuesta: ' + show(responded - started),
    'Actualización del DOM: ' + show(rendered - responded)
  ].join(' · ');
}
async function validate(value, sample = null) {
  if (busy || !user) return;
  if (!navigator.onLine) {
    showScanResult('Sin conexión. No se ha enviado la validación.', 'offline');
    cameraQueue?.reset();
    return;
  }
  const token = normalizeScanToken(value);
  if (!token) { showScanResult('Lectura incompleta o demasiado larga. Presenta el QR del portal.', 'rejected'); return; }
  busy = true; $('validate-button').disabled = true;
  $('camera-device').disabled = true;
  const version = viewVersion, generation = cameraGeneration;
  const current = () => version === viewVersion && (!sample || generation === cameraGeneration) && !document.hidden;
  const started = performance.now();
  let responded;
  $('scanner-status').textContent = 'Validando. El último resultado sigue visible.';
  try {
    const result = await api('/validate', { qr: token, type: 'entry' });
    responded = performance.now();
    if (!current()) return;
    if (result?.ok !== true || result.accessType !== 'entry') throw new Error('Respuesta de validación incompleta.');
    showScanResult('Entrada autorizada: ' + (result.name || result.studentUid || 'Credencial validada'), 'accepted');
    $('qr-value').value = '';
  } catch (error) {
    responded = performance.now();
    if (!current()) return;
    if (error.reason === 'ACCESS_PUBLICATION_PENDING') {
      showScanResult('Ingreso registrado. La auditoría está pendiente. Evita repetir el escaneo.', 'audit');
    } else if (error.reason === 'ACCESS_AUDIT_BLOCKED') {
      showScanResult('No se registró un nuevo ingreso. Hay un movimiento anterior pendiente de auditoría.', 'audit');
    } else if (error.reason === 'GUARD_OPERATION_BUSY') {
      showScanResult('Guardia ocupado. El ingreso no se registró.', 'rejected');
    } else if ([400, 403, 404, 409].includes(error.status)) {
      showScanResult('Ingreso rechazado. ' + scanRejectionMessage(error.reason || error.message), 'rejected');
    } else if (!navigator.onLine) {
      showScanResult('Sin conexión. No hay confirmación del ingreso; consulta el historial antes de repetir.', 'offline');
    } else {
      showScanResult('Sin confirmación del servidor. Revisa el historial antes de repetir el escaneo.', 'server');
    }
  } finally {
    busy = false;
    $('validate-button').disabled = false;
    $('camera-device').disabled = cameraStarting || cameraStopping;
    if (current()) { $('scanner-status').textContent = ''; showScanTiming(sample, started, responded); }
    const next = cameraQueue?.take();
    if (next && scanning && user?.role === 'guard' && !document.hidden && !$('scan-view').hidden) void validate(next.token, next);
  }
}

installAuthUi({ $, api, enter });
async function goToShiftToLogout() {
  const operator = user;
  if (operator?.role !== 'guard') return;
  window.history.replaceState(null, '', '#inicio');
  await navigate();
  if (operator === user) {
    $('status').textContent = 'Debes finalizar tu turno antes de cerrar sesión.';
    if (!$('end-shift').disabled) $('end-shift').focus();
  }
}
$('shift-logout-action').onclick = async () => {
  $('shift-logout-dialog').close();
  await goToShiftToLogout();
};
async function showShiftLogoutAlert(message) {
  closeMenu();
  const modal = $('shift-logout-dialog');
  $('shift-logout-message').textContent = message;
  if (typeof modal.showModal === 'function') {
    if (!modal.open) modal.showModal();
  } else {
    // Fallback on older browsers without the native dialog element.
    window.alert(message);
    await goToShiftToLogout();
  }
}
$('logout').onclick = async () => {
  const operator = user;
  $('logout').disabled = true;
  try {
    await api('/portal/logout', {});
    for (const key of ['idToken','admin_user','admin_uid','guard_auth_token','guard_auth_guardid']) { localStorage.removeItem(key); sessionStorage.removeItem(key); }
    await showLogin(); location.hash = '';
  } catch (error) {
    if (operator && operator === user && user.role === 'guard' && error.reason === 'SHIFT_ACTIVE') {
      await showShiftLogoutAlert(error.message);
    } else if (operator === user) $('status').textContent = error.message;
  } finally { $('logout').disabled = false; }
};
function closeMenu(restoreFocus = false) {
  $('sidebar').classList.remove('open'); $('menu').setAttribute('aria-expanded', 'false');
  if (restoreFocus) $('menu').focus();
}
$('menu').onclick = () => {
  const open = $('sidebar').classList.toggle('open'); $('menu').setAttribute('aria-expanded', String(open));
  if (open) $('nav').querySelector('a')?.focus();
};
document.addEventListener('keydown', event => { if (event.key === 'Escape' && $('sidebar').classList.contains('open')) closeMenu(true); });
document.addEventListener('click', event => {
  if (!$('sidebar').contains(event.target) && !$('menu').contains(event.target)) closeMenu();
});
$('refresh').onclick = navigate;
$('edit-cancel').onclick = () => $('edit-dialog').close();
$('edit-form').onsubmit = async event => {
  event.preventDefault();
  const submit = event.submitter; submit.disabled = true;
  try {
    await api(`/portal/users/${editingUser.role}/${encodeURIComponent(editingUser.id)}/profile`, { rut: $('edit-rut').value.trim(), name: $('edit-name').value, sede: $('edit-sede').value, tipoUsuario: $('edit-type').value }, 'PATCH');
    $('edit-dialog').close(); await navigate();
  } catch (error) { $('edit-status').textContent = error.message; }
  finally { submit.disabled = false; }
};
async function downloadHistoryReport(format) {
  const operator = user, version = historyRequest, view = viewVersion, page = historyPage+1;
  const button = $('download-'+format);
  if (!user || button.disabled || $('history-view').hidden) return;
  button.disabled = true;
  try {
    const response = await fetch(`/portal/history.${format}?${historyQuery}`, { credentials:'same-origin',headers:portalHeaders(),cache:'no-store' });
    if(!response.ok) throw new Error('No se pudo exportar el informe.');
    const documentBlob = await response.blob();
    if(operator !== user || version !== historyRequest || view !== viewVersion) return;
    const url = URL.createObjectURL(documentBlob);
    const link=document.createElement('a');link.href=url;link.download=`historial-pagina-${page}.${format}`;link.click();
    setTimeout(()=>URL.revokeObjectURL(url),1000);
  } catch(error) {if(operator===user && version===historyRequest && view===viewVersion)$('status').textContent=error.message;}
  finally {if(operator===user && version===historyRequest && view===viewVersion)button.disabled=!history.length;}
}
$('download-pdf').onclick = () => downloadHistoryReport('pdf');
$('download-xlsx').onclick = () => downloadHistoryReport('xlsx');
$('history-reset').onclick = () => {
  clearTimeout(historyTimer); clearHistoryFilters(); loadHistory(true);
};
for (const id of historyFields) $(id).oninput = () => {
  if (id === 'history-registry' && $('history-registry').value !== 'all') $('history-mode').value = 'manual';
  const qrOnly = $('history-mode').value === 'qr';
  if (qrOnly) $('history-registry').value = 'all';
  $('history-registry').disabled = qrOnly;
  clearTimeout(historyTimer); historyRequest++;
  for (const control of ['history-prev', 'history-next', 'download-xlsx', 'download-pdf']) $(control).disabled = true;
  historyTimer = setTimeout(() => { if (user && !$('history-view').hidden) loadHistory(true); }, 350);
};
$('history-prev').onclick = () => loadHistory(false, historyPage - 1);
$('history-next').onclick = () => { historyCursors[historyPage + 1] = historyNext; loadHistory(false, historyPage + 1); };

$('scan-form').onsubmit = event => { event.preventDefault(); validate($('qr-value').value); };
$('user-form').onsubmit = async event => {
  event.preventDefault(); if (creatingUser) return;
  creatingUser = true;
  const submit = $('user-form').querySelector('[type=submit]'); submit.disabled = true;
  $('user-form-status').textContent = 'Creando usuario…';
  const operator = user, selected = $('user-role').value;
  try {
    await api('/portal/users', { name: $('user-name').value.trim(), rut: $('user-rut').value.trim(),
      email: $('user-email').value.trim(), password: $('user-password').value, demonstration: false,
      role: selected === 'teacher' ? 'member' : selected, tipoUsuario: selected === 'teacher' ? 'Docente' : 'Estudiante' });
    if (operator !== user) return;
    $('user-form').reset(); $('user-form-status').textContent = 'Usuario creado correctamente.'; await navigate();
  }
  catch (error) { if (operator === user) $('user-form-status').textContent = error.message; }
  finally { creatingUser = false; submit.disabled = false; }
};
$('start-shift').onclick = () => changeShift('start');
$('end-shift').onclick = () => changeShift('end');
$('exception-form').onsubmit = async event => {
  event.preventDefault();
  const form = $('exception-form'), notice = $('exception-status');
  const submit = form.querySelector('[type=submit]');
  if (submit.disabled || !shiftActive || user?.role !== 'guard') return;
  const operator = user;
  exceptionOperator = operator;
  syncExceptionButton();
  notice.textContent = 'Registrando excepción…';
  try {
    const result = await api('/portal/guard/exception', { name: $('exception-name').value.trim(), rut: $('exception-rut').value.trim(), type: 'entry', reason: $('exception-reason').value.trim() });
    if (user !== operator) return;
    if (result?.ok !== true || result.accessType !== 'entry') throw new Error();
    notice.textContent = [`Entrada manual registrada para ${result.name || result.studentUid}.`, result.tipoUsuario].filter(Boolean).join(' ');
    form.reset();
  } catch (error) {
    if (user !== operator) return;
    if (error.reason === 'ACCESS_PUBLICATION_PENDING') {
      notice.textContent = 'Ingreso registrado. La auditoría está pendiente. Evita repetir la excepción.';
      form.reset();
    } else if (error.reason === 'ACCESS_AUDIT_BLOCKED') {
      notice.textContent = 'No se registró un nuevo ingreso. Hay un movimiento anterior pendiente de auditoría.';
    } else if (error.reason === 'GUARD_OPERATION_BUSY') {
      notice.textContent = 'Hay otra operación en curso. Espera antes de volver a intentar.';
    } else if ([400, 403, 404, 409].includes(error.status)) {
      if (error.reason === 'GUARD_NOT_ON_SHIFT' && !$('home-view').hidden) void loadGuardShift();
      notice.textContent = error.reason ? scanRejectionMessage(error.reason) : error.message;
    } else {
      notice.textContent = 'Sin confirmación del ingreso manual. Consulta el historial antes de repetirlo.';
    }
  } finally {
    if (exceptionOperator === operator) exceptionOperator = undefined;
    syncExceptionButton();
  }
};
$('stop-camera').onclick = stopCamera;
$('start-camera').onclick = startCamera;
$('camera-device').onchange = async () => {
  if (!scanning || busy) return;
  await stopCamera();
  if (!document.hidden && !$('scan-view').hidden) await startCamera();
};
$('mark-presentation').onclick = () => {
  if (!scanning) return;
  presentationMarkedAt = performance.now();
  $('scanner-status').textContent = 'Presentación marcada. Muestra el QR ahora.';
};
navigator.mediaDevices?.addEventListener?.('devicechange', refreshCameraDevices);

async function startCamera() {
  if (cameraStarting || cameraStopping || scanning || user?.role !== 'guard' || document.hidden || $('scan-view').hidden) return;
  if (!window.isSecureContext) { showScanResult('La cámara requiere una conexión HTTPS segura.', 'camera'); return; }
  if (!navigator.mediaDevices?.getUserMedia) { showScanResult('Este navegador no permite acceder a la cámara. Usa un lector externo o registra una excepción por RUT desde Inicio.', 'camera'); return; }
  cameraStarting = true;
  const generation = ++cameraGeneration, version = viewVersion;
  const active = () => generation === cameraGeneration && version === viewVersion && !document.hidden && user?.role === 'guard' && !$('scan-view').hidden;
  $('start-camera').disabled = true;
  $('camera-device').disabled = true;
  $('scanner-status').textContent = 'Abriendo cámara.';
  try {
    if (!window.Html5Qrcode) throw new Error('Lector no disponible.');
    const tools = await import('/js/camera-scan.mjs');
    if (!active()) return;
    cameraQueue = tools.scanQueue();
    const preferRear = navigator.maxTouchPoints > 0 || /Android|iPhone|iPad|iPod/i.test(navigator.userAgent);
    const cameras = tools.cameraChoices($('camera-device').value, preferRear);
    let failure;
    for (const camera of cameras) {
      if (!active()) return;
      const owned = new Html5Qrcode('reader', { formatsToSupport: [Html5QrcodeSupportedFormats.QR_CODE] });
      scanner = owned;
      const timing = tools.observeDecoder(owned);
      try {
        await owned.start(camera.input, { fps: 15, disableFlip: false, qrbox: tools.squareRegion,
          ...(camera.constraints ? { videoConstraints: camera.constraints } : {}) }, value => {
          const decode = timing();
          if (!active() || !scanning || !navigator.onLine) return;
          const token = normalizeScanToken(value);
          const waiting = cameraQueue.waiting();
          const sample = cameraQueue.offer(token, performance.now(), busy, decode ? { ...decode, markedAt: presentationMarkedAt } : null);
          if (sample || cameraQueue.waiting() !== waiting) presentationMarkedAt = null;
          if (sample) void validate(sample.token, sample);
        });
      } catch (error) {
        failure = error; scanner = null; releaseVideoTracks(); $('reader').replaceChildren();
        if (!tools.shouldTryFallback(error)) break;
        continue;
      }
      scanning = true;
      if (!active()) { await stopCamera(); return; }
      const video = $('reader').querySelector('video'), track = video?.srcObject?.getVideoTracks?.()[0];
      if (video) { video.setAttribute('playsinline', ''); video.muted = true; }
      const settings = track?.getSettings?.() || {};
      if ($('camera-device').value && typeof camera.input !== 'string') $('camera-device').value = '';
      $('camera-capabilities').textContent = settings.width && settings.height ? 'Resolución activa: ' + settings.width + ' × ' + settings.height : 'Resolución decidida por el navegador.';
      try {
        const capabilities = track?.getCapabilities?.();
        const adjustments = [];
        if (capabilities?.focusMode?.includes('continuous')) adjustments.push({ focusMode: 'continuous' });
        if (capabilities?.exposureMode?.includes('continuous')) adjustments.push({ exposureMode: 'continuous' });
        if (adjustments.length) {
          void track.applyConstraints({ advanced: adjustments }).catch(() => {});
        }
      } catch { /* Some Safari/Firefox implementations omit track capabilities. */ }
      $('stop-camera').disabled = false; $('mark-presentation').disabled = false;
      $('scanner-status').textContent = 'Cámara activa. Presenta el QR centrado y sin reflejos.';
      void refreshCameraDevices();
      return;
    }
    if (active()) showScanResult(tools.cameraError(failure), 'camera');
  } catch { if (active()) showScanResult('No se pudo abrir la cámara. Usa un lector externo o registra una excepción por RUT desde Inicio.', 'camera'); }
  finally {
    cameraStarting = false;
    if (!scanning) $('scanner-status').textContent = '';
    $('start-camera').disabled = scanning || cameraStopping;
    $('camera-device').disabled = cameraStopping;
  }
}

function updateConnection() {
  syncExceptionButton();
  $('connection-status').hidden = navigator.onLine;
  $('connection-status').textContent = navigator.onLine ? '' : 'Sin conexión. No se pueden confirmar accesos ni cambios.';
}
function connectionChanged() {
  cameraQueue?.reset();
  updateConnection();
  if (user && !document.hidden && !$('qr-view').hidden) navigate();
}
window.addEventListener('offline', connectionChanged);
window.addEventListener('online', connectionChanged);
window.addEventListener('online', checkSession);
window.addEventListener('focus', checkSession);
updateConnection();
document.addEventListener('visibilitychange', () => {
  if (document.hidden) { if (user && !$('qr-view').hidden) viewVersion++; stopCamera(); stopStudentQr(); clearAdminQr(); $('admin-qr-dialog').close(); }
  else {
    checkSession();
    scheduleGuardRefresh();
    if (user && !$('qr-view').hidden) navigate();
  }
});
window.addEventListener('hashchange', navigate);
window.addEventListener('pagehide', () => { viewVersion++; stopGuardRefresh(); stopCamera(); stopStudentQr(); });
window.addEventListener('pageshow', event => { if (event.persisted) location.reload(); });
api('/portal/me').then(data => enter(data.user)).catch(async error => { await showLogin(); if (!error.message.includes('Inicia sesion')) $('login-error').textContent = error.message; });
