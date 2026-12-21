/* Portal navigation is driven by the server-authorized profile. */
const $ = id => document.getElementById(id);
let user, scanner, scanning = false, busy = false, viewVersion = 0, qrTimer;
let cameraStarting = false, cameraGeneration = 0, scanPauseUntil = 0;
let history = [], guards = [];
let filteredHistory = [];
let guardCursors = [''], guardPage = 0, guardNext = null, guardTo = 0, guardRequest = 0;
let historyCursors = [''], historyPage = 0, historyNext = null, historyQuery = '', historyRequest = 0, historyTimer;
let editingUser, userDirectory = [];
const historyFields = ['history-filter','history-date','history-sede','history-role','history-result','history-mode','history-registry'];
function clearHistoryFilters() {
  for (const id of historyFields) $(id).value = $(id).tagName === 'SELECT' ? 'all' : '';
  $('history-registry').disabled = false;
}
let adminQrRequest = 0, adminQrTimer, creatingUser = false;
document.body.insertAdjacentHTML('beforeend', '<dialog id="admin-qr-dialog" aria-labelledby="admin-qr-title"><h2 id="admin-qr-title">Credencial de acceso</h2><img id="admin-qr-image" width="240" height="240" alt="Código QR de acceso" hidden><p id="admin-qr-status" role="status"></p><button id="admin-qr-close" type="button">Cerrar</button></dialog>');
function clearAdminQr() {
  adminQrRequest++; clearInterval(adminQrTimer);
  $('admin-qr-image').hidden = true; $('admin-qr-image').removeAttribute('src');
}
$('admin-qr-close').onclick = () => $('admin-qr-dialog').close();
$('admin-qr-dialog').addEventListener('close', clearAdminQr);
$('history-count').setAttribute('aria-live', 'polite');
$('history-count').insertAdjacentHTML('afterend', '<nav class="history-pagination" aria-label="Páginas del historial"><button id="history-prev" type="button" title="Página anterior" aria-label="Página anterior" disabled>←</button><button id="history-next" type="button" title="Página siguiente" aria-label="Página siguiente" disabled>→</button></nav>');
$('guards-view').querySelector('.section-intro').insertAdjacentHTML('afterend', '<div id="guard-stats" class="stats"></div>');
$('guards-view').querySelector('.table-scroll').insertAdjacentHTML('beforebegin', '<p id="guard-count" role="status"></p><nav class="history-pagination" aria-label="Páginas de turnos"><button id="guard-prev" type="button" aria-label="Página anterior" title="Página anterior" disabled>←</button><button id="guard-next" type="button" aria-label="Página siguiente" title="Página siguiente" disabled>→</button></nav>');
$('guard-prev').onclick = () => loadGuardReport(false, guardPage - 1);
$('guard-next').onclick = () => { if (guardNext) { guardCursors[guardPage + 1] = guardNext; loadGuardReport(false, guardPage + 1); } };
$('download-pdf').textContent = 'PDF de esta página';
$('download-csv').textContent = 'CSV de esta página';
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
const allowed = () => user?.role === 'member' ? ['qr'] : user?.role === 'guard' ? ['inicio', 'scan', 'history'] : ['inicio', 'history', 'users', 'guards'];
const date = value => value ? new Date(value).toLocaleString('es-CL') : 'Sin registros';
const escape = value => String(value ?? '').replace(/[&<>"']/g, v => ({ '&':'&amp;', '<':'&lt;', '>':'&gt;', '"':'&quot;', "'":'&#39;' })[v]);
sessionStorage.removeItem('control_portal_session'); // Remove credentials saved by earlier portal versions.
const portalTabKey = 'control_portal_tab';
const portalTab = sessionStorage.getItem(portalTabKey) || (crypto.randomUUID ? crypto.randomUUID() : `${Date.now()}-${Math.random()}`);
sessionStorage.setItem(portalTabKey, portalTab);

function portalHeaders() {
  return { 'X-Portal-Request': '1', 'X-Portal-Tab': portalTab };
}

async function api(path, body, method) {
  const requestUser = user;
  const verb = method || (body === undefined ? 'GET' : 'POST');
  const controller = new AbortController(), timeout = setTimeout(() => controller.abort(), 20000);
  let response, data;
  try {
    response = await fetch(path, { method: verb, credentials: 'same-origin', headers: { ...portalHeaders(), 'Content-Type': 'application/json' }, body: body === undefined ? undefined : JSON.stringify(body), cache: 'no-store', signal: controller.signal });
    data = await response.json();
  } catch {
    throw new Error(verb === 'GET' ? 'No se pudo consultar el servidor. Revisa la conexión y vuelve a intentar.' : 'Sin confirmación del servidor. Consulta el estado antes de repetir la operación.');
  } finally { clearTimeout(timeout); }
  if (!response.ok) {
    if (response.status === 401 && path !== '/portal/login' && requestUser === user) await showLogin();
    const error = new Error(data?.error || 'No fue posible completar la solicitud.');
    error.status = response.status;
    error.reason = data?.reason;
    throw error;
  }
  return data;
}
async function stopCamera() {
  cameraGeneration++;
  if (scanner && scanning) {
    scanning = false;
    try { await scanner.stop(); } catch {
      document.querySelectorAll('#reader video').forEach(video => video.srcObject?.getTracks().forEach(track => track.stop()));
      scanner = null; $('reader').replaceChildren();
    }
  }
  $('stop-camera').disabled = true;
  $('start-camera').disabled = cameraStarting;
}
async function showLogin() {
  guardRequest++; guardCursors = ['']; guardNext = null;
  clearAdminQr(); $('admin-qr-dialog').close(); $('edit-dialog').close(); editingUser = null;
  historyRequest++; clearTimeout(historyTimer); filteredHistory = []; historyQuery = '';
  user = null; viewVersion++; clearInterval(qrTimer); await stopCamera();
  $('workspace').hidden = true; $('login').hidden = false; $('boot').hidden = true;
  $('login-form').reset(); $('password').type = 'password'; $('password').value = '';
  $('show-password').checked = false; $('my-qr').removeAttribute('src');
  $('user-form').reset(); $('edit-form').reset(); clearHistoryFilters();
  userDirectory = []; $('user-filter').value = ''; $('user-state').value = 'all';
  for (const id of ['user-count', 'user-form-status', 'edit-status', 'credential-name', 'username',
    'history-count', 'login-error', 'shift-status', 'admin-qr-title', 'admin-qr-status']) $(id).textContent = '';
  $('scan-result').removeAttribute('data-ok'); scanPauseUntil = 0;
  $('history-rows').replaceChildren();
  $('history-mobile').replaceChildren();
  $('user-rows').replaceChildren(); $('guard-rows').replaceChildren();
  $('guard-stats').replaceChildren();
  $('scan-result').textContent = ''; $('qr-value').value = ''; $('user-password').value = '';
  $('exception-form').reset(); $('exception-status').textContent = '';
  history = []; guards = [];
}
function navLink(key) { return `<a href="#${key}"><span class="nav-symbol" aria-hidden="true">${links[key][1]}</span>${links[key][0]}</a>`; }
async function enter(profile) {
  user = profile;
  $('user-state').value = profile.demonstration ? 'demo' : 'all';
  $('login').hidden = true; $('workspace').hidden = false; $('boot').hidden = true;
  $('workspace').dataset.role = user.role;
  $('guard-shift-panel').hidden = user.role !== 'guard';
  lockShiftControls();
  $('shift-title').textContent = 'Turno';
  $('shift-status').textContent = 'Consultando turno…';
  $('guard-exception-panel').hidden = user.role !== 'guard';
  $('report-actions').hidden = false;
  $('download-pdf').hidden = false;
  $('username').textContent = user.name;
  $('role').textContent = { admin: 'Administración', guard: 'Guardia operativa', member: 'Comunidad' }[user.role];
  $('portal-type').textContent = user.role === 'guard' ? 'Portal de Guardia' : user.role === 'admin' ? 'Panel de Administración' : 'Portal de acceso';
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
async function navigate() {
  if (!user) return;
  clearAdminQr(); $('admin-qr-dialog').close();
  const version = ++viewVersion;
  let key = location.hash.slice(1) || 'inicio';
  if (!allowed().includes(key)) key = allowed()[0] || 'inicio';
  await stopCamera();
  if (version !== viewVersion) return;
  clearInterval(qrTimer);
  $('my-qr').hidden = true;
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
        ? stat('Guardia', user.name) + stat('Identificador', user.id)
        : guardStats(result.guardCounts);
      if (user.role === 'admin') {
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
      $('qr-expiry').textContent = '';
      if (document.hidden) return;
      if (!navigator.onLine) {
        $('status').textContent = 'La credencial se actualizará al volver la conexión.';
        return;
      }
      let result;
      try {
        result = await api('/portal/qr');
      } catch (error) {
        if (version === viewVersion && !document.hidden && navigator.onLine && (!error.status || error.status >= 500)) {
          qrTimer = setTimeout(() => {
            if (version === viewVersion && !document.hidden && navigator.onLine) navigate();
          }, 5000);
        }
        throw error;
      }
      if (version !== viewVersion || document.hidden) return;
      const deadline = credentialDeadline(result);
      $('credential-name').textContent = user.name;
      $('my-qr').src = result.qrDataUrl; $('my-qr').hidden = false;
      let checking = false, ticks = 0;
      const tick = async () => {
        if (version !== viewVersion || !user) return;
        const left = Math.max(0, Math.ceil((deadline - performance.now()) / 1000));
        $('qr-expiry').textContent = left ? `Válido por ${left} segundos` : 'QR vencido. Se renovará automáticamente.';
        if (!left) $('my-qr').hidden = true;
        if (checking) return;
        if (!left || ++ticks % 3 === 0) {
          checking = true;
          try {
            const state = left ? await api('/portal/qr/status', { token: result.token }) : { renew: true };
            if (version === viewVersion && !document.hidden && !state.renew && performance.now() < deadline) $('my-qr').hidden = false;
            if (version === viewVersion && !document.hidden && state.renew) {
              $('my-qr').hidden = true;
              await navigate();
            }
          } catch (error) {
            if (version === viewVersion) {
              $('my-qr').hidden = true;
              $('qr-expiry').textContent = error.message;
            }
          } finally { checking = false; }
        }
      };
      tick(); qrTimer = setInterval(tick, 1000);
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
function profileLabel(row) {
  if (row.role === 'admin') return 'Administrador';
  if (row.role === 'guard') return 'Guardia';
  const kind = String(row.tipoUsuario || '').trim();
  if (/^(teacher|profesor|docente)$/i.test(kind)) return 'Docente';
  return !kind || /^(member|student|estudiante)$/i.test(kind) ? 'Estudiante' : kind;
}
function displayRut(value) {
  if (!value) return 'Sin RUT registrado';
  const canonical = String(value).replace(/[.\s-]/g, '').toUpperCase();
  return canonical.slice(0, -1).replace(/\B(?=(\d{3})+(?!\d))/g, '.') + '-' + canonical.slice(-1);
}
function filterUsers() {
  const normalize = value => value.normalize('NFD').replace(/[\u0300-\u036f]/g, '').toLowerCase().trim();
  const search = normalize($('user-filter').value), state = $('user-state').value;
  const rut = /^[\d.k -]+$/.test(search) && search.replace(/[.\s-]/g, '');
  const rows = userDirectory.filter(row => {
    if (state === 'active' && !row.active || state === 'inactive' && row.active || state === 'missing' && row.rut) return false;
    if (state === 'demo' && !row.demonstration) return false;
    if (state === 'unlinked' && row.uid || state === 'mailbox' && row.recoverable) return false;
    return normalize([row.name, row.email, profileLabel(row)].join(' ')).includes(search) ||
      (rut && String(row.rut || '').toLowerCase().replace(/[.\s-]/g, '').includes(rut));
  });
  $('user-count').textContent = `${rows.length} de ${userDirectory.length} cuentas`;
  renderUsers(rows);
}
$('user-filter').oninput = filterUsers;
$('user-state').onchange = filterUsers;
function renderUsers(rows) {
  $('user-rows').innerHTML = rows.map(v => `<tr><td>${escape(v.name)}<small class="subvalue">${escape(displayRut(v.rut))}</small>${v.demonstration ? '<small class="subvalue">Demostración</small>' : ''}</td><td>${escape(v.email || 'Sin correo asociado')}${v.recoverable === false && v.email ? '<small class="subvalue">Sin buzón de recuperación</small>' : ''}</td><td>${escape(profileLabel(v))}</td><td><span class="badge ${v.active ? '' : 'bad'}">${v.active ? 'Activo' : 'Desactivado'}</span></td><td>${v.role === 'member' && v.active ? `<button type="button" data-qr-id="${escape(v.id)}">Ver QR</button> ` : ''}${v.uid ? `<button type="button" title="${v.active ? 'Impide el acceso de esta cuenta' : 'Permite nuevamente el acceso de esta cuenta'}" data-user-uid="${escape(v.uid)}" data-user-active="${v.active ? 'false' : 'true'}">${v.active ? 'Desactivar' : 'Activar'}</button>` : 'Sin cuenta'}</td></tr>`).join('') || '<tr><td colspan="5" class="empty">No hay cuentas que coincidan con esta búsqueda.</td></tr>';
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
    const request = ++adminQrRequest, version = viewVersion;
    button.disabled = true;
    clearInterval(adminQrTimer); $('admin-qr-image').hidden = true; $('admin-qr-image').removeAttribute('src');
    $('admin-qr-title').textContent = 'Credencial de acceso'; $('admin-qr-status').textContent = 'Cargando…';
    if (!$('admin-qr-dialog').open) $('admin-qr-dialog').showModal();
    try {
      const result = await api(`/portal/student-qr/${encodeURIComponent(button.dataset.qrId)}`);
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
  const params = reset ? new URLSearchParams({ limit: '100', search: $('history-filter').value, sede: $('history-sede').value, role: $('history-role').value, outcome: $('history-result').value, mode: $('history-mode').value, registry: $('history-registry').value }) : new URLSearchParams(historyQuery);
  if (reset && $('history-date').value) {
    const start = new Date(`${$('history-date').value}T00:00:00`), end = new Date(start);
    end.setDate(end.getDate() + 1);
    params.set('from', String(start.getTime())); params.set('to', String(end.getTime() - 1));
  }
  params.delete('cursor');
  if (historyCursors[target]) params.set('cursor', historyCursors[target]);
  for (const id of ['history-prev', 'history-next', 'download-csv', 'download-pdf']) $(id).disabled = true;
  $('history-count').textContent = 'Cargando movimientos…';
  try {
    const result = await api(`/portal/history?${params}`);
    if (request !== historyRequest || version !== viewVersion || !user) return;
    if (Number.isFinite(result.to)) params.set('to', String(result.to));
    historyQuery = params.toString(); historyPage = target; historyNext = result.nextCursor;
    history = result.data; renderHistory();
    $('history-prev').disabled = target === 0; $('history-next').disabled = !historyNext;
    $('download-csv').disabled = $('download-pdf').disabled = !history.length;
  } catch (error) {
    if (request === historyRequest && version === viewVersion) {
      history = []; filteredHistory = []; $('history-rows').replaceChildren();
      $('history-mobile').replaceChildren();
      $('history-count').textContent = error.message;
    }
  }
}
function movementLabel(row) {
  if (row.accessType === 'exit') return 'Salida';
  if (row.accessType !== 'entry') return 'Sin movimiento';
  if (row.validationMode === 'manual') return 'Entrada manual (excepción)';
  return ['dynamic', 'static'].includes(row.validationMode) ? 'Entrada por QR' : 'Entrada';
}
function renderHistory() {
  const rows = history;
  $('history-count').textContent = `Página ${historyPage + 1} · ${rows.length} ${rows.length === 1 ? 'registro' : 'registros'}${!rows.length && historyNext ? ' · Hay más movimientos por consultar' : ''}`;
  filteredHistory = rows;
  $('history-mobile').innerHTML = rows.map(v => `<details class="history-item"><summary><span><strong>${escape(v.name)}</strong><time>${escape(date(v.timestamp))}</time>${v.validationMode === 'manual' ? `<small class="subvalue">Excepción · ${escape(v.tipoUsuario || 'Sin clasificación')}</small>` : ''}</span><span class="badge ${v.authorized ? '' : 'bad'}">${v.authorized ? 'Autorizado' : 'Rechazado'}</span></summary><dl><dt>${v.rut ? 'RUT' : 'Identificador'}</dt><dd>${escape(v.rut || v.id)}</dd><dt>Movimiento</dt><dd>${movementLabel(v)}</dd><dt>Sede</dt><dd>${escape(v.sede)}</dd><dt>Tipo</dt><dd>${escape(v.tipoUsuario)}</dd><dt>Motivo</dt><dd>${escape(v.reason === 'ok' ? 'Acceso válido' : v.reason)}</dd><dt>Validó</dt><dd>${escape(v.validatedBy)}</dd></dl></details>`).join('') || '<p class="empty">No hay movimientos para mostrar en esta página.</p>';
  $('history-rows').innerHTML = rows.map(v => `<tr><td>${escape(date(v.timestamp))}</td><td>${escape(v.name)}<small class="subvalue">${escape(v.rut ? 'RUT ' + v.rut : v.id)}</small></td><td>${escape(v.sede || 'Sin sede')}</td><td>${escape(v.tipoUsuario || 'Sin tipo')}</td><td>${movementLabel(v)}</td><td><span class="badge ${v.authorized ? '' : 'bad'}">${v.authorized ? 'Autorizado' : 'Rechazado'}</span></td><td>${escape(v.reason === 'ok' ? 'Acceso válido' : v.reason)}</td><td>${escape(v.validatedBy || 'Sin registrar')}</td></tr>`).join('') || '<tr><td colspan="8" class="empty">No hay movimientos para estos filtros.</td></tr>';
}
async function loadGuardReport(reset = false, target = guardPage) {
  const request = ++guardRequest, version = viewVersion;
  if (reset) { guardCursors = ['']; target = 0; guardTo = Date.now(); }
  if (target < 0) return;
  const params = new URLSearchParams({ limit: '5', to: String(guardTo) });
  if (guardCursors[target]) params.set('cursor', guardCursors[target]);
  $('guard-prev').disabled = $('guard-next').disabled = true;
  $('guard-count').textContent = 'Cargando turnos…';
  $('guard-stats').replaceChildren();
  try {
    const result = await api(`/portal/guard-report?${params}`);
    if (request !== guardRequest || version !== viewVersion || !user) return;
    guards = result.data; guardPage = target; guardNext = result.nextCursor;
    $('guard-stats').innerHTML = guardStats(result.guardCounts);
    renderGuards();
    $('guard-count').textContent = `Página ${target + 1} · ${guards.length} turnos${guards.some(v => v.countsComplete === false) ? ' · Conteo parcial: se muestran mínimos, no totales definitivos.' : ''}`;
    $('guard-prev').disabled = target === 0; $('guard-next').disabled = !guardNext;
  } catch (error) {
    if (request === guardRequest && version === viewVersion) {
      guards = []; $('guard-rows').replaceChildren(); $('guard-count').textContent = error.message;
    }
  }
}
function renderGuards() {
  guards = guards.map(v => v.countsComplete === false ? { ...v, approvedAccesses: `≥ ${v.approvedAccesses}`, rejectedAccesses: `≥ ${v.rejectedAccesses}`, totalAccesses: `≥ ${v.totalAccesses} (parcial)` } : v);
  $('guard-rows').innerHTML = guards.map(v => `<tr><td>${escape(v.name)}<small class="subvalue">${escape(v.id)}</small></td><td>${escape(v.email || 'Sin correo asociado')}</td><td>${v.shiftActive ? '<span class="badge">Activo</span>' : v.shiftId ? '<span class="badge bad">Finalizado</span>' : 'Sin turno'}</td><td>${escape(date(v.startTimestamp))}</td><td>${escape(date(v.endTimestamp))}</td><td>${escape(v.approvedAccesses)}</td><td>${escape(v.rejectedAccesses)}</td><td>${escape(v.totalAccesses)}</td></tr>`).join('') || '<tr><td colspan="8" class="empty">No hay guardias registrados.</td></tr>';
}
function guardStats(counts) {
  return stat('Guardias registrados', counts?.total ?? 'No disponible')
    + stat('Guardias activos', counts?.active ?? 'No disponible')
    + stat('Guardias inactivos', counts?.inactive ?? 'No disponible');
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
function scanRejectionMessage(reason) {
  switch (reason) {
    case 'qr expired': return 'El QR venció. Pide que te muestren la credencial actualizada.';
    case 'qr already used': return 'Este QR ya se utilizó. Revisa el último ingreso antes de volver a escanear.';
    case 'GUARD_NOT_ON_SHIFT': return 'Inicia tu turno para validar ingresos.';
    case 'cooldown active':
    case 'COOLDOWN_ACTIVE': return 'Hay un ingreso reciente. Revisa el último registro.';
    case 'ambiguous registry': return 'Hay varios perfiles para este RUT. Solicita la revisión del padrón a administración.';
    case 'registry changed': return 'El padrón cambió durante el registro. Revisa el RUT y vuelve a intentarlo.';
    case 'user disabled': return 'La credencial está desactivada. Deriva la consulta a administración.';
    case 'guard disabled': return 'Tu cuenta de guardia está desactivada. Contacta a administración.';
    case 'user not found': return 'La persona no tiene una credencial registrada.';
    case 'invalid qr format': return 'La cámara leyó un contenido incompleto. Mantén el QR estable y vuelve a intentar.';
    case 'invalid qr signature': return 'La lectura no coincide con la firma del QR. Verifica enfoque, brillo y distancia.';
    case 'invalid qr payload': return 'La cámara obtuvo un QR incompleto. Acerca o aleja lentamente la credencial.';
    case 'token expired': return 'El QR expiró. Solicita o muestra el código vigente nuevamente.';
    case 'invalid qr lifetime': return 'La vigencia del QR no coincide con la del servidor. Solicita una credencial actualizada.';
    case 'static qr disabled': return 'Presenta el QR vigente del portal.';
    default: return 'Consulta el motivo en el historial de portería.';
  }
}

async function validate(value) {
  if (busy || !user) return;
  if (!navigator.onLine) { $('scan-result').removeAttribute('data-ok'); $('scan-result').textContent = 'Sin conexión. No se ha enviado la validación.'; return; }
  busy = true; $('validate-button').disabled = true;
  const version = viewVersion;
  $('scan-result').textContent = 'Validando…'; $('scan-result').removeAttribute('data-ok');
  try {
    let token = value.trim();
    if (/^https?:\/\//.test(token)) { const url = new URL(token); token = url.searchParams.get('token') || url.searchParams.get('qr') || token; }
    if (!token || token.length > 4096) {
      $('scan-result').textContent = 'Lectura incompleta o demasiado larga. Presenta el QR del portal.';
      return;
    }
    const result = await api('/validate', { qr: token, type: 'entry' });
    if (version !== viewVersion) return;
    if (result?.ok !== true || result.accessType !== 'entry') throw new Error('Respuesta de validación incompleta.');
    $('scan-result').dataset.ok = 'true'; $('scan-result').textContent = `Entrada autorizada: ${result.name || result.studentUid}`;
    $('qr-value').value = '';
  } catch (error) {
    if (version !== viewVersion) return;
    const notice = $('scan-result');
    if (error.reason === 'ACCESS_PUBLICATION_PENDING') {
      notice.textContent = 'Ingreso registrado. La auditoría está pendiente. Evita repetir el escaneo.';
    } else if (error.reason === 'GUARD_OPERATION_BUSY') {
      notice.textContent = 'Guardia ocupado. El ingreso no se registró.';
    } else if ([400, 403, 404, 409].includes(error.status)) {
      notice.dataset.ok = 'false';
      notice.textContent = 'Ingreso rechazado. ' + scanRejectionMessage(error.reason || error.message);
    } else {
      notice.textContent = 'Sin confirmación del servidor. Revisa el historial antes de repetir el escaneo.';
    }
  }
  finally {
    busy = false;
    $('validate-button').disabled = false;
    scanPauseUntil = performance.now() + 1500;
  }
}
$('login-form').addEventListener('submit', async event => {
  event.preventDefault(); $('login-button').disabled = true; $('login-error').textContent = '';
  try { const data = await api('/portal/login', { email: $('email').value.trim(), password: $('password').value }); $('password').value = ''; await enter(data.user); }
  catch (error) { $('login-error').textContent = error.message; }
  finally { $('login-button').disabled = false; }
});
const resetDialog = $('reset-dialog');
let resetRequest = 0;
$('reset-password').onclick = () => {
  $('reset-email').value = $('email').value.trim();
  $('reset-email').readOnly = false;
  $('reset-status').textContent = '';
  $('reset-send').disabled = false;
  resetDialog.showModal();
  $('reset-email').focus();
};
$('reset-close').onclick = () => resetDialog.close();
resetDialog.addEventListener('close', () => {
  resetRequest++;
  $('reset-form').reset();
  $('reset-status').textContent = '';
});
$('reset-form').onsubmit = async event => {
  event.preventDefault();
  const send = $('reset-send'), input = $('reset-email'), feedback = $('reset-status');
  if (send.disabled) return;
  const request = ++resetRequest;
  const email = input.value.trim();
  input.readOnly = send.disabled = true;
  feedback.textContent = 'Procesando solicitud…';
  try {
    const result = await api('/portal/password-reset', { email });
    if (request !== resetRequest || !resetDialog.open) return;
    feedback.textContent = result.message;
    $('email').value = email;
    $('password').value = '';
    $('login-error').textContent = '';
    $('reset-close').focus();
  } catch (error) {
    if (request !== resetRequest || !resetDialog.open) return;
    feedback.textContent = error.message;
    input.readOnly = send.disabled = false;
    input.focus();
  }
};
$('show-password').onchange = () => { $('password').type = $('show-password').checked ? 'text' : 'password'; };
$('logout').onclick = async () => {
  $('logout').disabled = true;
  try {
    await api('/portal/logout', {});
    for (const key of ['idToken','admin_user','admin_uid','guard_auth_token','guard_auth_guardid']) { localStorage.removeItem(key); sessionStorage.removeItem(key); }
    await showLogin(); location.hash = '';
  } catch (error) { $('status').textContent = error.message; }
  finally { $('logout').disabled = false; }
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
$('download-csv').onclick = async () => {
  try {
    const { historyCsv } = await import('/js/report.mjs');
    if (!user || $('download-csv').disabled) return;
    const url = URL.createObjectURL(new Blob([historyCsv(filteredHistory)], { type: 'text/csv;charset=utf-8' }));
    const link = document.createElement('a');
    link.href = url; link.download = `historial-pagina-${historyPage + 1}.csv`; link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  } catch { $('status').textContent = 'No se pudo exportar el historial.'; }
};
$('download-pdf').onclick = async () => {
  const operator = user, version = historyRequest;
  try {
    const response = await fetch(`/portal/history.pdf?${historyQuery}`, { credentials: 'same-origin', headers: portalHeaders(), cache: 'no-store' });
    if (!response.ok) throw new Error('No se pudo exportar el PDF.');
    const documentBlob = await response.blob();
    if (operator !== user || version !== historyRequest) return;
    const url = URL.createObjectURL(documentBlob);
    const link = document.createElement('a'); link.href = url; link.download = 'historial-accesos.pdf'; link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  } catch (error) { $('status').textContent = error.message; }
};
$('history-reset').onclick = () => {
  clearTimeout(historyTimer); clearHistoryFilters(); loadHistory(true);
};
for (const id of historyFields) $(id).oninput = () => {
  if (id === 'history-registry' && $('history-registry').value !== 'all') $('history-mode').value = 'manual';
  const qrOnly = $('history-mode').value === 'qr';
  if (qrOnly) $('history-registry').value = 'all';
  $('history-registry').disabled = qrOnly;
  clearTimeout(historyTimer); historyRequest++;
  for (const control of ['history-prev', 'history-next', 'download-csv', 'download-pdf']) $(control).disabled = true;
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
      email: $('user-email').value.trim(), password: $('user-password').value,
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
$('start-camera').onclick = async () => {
  if (cameraStarting || scanning || user?.role !== 'guard') return;
  if (!window.isSecureContext) { $('scan-result').textContent = 'La cámara requiere una conexión HTTPS segura.'; return; }
  if (!navigator.mediaDevices?.getUserMedia) { $('scan-result').textContent = 'Este navegador no permite acceder a la cámara. Puedes utilizar el campo de código QR.'; return; }
  cameraStarting = true;
  const generation = ++cameraGeneration;
  $('start-camera').disabled = true; $('scan-result').textContent = '';
  const version = viewVersion;
  try {
    if (!window.Html5Qrcode) throw new Error('El lector QR no pudo cargarse. Actualiza la página.');
    scanner ||= new Html5Qrcode('reader', { formatsToSupport: [Html5QrcodeSupportedFormats.QR_CODE] });
    let lastCode = '', lastSeen = -Infinity, candidateCode = '', candidateCount = 0, candidateAt = -Infinity;
    function onDecoded(value) {
      if (!scanning || generation !== cameraGeneration || document.hidden) return;
      const now = performance.now();
      // A QR held in front of the lens is one presentation, even after the
      // feedback pause. Re-arm when it leaves the frame or a new one is read.
      if (value === lastCode && now - lastSeen < 1000) {
        lastSeen = now;
        candidateCount = 0;
        return;
      }
      if (now < scanPauseUntil || busy) return;
      if (value !== candidateCode || now - candidateAt > 900) {
        candidateCode = value;
        candidateCount = 1;
        candidateAt = now;
        return;
      }
      candidateCount++;
      candidateAt = now;
      if (candidateCount < 2) return;
      candidateCount = 0;
      lastCode = value;
      lastSeen = now;
      void validate(value);
    }
    const mobileCamera = /Android|iPhone|iPad|iPod/i.test(navigator.userAgent);
    const cameraConfig = mobileCamera
      ? { facingMode: { ideal: 'environment' }, width: { ideal: 1280 }, height: { ideal: 720 }, focusMode: { ideal: 'continuous' } }
      : { width: { ideal: 1920 }, height: { ideal: 1080 } };
    await scanner.start(
      mobileCamera ? { facingMode: { ideal: 'environment' } } : { facingMode: { ideal: 'user' } },
      {
        fps: 20,
        aspectRatio: 1.777,
        disableFlip: true,
        videoConstraints: cameraConfig,
        qrbox: (width, height) => {
          const side = Math.max(140, Math.min(380, Math.floor(Math.min(width, height) * 0.82)));
          return { width: side, height: side };
        }
      },
      onDecoded
    );
    scanning = true; $('stop-camera').disabled = false;
    const video = $('reader').querySelector('video');
    if (video) { video.setAttribute('playsinline', ''); video.muted = true; }
    if (version !== viewVersion || !user || document.hidden || generation !== cameraGeneration) await stopCamera();
  } catch (error) {
    if (version === viewVersion && generation === cameraGeneration) {
      const detail = String(error?.name || error || '');
      $('scan-result').textContent = /NotAllowed|PermissionDenied/.test(detail) ? 'Permiso de cámara denegado. Revisa los permisos del navegador.' : /NotFound|DevicesNotFound/.test(detail) ? 'No se encontró una cámara disponible.' : /NotReadable|TrackStart/.test(detail) ? 'La cámara está ocupada o no se puede iniciar. Cierra otras aplicaciones que la utilicen.' : 'No se pudo abrir la cámara. Puedes utilizar el campo de código QR.';
    }
  } finally { cameraStarting = false; $('start-camera').disabled = scanning; }
};
function updateConnection() {
  syncExceptionButton();
  $('connection-status').hidden = navigator.onLine;
  $('connection-status').textContent = navigator.onLine ? '' : 'Sin conexión. No se pueden confirmar accesos ni cambios.';
}
function connectionChanged() {
  updateConnection();
  if (user?.role === 'member' && !document.hidden && !$('qr-view').hidden) navigate();
}
window.addEventListener('offline', connectionChanged);
window.addEventListener('online', connectionChanged);
updateConnection();
document.addEventListener('visibilitychange', () => {
  if (document.hidden) { if (user && !$('qr-view').hidden) viewVersion++; stopCamera(); clearInterval(qrTimer); $('my-qr').hidden = true; clearAdminQr(); $('admin-qr-dialog').close(); }
  else if (user && !$('qr-view').hidden) navigate();
});
window.addEventListener('hashchange', navigate);
window.addEventListener('pagehide', () => { stopCamera(); clearInterval(qrTimer); });
window.addEventListener('pageshow', event => { if (event.persisted) location.reload(); });
api('/portal/me').then(data => enter(data.user)).catch(async error => { await showLogin(); if (!error.message.includes('Inicia sesion')) $('login-error').textContent = error.message; });
