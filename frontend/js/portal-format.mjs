export function profileLabel(row) {
  if (row.role === 'admin') return 'Administrador';
  if (row.role === 'guard') return 'Guardia';
  const kind = String(row.tipoUsuario || '').trim();
  if (/^(teacher|profesor|docente)$/i.test(kind)) return 'Docente';
  return !kind || /^(member|student|estudiante)$/i.test(kind) ? 'Estudiante' : kind;
}
export function displayRut(value) {
  if (!value) return 'Sin RUT registrado';
  const canonical = String(value).replace(/[.\s-]/g, '').toUpperCase();
  return canonical.slice(0, -1).replace(/\B(?=(\d{3})+(?!\d))/g, '.') + '-' + canonical.slice(-1);
}

export function movementLabel(row) {
  if (row.accessType === 'exit') return 'Salida';
  if (row.accessType !== 'entry') return 'Sin movimiento';
  if (row.validationMode === 'manual') return 'Entrada manual (excepción)';
  return ['dynamic', 'static'].includes(row.validationMode) ? 'Entrada por QR' : 'Entrada';
}

export function scanRejectionMessage(reason) {
  switch (reason) {
    case 'qr expired': return 'El QR venció. Pide que te muestren la credencial actualizada.';
    case 'QR_REVOKED': return 'El QR fue revocado. Solicita una credencial nueva.';
    case 'qr already used': return 'Este QR ya se utilizó. Revisa el último ingreso antes de volver a escanear.';
    case 'GUARD_NOT_ON_SHIFT': return 'Inicia tu turno para validar ingresos.';
    case 'SELF_VALIDATION': return 'Otro guardia en turno debe autorizar tu ingreso.';
    case 'GUARD_IDENTITY_REVIEW': return 'Pide a otro guardia en turno que gestione el ingreso y contacta a supervisión para revisar tu perfil.';
    case 'cooldown active':
    case 'COOLDOWN_ACTIVE': return 'Hay un ingreso reciente. Revisa el último registro.';
    case 'ambiguous registry': return 'Hay varios perfiles para este RUT. Solicita la revisión del padrón a administración.';
    case 'access state conflict': return 'No se autorizó el ingreso. Revisa el historial antes de volver a intentarlo.';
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
