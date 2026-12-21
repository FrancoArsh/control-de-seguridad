export function csvCell(value) {
  let text = String(value ?? '');
  if (/^[\s\u0000-\u001f]*[=+@-]/.test(text)) text = "'" + text;
  return '"' + text.replace(/"/g, '""') + '"';
}

export function historyCsv(rows) {
  const header = ['Fecha y hora (UTC)', 'Persona', 'Identificador', 'Sede', 'Tipo', 'Método', 'Movimiento', 'Resultado', 'Motivo', 'Validador'];
  const data = rows.map(row => [
    Number.isFinite(row.timestamp) && row.timestamp > 0 ? new Date(row.timestamp).toISOString() : '',
    row.name, row.id, row.sede, row.tipoUsuario, row.method || 'Sin registrar',
    row.accessType === 'entry' ? 'Entrada' : row.accessType === 'exit' ? 'Salida' : 'Sin movimiento',
    row.authorized ? 'Autorizado' : 'Rechazado', row.reason, row.validatedBy
  ]);
  return '\ufeff' + [header, ...data].map(row => row.map(csvCell).join(',')).join('\r\n');
}
