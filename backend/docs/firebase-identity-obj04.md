# OBJ-04: identificación y padrón

- El RUT canónico se guarda sin puntos, con guion y K mayúscula si corresponde. Se valida el dígito por módulo 11. Un RUT válido o una coincidencia del padrón no acreditan identidad oficial.
- El alta exige RUT, nombre, correo, rol y credenciales. Las altas y ediciones administrativas comparten bloqueo de directorio en RTDB. Se detectan duplicados incluso en fichas desactivadas y con formato anterior. Los clientes directos no escriben el padrón; los scripts de mantenimiento tampoco deben saltarse el bloqueo.
- El directorio administrativo distingue ausencia de Auth, vínculo incompleto, discrepancias de correo, RUT inválido/duplicado y datos de perfil pendientes. Conserva puntos y sufijo + de los correos. La prueba de recuperación se hace en el emulador; el indicador de recuperabilidad real verifica cuenta activa, vínculo, proveedor por contraseña y dominio no reservado, no entrega de correo.
- Los administradores pueden ver el RUT en su directorio y en el historial autorizado. Los guardias no reciben ni pueden buscar el RUT almacenado en el historial; el RUT ingresado para una excepción sí se valida. CSV y PDF no exportan el RUT. La excepción distingue estudiante, docente, guardia y administrador; el padrón ambiguo se rechaza.
- Los datos de demostración no acreditan personas reales. Conservar sus alias de correo controlados ya aprobados y la marca de demostración. Si se corrige un ejemplo, usar un identificador sintético exclusivo, documentado como demostración. No reutilizar un identificador de una persona real como dato ficticio.

## Inventario e importación privada

Desde backend, después de compilar:

1. Ejecutar: node scripts/identity-import.mjs --project=control-de-seguridad-b4fa7
2. En la carpeta privada Windows del inventario, preparar un arreglo JSON en un archivo OBJ-04-*.json. Cada fila indica collection (students/guards/admins), id y source. Agregar sólo los campos rut, name, email o memberType que esté autorizado cambiar. memberType admite Estudiante o Docente y no concede privilegios.
3. source=registro_existente sólo permite cambios equivalentes ya acreditados, como formato de RUT o correo confirmado por Auth. Sin campos se proponen normalizaciones mecánicas. source=fuente_autorizada y source=demostracion exigen reference (folio interno sin datos sensibles); el operador debe verificar la fuente. La marca de demostración no se asigna por importación.
4. Previsualizar con --file=OBJ-04-entrada.json y revisar el informe privado, incluidos los errores por fila y la huella. No adjuntar al chat ni subir al repositorio. Parar si faltan datos confiables; no fusionar perfiles por nombre ni reconstruir enlaces de Auth en este objetivo.
5. Sólo con autorización sobre la vista previa, utilizar el mismo comando, --apply con la huella, --actor con el UID del administrador autorizado y --approval con la referencia de esa autorización. Se recalcula la propuesta bajo bloqueo, se guarda respaldo, se escribe en una actualización atómica de RTDB y se verifica. No se cambia Firebase Auth ni se mandan correos. Si Auth no confirma el correo solicitado, no se escribe. Para revertir, revisar el respaldo privado y preparar una nueva operación auditada; no restaurar una copia global.
6. Para una única ficha activa sin RUT, el titular puede ingresar su dato de fuente autorizada directamente en Usuarios → Editar del original local. No enviar el RUT por chat. Las fichas desactivadas requieren revisión, no reactivación ni datos inferidos.

No se publica en Render desde este procedimiento.
