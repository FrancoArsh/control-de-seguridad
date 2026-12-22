# OBJ-01: reglas de Firebase Realtime Database

## Diseño y alcance

El navegador usa la API del portal, no Realtime Database directamente. El backend valida identidad, rol y operaciones con Firebase Admin. Firebase Authentication sigue siendo independiente de estas reglas de base de datos. La versión local deniega lecturas y escrituras en la raíz, sin concesiones secundarias. La revisión no cambia las cuentas ni los roles de Auth, ni los datos históricos. La regla heredada de `admins/$uid` se retira al publicar las reglas, no al editar archivos locales.

## Índices

| Índice | Uso comprobado en código |
| --- | --- |
| `students/rut`, `guards/rut`, `admins/rut` | Consulta de padrón y unicidad de RUT |
| `accessHistory/timestamp` | Historial, reportes e indicadores |
| `accessHistory/id` | Identificación en la eliminación autorizada de visitas |
| `accessState/_pendingAccess/status` | Recuperación de publicaciones pendientes |
| `accessState/_pendingAccess/event/id` | Localizar eventos pendientes de una visita |
| `staffAccessState/{guard,admin}/_pendingAccess/status` | Recuperación de accesos pendientes de personal |
| `guardShifts/guardId`, `guardShifts/startTimestamp` | Turno activo y reporte de guardias |
| `guardAuthorizations/guardId` | Consultas de autorizaciones por guardia |
| `adminAuditLog/timestamp`, `adminAuditLog/entityId` | Historial de auditoría y eliminación autorizada |
| `portalSessions/expiresAt`, `dynamicQrNonces/expiresAt` | Limpieza de sesiones y códigos vencidos |
| `accessTokens/token` | Compatibilidad de pruebas del código estático deshabilitado en producción |

Se conservan los índices secundarios históricos publicados aunque algunos no tengan un consumidor actual en el backend. Las búsquedas por clave exacta y `orderByKey` no necesitan `.indexOn`. El fallback de `tokens/token` es solo de las pruebas de QR estático; no se añade a producción en OBJ-01.

## Verificación previa a publicar

- Ejecutar la suite de integración en Auth/RTDB Emulator. Las pruebas de permisos usan tokens de Firebase Auth Emulator en el cliente REST; el acceso privilegiado se usa solo para montar los fixtures y verificar el funcionamiento de las consultas. Hay un control positivo que comprueba que el emulador sí reconoce el token.
- Para ensayar la reversión, definir `OBJ01_ROLLBACK_FIXTURE` con el respaldo privado descargado y ejecutar la suite. La prueba instala y vuelve a leer el respaldo exacto en un namespace aislado. No ensaya escrituras sobre Firebase principal.
- Ejecutar la vista previa del despliegue desde `backend`:

  ```powershell
  node scripts/deploy-primary-rules.mjs --project=control-de-seguridad-b4fa7
  ```

  Registrar las huellas `currentSha` y `proposedSha` de esa vista previa en la autorización. Si cambian las reglas publicadas o el archivo de propuesta, volver a revisar.

## Publicación y reversión

Solo tras autorización vigente, ejecutar el mismo comando con `--mode=apply --from-sha=<huella-remota-revisada> --approved-sha=<huella-aprobada>`. El script coteja la URL exacta, el proyecto de la credencial, la ausencia de emuladores y la política de denegación. Preserva el respaldo privado y vuelve a leer las reglas justo antes y después de publicar. Coordinar una ventana sin cambios concurrentes de reglas en otras herramientas. Confirmar de nuevo con `--mode=verify`.

Si se autoriza revertir, se usa `--mode=rollback --backup=<nombre-privado> --from-sha=<huella-vigente> --approved-sha=<huella-del-respaldo>`. La reversión restaura también los permisos heredados del respaldo; no usarla automáticamente. Ni publicación ni reversión modifican perfiles ni requieren desplegar en Render.
