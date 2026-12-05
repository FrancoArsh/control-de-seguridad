# Portal de Control de Seguridad

La entrada `/` presenta el portal con correo y contraseña. La sesión se guarda en una cookie `HttpOnly`, `Secure` en producción y `SameSite=Strict`. El navegador no recibe el token de sesión ni las credenciales administrativas.

## Configuración de Firebase Authentication

1. Activar el proveedor **Correo electrónico/contraseña** en Firebase Authentication.
2. Configurar `FIREBASE_WEB_API_KEY` con la API key web del proyecto correspondiente al entorno.
3. Crear cada cuenta en Firebase Authentication.
4. Vincular el UID de la cuenta con el registro operativo:

```json
{
  "portalProfiles": {
    "uid-de-administrador": { "role": "admin", "id": "uid-de-administrador", "active": true },
    "uid-de-guardia": { "role": "guard", "id": "guard-001", "active": true },
    "uid-de-estudiante": { "role": "member", "id": "stu-001", "active": true }
  }
}
```

- `admin` busca el perfil en `admins/{id}` y exige `role: "admin"`.
- `guard` busca el perfil en `guards/{id}`.
- `member` busca el perfil en `students/{id}`.

## Operacion de cuentas

- `POST /portal/password-reset` solicita el correo de recuperacion y siempre responde de forma generica para no revelar si una cuenta existe.
- `GET /portal/users` permite al administrador consultar perfiles sin exponer hashes, PIN ni tokens estaticos.
- `POST /portal/users` crea una cuenta Firebase y su perfil operativo; exige una contrasena inicial de al menos 12 caracteres.
- `PATCH /portal/users/{uid}` activa o desactiva la cuenta en Firebase y en el perfil operativo.
- Las sesiones se almacenan como hashes de cookies en `portalSessions`, expiran a las seis horas y se limpian periodicamente.

## Vistas implementadas

- Inicio: resumen según rol.
- Escanear QR: disponible solo para guardias con turno activo.
- Historial: administradores ven todos los eventos; guardias solo ven sus propias validaciones.
- Mi código QR: disponible para miembros.
- Usuarios: disponible para administradores; permite alta, consulta, activación, desactivación y QR de estudiantes.
- Reportes: exportación de la página visible del historial en CSV y, para administradores, también en PDF.

La validación `POST /validate` requiere una sesión administrativa o una sesión de guardia con turno activo. El portal es la única entrada operativa y concentra autenticación, autorización y sesión. Las rutas antiguas basadas en JWT, PIN y `localStorage` solo permanecen en el entorno de pruebas para conservar cobertura de regresión y se rechazan fuera de `NODE_ENV=test`.

El alcance operativo registra únicamente entradas. Las solicitudes con `type: "exit"` se rechazan con el motivo `entry only` y no modifican presencia, historial ni asistencia. Los textos históricos que mencionen salidas corresponden a pruebas o registros anteriores y no representan una capacidad activa del prototipo.

## Riesgos de dependencias

`npm audit --omit=dev` no identifica vulnerabilidades después de aplicar los overrides controlados de `glob`, `minimatch`, `rimraf` y `websocket-driver`. Cada actualización debe conservar la repetición de la compilación y de la suite completa antes de un despliegue productivo.
