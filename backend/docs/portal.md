# Portal de Control de Seguridad

La entrada `/` presenta el portal con correo y contraseña. Cada pestaña del portal identifica su sesión mediante `X-Portal-Tab`. La cookie usa `HttpOnly` y `SameSite=Strict`. En staging y producción se exige además `Secure` y se necesita HTTPS. El JavaScript del portal no puede leer el valor de la cookie.

## Una sesion activa por cuenta

El ultimo inicio de sesion correcto reemplaza al anterior, incluso si se hace en otra pestana. Las cuentas diferentes conservan sesiones independientes. Firebase Realtime Database guarda un identificador activo por UID y el servidor lo comprueba al recibir cada solicitud autenticada. Un intento con contrasena incorrecta no reemplaza la sesion activa.

El dispositivo anterior pierde acceso en la siguiente solicitud. Si deja el portal visible sin interactuar, la comprobacion automatica se ejecuta cada 30 segundos. Si estaba en segundo plano o sin conexion, se comprueba al volver o al reconectar. Al desplegar esta version, las sesiones previas sin identificador activo deberan iniciar sesion nuevamente. Esta medida evita el uso simultaneo; no impide compartir la contrasena o volver a iniciar sesion con ella.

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

## Operación de cuentas

- Administración puede listar y crear perfiles desde `/portal/users`. La contraseña inicial requiere al menos 12 caracteres. El RUT es obligatorio al registrar o editar un perfil. Se valida el dígito verificador y se controla la duplicidad entre perfiles. Los registros anteriores sin RUT siguen disponibles y se pueden localizar con el filtro «Sin RUT registrado».
- El rol `member` agrupa estudiantes y docentes. El tipo de persona que figura en el historial es independiente de los permisos de la cuenta.
- `PATCH /portal/users/{role}/{id}/profile` permite corregir nombre, RUT, sede y tipo. `PATCH /portal/users/{uid}` activa o desactiva el acceso. Al desactivar desde el portal se cambia la versión de sesión, de modo que las cookies anteriores siguen inválidas al reactivar.
- Las sesiones duran hasta seis horas. El servidor conserva un resumen criptográfico de cada cookie y revisa la cuenta, el rol y el perfil. La recuperación en `/portal/password-reset` se realiza por correo mediante Firebase Authentication. La respuesta es genérica para cuentas inexistentes o deshabilitadas. El portal limita por dirección IP y por correo (contadores en memoria) e informa los límites locales y las caídas del servicio sin revelar rechazos de Firebase ligados al destinatario. Se mantiene el enlace de un solo uso administrado por Firebase. Tras cambiar la contraseña se revisa la vigencia de las sesiones anteriores en la siguiente petición. El PIN quedó retirado del portal.
- El filtro «Cuentas de demostración» se aplica inicialmente al administrador marcado para la demostración. Es un filtro visual. El administrador conserva sus permisos y puede consultar otros registros. No compartir la cuenta ni exhibir información de terceros.
- Las rutas de escritura antiguas responden 410. Para editar perfiles se utiliza el portal. Los enlaces HTML anteriores redirigen a `/portal.html`.
- La configuración de la nube se describe en [Despliegue en Render](defensa-render.md).

## Permisos del portal

| Perfil | Operaciones |
|---|---|
| Estudiante o docente | Consultar la credencial personal y renovarla automáticamente. Sin acceso al historial. |
| Guardia | Abrir y cerrar turno, registrar entradas por QR o excepción durante el turno y consultar y exportar sus propias validaciones. |
| Administrador | Gestionar cuentas, consultar credenciales activas, revisar turnos y consultar y exportar el historial general. La validación en portería requiere perfil de guardia. |

## Ingresos y excepciones

`POST /validate` valida el QR en el servidor. `POST /portal/guard/exception` recibe nombre, RUT y motivo desde el formulario. Ambos requieren un guardia activo y en turno. El sistema registra entradas y rechaza solicitudes de salida. El historial conserva los movimientos antiguos. Los ingresos por sí solos no permiten calcular el aforo.

La excepción comprueba el dígito verificador y consulta los índices de `rut` en `students`, `guards` y `admins`. Se admiten variantes históricas con puntos, con o sin guion y con K mayúscula o minúscula. La coincidencia indica que el RUT figura en el padrón de la aplicación en ese momento. El guardia sigue siendo responsable de comprobar la identidad. Un perfil sin RUT puede aparecer como «Sin coincidencia en el padrón».

| Situación | Resultado |
|---|---|
| Un perfil activo con credencial | Se muestra el tipo del titular y se comparte la espera de 15 segundos con su QR en ambos sentidos. |
| Se encuentra también otro rol activo | Se muestran los tipos encontrados. Los permisos de las cuentas se conservan. |
| Visita sin coincidencia | Se guarda el nombre informado, el RUT, el motivo y quién autorizó. La espera se aplica al RUT. |
| Solo existen perfiles deshabilitados | Se rechaza la excepción. |
| Más de una credencial activa o consulta que alcanza el límite de tres perfiles por formato y colección | Se bloquea la excepción y se solicita revisión del padrón. |
| Falla la consulta del padrón | El portal informa que no se pudo confirmar el ingreso. Se debe revisar el historial antes de repetir. |

Cuando hay una credencial activa única, ambos métodos usan la misma transacción de la persona, en `accessState/{id}` o `staffAccessState/{rol}/{id}`. Ver [modelo OBJ-06](access-dedup-obj06.md). `lastManualTimestamp` controla la espera sin atribuir el uso del QR al titular. Una lectura bloqueada por la espera no consume el código. El identificador de la excepción y su asistencia siguen separados del identificador del titular. Cada persona diferente puede pasar de inmediato. El lector automático mantiene visible el resultado durante 1,5 segundos.

Si falla la publicación del evento, el servidor conserva `_pendingAccess`. La recuperación usa el mismo identificador del evento y comprueba que siga pendiente antes de retirarlo. Una eliminación autorizada de visitas con los escritores detenidos contempla también las excepciones aún en cola. Se preservan la cuenta, el control de reutilización QR y el estado de los demás usuarios.

## Historial y exportación

`GET /portal/history` ordena los eventos del más reciente al más antiguo, entrega hasta 100 filas por página y examina hasta 1.000 movimientos por solicitud. Con filtros muy específicos puede haber una página sin resultados y un cursor para continuar. Para consultar registros antiguos se puede acotar el período por fecha.

Los filtros incluyen nombre o RUT, sede, fecha, tipo de persona, resultado, método y coincidencia en el padrón. Las excepciones históricas sin clasificación se mantienen separadas en los indicadores de las últimas 24 horas. CSV y PDF exportan la página filtrada según el permiso del solicitante. No se incluye una columna de RUT. El texto libre y el identificador siguen siendo datos que requieren resguardo.

## Verificación local

Desde `backend`, con Node.js 22, dependencias instaladas, Firebase CLI y Java disponibles, se pueden ejecutar las siguientes comprobaciones.

| Comando | Cobertura |
|---|---|
| `npm test` | Compilación y pruebas unitarias. |
| `npm run emulator:test` | Integración con Auth y RTDB locales, concurrencia, historial, respaldo, restauración y eliminación. |
| `npm run emulator:qr` | Cinco cuentas sintéticas, uso único, renovación y espera entre ingresos. |
| `npm run emulator:portal` | Chromium contra la API y ambos emuladores, con capturas en `output/portal-rut`. |
| `node test/history-browser.mjs` | Chromium, Firefox y WebKit en cinco tamaños con respuestas HTTP y cámara simuladas. |
| `npm audit --omit=dev` | Revisión de avisos conocidos en las dependencias de ejecución. |

Las pruebas de navegador utilizan Playwright y sus motores instalados. Si se usa una instalación externa, `PLAYWRIGHT_MODULES` apunta al directorio de módulos y `PLAYWRIGHT_BROWSERS_PATH` al de navegadores. La prueba de carga se activa para una ejecución de `npm run emulator:test` con `RUN_PEAK_TEST=1`, `PEAK_SAMPLE_MOVEMENTS=396` y `PEAK_SPEEDUP=60`. Simula una hora en un minuto y mide la respuesta HTTP local. La comprobación de la lectura física requiere una cámara y medición desde la presentación del QR hasta la decisión visible.

La API en modo de prueba solo arranca con Auth y RTDB locales, proyecto y espacio de datos con prefijo `demo-`. Se limita a `127.0.0.1`. Los comandos de prueba crean datos desechables. Antes de desplegar se deben verificar los índices de `database.rules.json` en el ambiente de destino, incluidos `rut` y `_pendingAccess/event/id`, y confirmar la configuración HTTPS. La ejecución local no despliega reglas.

### Credencial en pantalla
- Estudiantes, profesores, guardias y administradores pueden presentar su QR personal. Solo un guardia en turno valida el acceso y no puede validar su propia credencial. La credencial de personal no habilita un turno ni cambia los permisos de la cuenta.
- El portal conserva la vigencia original de 60 segundos en la configuración predeterminada (`QR_TTL_MS`). El reloj del navegador no determina la vigencia: la valida el servidor.
- La pantalla muestra segundos, una barra y avisos de renovación. Retira la imagen al vencer y solicita otra sin intervención; se oculta sin conexión o al salir de la vista. Se conserva el consumo de un solo uso.
- Una captura puede utilizarse antes de que se consuma o venza el código. La aplicación web no puede impedir fotografías ni confirmar por sí sola quién sostiene el teléfono.
