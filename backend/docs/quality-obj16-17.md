# OBJ-16 y OBJ-17: inventario y protocolo de verificación

Pruebas de la versión local de Control de Seguridad. No publica, no cambia Git, no usa Firebase principal ni visita Render. Contraseñas, usuarios, turnos, eventos y RUT son fixtures. El emulador no acredita el desempeño bajo TLS, proxy, red o cámara física.

## OBJ-16: responsabilidades y regresiones

| Responsabilidad | Separación incremental | Invariantes |
|---|---|---|
| Entorno y acceso base | backend/src/environment.ts; composición en server.ts | Configuración de prueba no apunta a un proyecto real. |
| Autenticación y perfiles | portal-auth.ts, portal-roles.ts, admin-mfa.ts, auth-rate.ts, identity-directory.ts, registry.ts | No inferir rol por dominio; no abrir sesión completa antes de MFA inscrito; altas de personal conservan vínculo. |
| Credenciales, decisión de ingreso | access-transaction.ts, módulos QR y composición en server.ts | Firma estándar, 60 segundos, unicidad y no repetir autorización. |
| Auditoría y excepciones | security-audit.ts, manual-access.ts, history.ts | No duplicar ni perder confirmación; no registrar contraseñas, códigos o QR. |
| Operación | shifts.ts, guard-operation.ts y scripts | No terminar turnos de terceros ni quitar locks activos. |
| Reportes y monitor | guard-report.ts, guard-summary.ts, monitoring.ts | Separar vistas, mantener los datos de diagnóstico minimizados. |
| UI | portal.js orquesta navegación y formularios; portal-auth.mjs aísla el transporte autenticado; portal-format.mjs concentra normalización/formatos de UI; report.mjs transforma CSV; camera-scan.mjs contiene cola y capacidades. | Mantener IDs, estados, comportamiento por rol y accesibilidad. |

No mover todos los controladores en un solo cambio: conservar arranque/fixtures, extraer una función con una interfaz pequeña, ejecutar node --check, probar la regresión correspondiente y correr la suite completa después de la última edición. server.ts y portal.js todavía concentran parte de la composición; la separación restante de rutas, credenciales, navegación y reportes no se declara terminada por este inventario. Preferir tipos estrechos en límites de request/estado y validadores existentes. Evaluar ESLint incrementalmente en archivos nuevos tras fijar el nivel de ruido; no aplicar autofix masivo antes de liberar.

El frontend propio no instala paquetes en el navegador. Se cotejó la copia vendorizada con el paquete oficial html5-qrcode@2.3.8 de npm, SHA-256 660b12437b1d747e3e68b8be0685c08cb728140110ad213f167b14b66f8b1d8e; licencia Apache-2.0 ([paquete oficial](https://www.npmjs.com/package/html5-qrcode/v/2.3.8)). Playwright es sólo de pruebas. Los nuevos módulos públicos deben tener rutas exactas en .dockerignore: el Dockerfile ya copia el directorio frontend. El análisis de npm no cubre bibliotecas vendorizadas: revisar separadamente su procedencia, licencia y avisos. No efectuar una actualización masiva de paquetes o formatos de manera simultánea.

## OBJ-17: mapa de cobertura

| Categoría | Evidencia automatizada | Queda fuera |
|---|---|---|
| Build y tipos | npm run build; npm test | Aprobación institucional. |
| Identidad/recuperación | integration, admin-mfa-emulator y matriz por rol | Buzón real y recuperación de personal. |
| Autorización/Firebase | database-rules-emulator y matriz por rol | Reglas efectivamente desplegadas. |
| QR y exclusión mutua | integration, manual-access-emulator y pruebas específicas de ciclo de vida | Cámara física y capturas de QR vigente antes del primer uso. |
| Excepciones y autovalidación | integration, manual-access-emulator y guard-operation-emulator | Evidencia presencial documentada. |
| Respaldo/recuperación | operations, recovery, drill:backup y pruebas de locks | RTO y RPO de producción. |
| CSV/PDF | Prueba unitaria del exportador y matriz aislada HTTP | Red e impresora real. |
| Navegadores | history-browser.mjs, 3 motores × 5 tamaños, con cámara simulada | Android/iPhone físicos con permisos, zoom, foco y energía. |
| Carga y tiempos | RUN_PEAK_TEST=1: 396 movimientos a 60×, dos guardias y un administrador | No acredita una hora de tráfico real ni la métrica de cámara. |
| Dependencias/publicación | npm audit y release-preflight local | Avisos nuevos y revisión manual de los archivos que se publicarían. |

### Repetición local

Desde backend, preparar el Playwright compatible en una carpeta de herramientas privada, sin agregar dependencias a la aplicación:

~~~powershell
$qa = Join-Path $env:LOCALAPPDATA 'ControlSeguridad\QA\toolchain'
npm.cmd install "--prefix=$qa" playwright@1.62.1 --ignore-scripts --no-audit --no-fund
$env:PLAYWRIGHT_MODULES = $qa
node scripts/quality-gate-obj17.mjs
~~~

Reservar los puertos de emulador para la corrida consolidada. test/obj17-role-matrix.test.mjs usa HTTP aislado en 3198 y exige proyecto demo con Auth/RTDB en 127.0.0.1. El runner guarda únicamente conteos, orden de fallos, huellas, duración, métricas numéricas, omisiones y clasificación bajo LocalAppData fuera de Git. Nunca escribe dumps, tokens, correos de fixture ni trazas crudas. Screenshots opcionales sólo con fixture, configurando un destino privado por QA_SCREENSHOT_DIR al ejecutar el script de navegador por separado.

npm audit consulta avisos a npm. --no-network-audit, --no-browser y --no-load son omisiones explícitas y no pasan el gate de publicación. Revisar hallazgos de release-preflight y excluir archivos ajenos al conjunto aprobado; el escáner no prueba ausencia absoluta de secretos. Repetir sobre la huella definitiva cuando cambien fuentes o pruebas.

**Entorno de la demostración de diciembre de 2026:** se utiliza Node.js 22.19.0. Las pruebas locales del emulador se ejecutan con Firebase CLI 14.25.0 y Java 8 (1.8.0_401). La CLI advierte que versiones futuras requieren Java 21: conservar la versión de CLI comprobada para la evaluación y planificar la actualización del JDK por separado. El servidor web de Node no depende de Java. No cambiar la instalación del equipo el día de la evaluación.

El MFA administrativo se muestra como una capacidad ensayada en emulador, no como una característica activada en el Firebase principal. Su habilitación requiere enrolamiento, recuperación y una aprobación específica. Para la presentación no se cambian cuentas reales ni el modo MFA.
