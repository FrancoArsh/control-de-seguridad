# OBJ-18 — Preparación de publicación

**Preparación local. No se ha publicado ni habilitado ningún cargo.** Puerta de avance: OBJ-17 aprobado, auditoría del candidato sin secretos, commit exacto revisado y autorización expresa del propietario para publicar ese SHA en la rama acordada. No se hizo commit, push, merge ni cambio de Render en esta preparación.

## Preflight y hallazgos

- Desde la raíz: `node backend/scripts/release-preflight.mjs --remote-read`. No modifica Git ni pregunta a Render; la opción de red lee únicamente referencias públicas de GitHub. El detector no imprime valores sensibles; es un filtro de revisión, no una certificación.
- Al inicio, HEAD local y rama remota `deploy/render-firebase` estaban en `3619282ac05c529c661c9ecea8be729171e36acd`. La rama local `main` estaba un commit detrás de despliegue y `origin/main` tres. Reconﬁrmar al cerrar OBJ-17. No es evidencia del commit actualmente servido por Render.
- El preflight marcó 20 imágenes QR ya versionadas bajo `backend/QRS/`. Verificar procedencia, vigencia y si son material sintético autorizado. No se decodificaron ni retiraron. Si hubiera un secreto histórico, evaluar rotación y saneamiento con autorización; quitarlo solo del árbol presente no lo elimina del historial.
- Revisar parametrización o exclusión del correo operativo literal en `backend/scripts/inventory-accounts-primary.mjs` y comprobar que el texto de correo de la prueba unitaria sea sintético. Excluir `collect-evidence.ps1` de este candidato por ser un cambio ajeno. No preparar archivos ignorados, credenciales, cuentas de servicio, .env, respaldos, exportaciones ni evidencia privada. No usar `git add -A`.
- Verificar sesión única, credenciales del personal y revocación, permisos y casos OBJ-17. Compilar con Node 22, verificar sintaxis frontend y auditoría de dependencias. El workflow de calidad local contempla push y PR de la rama de despliegue. Formar commits descriptivos por alcance sin descartar cambios locales. Pedir autorización para el SHA completo verificado; una revisión posterior no hereda automáticamente ese permiso.

## Despliegue posterior a autorización

1. Identificar el servicio existente **control-seguridad-arias**, repositorio, propietario y rama. No duplicarlo, reemplazar otro servicio ni cambiar de plan. El manifiesto local declara Free, Node 22.x, auto-deploy Off y `/health`. Verificar la configuración real en el panel, no inferirla del manifiesto.
2. La raíz esperada es la raíz del repositorio. Build según blueprint: `npm ci --prefix backend --include=dev && npm test --prefix backend && npm prune --prefix backend --omit=dev`. Inicio: `node backend/dist/server.js`. Usar los mecanismos privados del servicio para la cuenta de servicio, clave web y JWT/QR independientes. Comprobar coherencia entre Auth, RTDB y proyecto principal, origen HTTPS autorizado, cookies Secure/HttpOnly/SameSite y proxy autorizado. No incluir secretos en YAML, logs ni informe. Mantener 60 segundos para QR.
3. Tras autorización, publicar solo el SHA y la rama acordados. Confirmar con `git ls-remote --heads origin deploy/render-firebase` y CI del mismo SHA antes de seleccionar el commit en Manual Deploy. No hacer merge de main. Mantener auto-deploy Off.
4. Registrar URL HTTPS efectiva, rama, SHA aprobado y desplegado, log de compilación redactado, salud y readiness si existe. Un OK de liveness no acredita Firebase Authentication ni RTDB. Validación funcional posterior únicamente dentro del protocolo OBJ-19.
5. Reversión: identificar el último deploy funcional por SHA/ID antes de tocar el servicio. Si no confirma salud, identidad o permisos, parar y volver al deploy funcional autorizado. Volver a comprobar SHA, salud y seguridad. Una reversión de software no revierte datos ni reglas de Firebase; cualquier acción sobre éstos exige otro plan y autorización.

[Render Free](https://render.com/docs/free#spinning-down-on-idle) documenta la suspensión tras 15 minutos sin tráfico entrante. Registrar por separado caliente y frío; no programar pings para eludir la suspensión. Referencias: [deploy](https://render.com/docs/deploys), [health checks](https://render.com/docs/health-checks) y [rollbacks](https://render.com/docs/rollbacks).

| Puerta de salida | Estado de esta preparación |
| --- | --- |
| Candidato exacto y resultados de OBJ-17 | Pendiente |
| Revisión de archivos y autorización para publicar ese SHA | Pendiente |
| SHA de GitHub y despliegue de Render confirmados para el candidato | No realizado |
| Elegibilidad para validación real OBJ-19 | Pendiente |
