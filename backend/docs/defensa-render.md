# Portal de Control de Seguridad en Render

La aplicación web y la API se ejecutan juntas desde la raíz de la rama de despliegue. El archivo [render.yaml](../../render.yaml) describe el servicio, con Node.js 22 y publicación manual. No se requiere Docker.

## Configuración

1. Seleccionar la rama `deploy/render-firebase` del repositorio, el entorno Node y el plan Free. El directorio raíz debe quedar vacío. En una creación manual se utilizan los comandos de compilación e inicio y las variables de [render.yaml](../../render.yaml).
2. Configurar en Render `FIREBASE_SERVICE_ACCOUNT` con el JSON compacto de la cuenta de servicio y `FIREBASE_WEB_API_KEY` con la clave de la aplicación web del mismo proyecto. Se recomienda una cuenta exclusiva para el servicio con los permisos necesarios para Auth y RTDB. Mantener los secretos fuera del repositorio, los registros y las capturas.
3. Usar dos secretos aleatorios distintos para `JWT_SECRET` y `QR_SECRET`. Conservar sus valores entre despliegues. En un nuevo servidor con claves distintas se deben emitir QR nuevos desde ese mismo portal. Evitar mezclar lectores y credenciales de distintos servidores.
4. Dejar que Render defina el puerto y el origen HTTPS. Si se habilita un dominio adicional, incluir los orígenes HTTPS exactos en `ALLOWED_ORIGINS`. Excluir las variables de emuladores y la dirección de escucha local.
5. Revisar el estado de compilación, comprobar `/health` y abrir el portal en HTTPS. La comprobación de salud solo acredita el proceso. Validar por separado las sesiones y el acceso a Firebase con los cuatro perfiles habilitados. Evitar generar movimientos ficticios en la base principal.

## Operación

- Antes de la demostración, abrir el portal y comprobar el estado. [Render Free](https://render.com/docs/free) puede suspender la instancia tras 15 minutos sin tráfico. Una reactivación afecta el tiempo de la primera solicitud.
- Al terminar, cerrar las sesiones y desactivar las cuentas temporales cuando ya no se requieran. El administrador de demostración tiene permisos efectivos. Evitar mostrar registros personales durante la presentación.
- Para actualizar, verificar la rama con las pruebas unitarias, integración aislada y navegador. Publicar manualmente la versión revisada y repetir las comprobaciones de acceso. Ante fallos, volver al último despliegue funcional y revisar sus variables. La reversión del servidor no revierte los datos de Firebase.

[Especificación de Render](https://render.com/docs/blueprint-spec) · [Variables del servicio](https://render.com/docs/environment-variables) · [Sesiones de Firebase](https://firebase.google.com/docs/auth/admin/manage-sessions)
