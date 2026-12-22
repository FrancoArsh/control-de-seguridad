# Operacion y despliegue

## Respaldo, restauración y datos personales

Seguir el [procedimiento OBJ-07](backup-disaster-recovery-obj07.md). La restauración y la eliminación están limitadas a Firebase Emulator, requieren vista previa con huella y no se ejecutan sobre Firebase principal. No se reactivan los PIN heredados. El workflow de staging propuesto verifica la copia cifrada antes de guardarla y no ejecuta borrados programados. El scheduler principal está preparado pero no instalado.

## HTTPS y despliegue

Antes de publicar:

- usar un proveedor definido y un dominio controlado por el responsable del proyecto;
- terminar TLS en el proveedor y redirigir HTTP a HTTPS;
- configurar `NODE_ENV=production`, secretos independientes y `ALLOWED_ORIGINS` exactos;
- usar cookies `Secure`, `HttpOnly` y `SameSite=Strict`;
- no incluir cuentas de servicio en la imagen Docker;
- configurar health checks, logs sin tokens, alertas y rollback a la imagen anterior;
- probar restauracion y rotacion de secretos antes de aceptar tráfico.

El repositorio deja preparada la configuración, pero no considera contratado un dominio, proveedor cloud, certificado ni scheduler institucional hasta que exista una cuenta y un secreto verificable.

## Dependencias

La auditoría de producción se mantiene en cero vulnerabilidades con overrides controlados para `glob`, `minimatch`, `rimraf` y `websocket-driver`. Cada actualización debe conservar la repetición de la compilación, integración y pruebas de staging. No se debe usar `npm audit fix --force` sin esa validación.
