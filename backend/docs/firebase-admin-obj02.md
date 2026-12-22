# OBJ-02: migración segura de administradores

## Autoridad de roles

Firebase Auth acredita identidad, habilitación y vigencia; una cookie no concede un rol por sí sola. El servidor obtiene `portalProfiles/{uid}`. Para administrar exige vínculo activo con rol `admin`, ficha activa bajo `admins/{id}` con rol `admin` y el mismo `authUid`. Un Custom Claim o la coincidencia de un UID con una ficha no conceden permisos. Los guardias y miembros conservan su compatibilidad no administrativa en este objetivo. Estudiantes y docentes comparten el rol de portal `member`.

No se introducen Custom Claims: serían otra fuente que habría que sincronizar y revocar mientras exista el token. Las reglas OBJ-01 impiden a los clientes editar el padrón directamente. La comprobación central funciona para el portal y la compatibilidad del middleware de pruebas. El código no redefine la cuenta IAM de Firebase ni sus permisos.

## Previsualización

El inventario y los informes se guardan fuera del repositorio, en una carpeta privada de Windows. No contienen contraseñas ni tokens. El operador clasifica todos los códigos de la planilla. Ejemplo de comando desde `backend` (reemplazar los códigos de ejemplo por las decisiones reales):

```powershell
node scripts/preview-admin-migration.mjs --project=control-de-seguridad-b4fa7 --inventory=<archivo-privado.json> --conservar=ADM-02 --retirar=ADM-03
```

El comando solo lee. No convierte fichas automáticamente; calcula el vínculo previsto, detecta otra asignación existente y exige un candidato activo con correo verificado. Esto no prueba que la persona pueda entrar ni que recibe correo. No se debe usar un registro ficticio ni un administrador no verificado como única cuenta de recuperación. Las brechas de miembros no se corrigen aquí.

## Orden de cutover, después de clasificación y autorización

1. Confirmar nombres y códigos de cuentas privilegiadas y elegir al menos un administrador de continuidad. Preservar acceso independiente al panel de Firebase y un segundo operador o mecanismo de recuperación aprobado.
2. Guardar un respaldo privado con las fichas, los vínculos y sus estados, no contraseñas. Revalidar el inventario justo antes de escribir y coordinar una ventana sin escritores administrativos concurrentes.
3. Vincular primero la cuenta de continuidad confirmada en ambos sentidos. No desactivar ni borrar las demás todavía. Auditar el actor, UID, cambio anterior y nuevo, motivo y fecha en la misma actualización de RTDB. No cambiar una cuenta de otro rol por coincidencia.
4. La persona titular comprueba por sí misma inicio de sesión y acceso al directorio en una copia del backend estricto; comprobar que el correo de recuperación llega con una prueba aprobada, sin pedir su contraseña. No usar otros usuarios como banco de pruebas.
5. Revocar únicamente los permisos expresamente rechazados. Desactivar el vínculo administrativo o ajustar la ficha según el plan, sin destruir la identidad ni el historial. Revocar sesiones administrativas, escribir auditoría junto al cambio y volver a comprobar la cuenta de continuidad.
6. Recién entonces autorizar el arranque/despliegue del backend estricto sobre Firebase principal. El código local ya incorpora la comprobación, pero la instancia activa no fue reiniciada como parte de esta preparación. No se publica en Render sin autorización aparte.

## Revocación y recuperación

Una desactivación desde el portal invalida el vínculo, cambia su versión, quita el puntero de sesión y deja el evento de auditoría en la misma escritura de RTDB. Si la llamada posterior a Auth falla, el acceso del portal sigue revocado y el operador reconcilia ese estado. Para cambios privilegiados, el actor se vuelve a validar dentro del bloqueo del directorio.

Si falla la migración, detener y diagnosticar antes de intentar acciones masivas. Un operador con acceso IAM de respaldo debe recuperar solo el vínculo de la cuenta previamente aprobada y comprobada, utilizando la copia y la auditoría, y verificar inicio de sesión y recuperación. No reactivar el mecanismo general de coincidencias, no restaurar sesiones y no aplicar un respaldo completo de usuarios. Mantener la auditoría de incidentes y de la restauración.
