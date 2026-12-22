# OBJ-06: estado de ingreso compartido

| Identidad operativa | Ruta transaccional |
| --- | --- |
| Estudiante o docente | accessState/{id registrado en students} |
| Guardia | staffAccessState/guard/{id registrado en guards} |
| Administrador | staffAccessState/admin/{id registrado en admins} |
| Visitante sin coincidencia | accessState/manual-{SHA-256 del RUT canónico} |

El prefijo de visitantes está reservado en el espacio de estudiantes/docentes. Los IDs iguales en colecciones distintas no comparten cuotas ni estados. Estudiantes y docentes conservan su ID en la colección común, incluso si cambia su tipo. El nombre del formulario no decide la identidad transaccional. Una coincidencia única de RUT lleva a la misma ficha que usa el QR; por ID heredado se exige una única ficha. Una coincidencia múltiple o desactivada no se autoriza. El ingreso manual de un perfil identificado se registra como presencia sin consumir ni afirmar que se usó su QR.

La espera es de 15 segundos por persona, calculada en la transacción RTDB a partir de las marcas de ambos métodos. El guardia y el turno se comprueban con el bloqueo operativo existente, pero la exclusión entre guardias o procesos distintos proviene de la transacción de la persona. No se usa un bloqueo global de ingresos. La protección de repetición del QR dinámico mantiene el nonce consumido y no lo descarta por un rechazo de espera.

Una excepción por RUT conserva su propio ID de evidencia y asistencia incluso si comparte estado con un registro. No se atribuye como ingreso por QR a otra identidad. El nodo _pendingAccess se confirma junto al estado. La publicación de historial/asistencia/auditoría usa IDs estables y el procesamiento posterior limpia solo el evento que publicó, sin sobrescribir otro más reciente. ACCESS_PUBLICATION_PENDING significa que este ingreso se registró y falta auditamiento; ACCESS_AUDIT_BLOCKED significa que no hubo un nuevo ingreso porque uno anterior aún está pendiente. Son distintos de QR usado, QR vencido, ingreso reciente y credencial desactivada.

Los índices de OBJ-01 sobre _pendingAccess/status ya cubren accessState y staffAccessState por rol. No se necesita cambiar las reglas publicadas. La eliminación autorizada de una visita puede localizar su evidencia pendiente en las colas de los dos roles de personal, preservando el estado restante de esa ficha.

Antes de un futuro despliegue, detener los escritores antiguos, drenar y comprobar las colas y respetar una pausa de al menos 15 segundos desde el último ingreso anterior. Evitar una actualización escalonada con la versión antigua aún registrando excepciones de personal por otra ruta. No migrar ni reescribir el historial. En este objetivo se prueba sólo en Firebase Emulator y se actualiza el código del original local, sin publicar en Render.
