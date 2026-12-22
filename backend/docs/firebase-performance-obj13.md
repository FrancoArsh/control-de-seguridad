# OBJ-13 — rendimiento de Firebase (local)

## Cambios y límites

- **Turno activo:** al abrir un turno se guardan el turno y su puntero derivado en una misma actualización atómica bajo el bloqueo del guardia. La consulta sólo carga el puntero y el turno indicado; confirma propietario, estado y fin en el registro autoritativo. Si no hay puntero o está obsoleto, usa la consulta histórica indexada por guardId. No se migra ni se modifica la base remota. Los turnos abiertos anteriores al cambio pueden seguir usando esa consulta hasta que se cierren y se abran de nuevo. Preservar este mecanismo al restaurar: descartar el puntero viejo; el turno real sigue en guardShifts. El puntero no sustituye la comprobación de turno en la transacción de acceso.
- **Historial:** conserva la paginación por marca de tiempo más clave y su tope. El perfil de un sujeto conocido se lee exactamente en su colección, sólo si le faltan campos históricos y está dentro del alcance. Para un legado ambiguo no se toman nombre/sede prestados de otro rol. La caché vive una petición y no se usa para permisos ni vigencia.
- **Reporte:** fusiona intervalos superpuestos en una página, consulta las mismas filas una sola vez y mantiene atribución explícita por turno y corte de eventos heredados. Lee el padrón de guardias una vez para el resumen y los responsables; no hace una lectura de perfil adicional por turno. Conserva el tope de 10.000 registros por turno, el presupuesto de lectura del conjunto y los indicadores de conteo incompleto. Hasta dos intervalos no superpuestos se consultan en paralelo.
- **Índices:** se reutilizan accessHistory.timestamp y guardShifts.startTimestamp/guardId; los punteros se buscan por clave directa. No se agregan reglas, privilegios ni permisos a clientes. [Documentación de índices de RTDB](https://firebase.google.com/docs/database/security/indexing-data).
- **Controles:** no se omiten autenticación, sesión, revocación, autorización ni consumo transaccional para mejorar tiempos. No se hicieron pruebas remotas sobre Firebase principal ni se publicó.

## Reproducción de la medición

Desde backend: compilar y guardar dist en una carpeta de referencia antes de editar. Luego volver a compilar y ejecutar:

    firebase emulators:exec --config firebase-obj13-local.json --only database --project demo-obj13 "node scripts/benchmark-obj13.mjs .tmp/obj13-baseline"

Sin argumento, el programa mide sólo la versión actual. El benchmark exige un emulador en 127.0.0.1, instaura reglas en namespaces sintéticos separados y limpia exclusivamente esos datos. Carga dos turnos simultáneos con 300 turnos históricos por guardia; compara 1.000/8.401 eventos, 100/396 ingresos y dos guardias por tanda. Registra mediana, P95, P99, máximo, errores, duplicados, confirmados perdidos y consultas/nodos superiores observados. No son mediciones de facturación de Firebase. Con muestras pequeñas de historial o reporte, P95/P99 pueden coincidir con el máximo; repetir para confirmar cambios menores.

El benchmark instrumenta lecturas de turno/perfil, transacciones y publicación atómica de historial/auditoría. Mide la validación operativa directa, no la autenticación, la verificación de sesión, el envío HTTP ni la cámara. No sustituye las metas de ejecución de portería completas con navegador/dispositivo. Los 87 ms previos del informe corresponden a otra medición de backend en emulación; no deben combinarse con estos números ni interpretarse como resultados físicos.

## Resultados — Firebase Emulator local, 22 de diciembre

Node 22.19.0, SDK de Firebase Admin del proyecto, emulador RTDB puerto 9913. Pasadas secuenciales en el mismo equipo (sin controlar carga externa ni orden aleatorio), dos guardias concurrentes y las mismas cargas sintéticas. Cada versión autorizó 100 de 100 y 396 de 396, sin errores, duplicados ni autorizaciones confirmadas perdidas. Los casos de replay y rechazos transaccionales se verifican en la regresión de accesos, no en esta carga de ingresos válidos.

| Historial/ingresos | Versión | Medición (n) | Mediana ms | P95 ms | P99 ms | Máx. ms |
| --- | --- | --- | ---: | ---: | ---: | ---: |
| 1000/100 | base | Consulta turno (20) | 29,25 | 69,05 | 73,80 | 73,80 |
| 1000/100 | base | Página de historial (4) | 959,63 | 1.412,40 | 1.412,40 | 1.412,40 |
| 1000/100 | base | Reporte de turnos (3) | 285,46 | 300,73 | 300,73 | 300,73 |
| 1000/100 | base | Validación operativa (100) | 87,96 | 196,83 | 232,32 | 234,39 |
| 1000/100 | actual | Consulta turno (20) | 7,27 | 25,56 | 80,79 | 80,79 |
| 1000/100 | actual | Página de historial (4) | 318,27 | 398,88 | 398,88 | 398,88 |
| 1000/100 | actual | Reporte de turnos (3) | 168,02 | 255,88 | 255,88 | 255,88 |
| 1000/100 | actual | Validación operativa (100) | 66,39 | 153,41 | 175,37 | 175,45 |
| 8401/396 | base | Consulta turno (20) | 11,02 | 64,06 | 69,73 | 69,73 |
| 8401/396 | base | Página de historial (4) | 356,39 | 448,36 | 448,36 | 448,36 |
| 8401/396 | base | Reporte de turnos (3) | 8.074,89 | 8.651,27 | 8.651,27 | 8.651,27 |
| 8401/396 | base | Validación operativa (396) | 35,33 | 77,56 | 125,11 | 169,10 |
| 8401/396 | actual | Consulta turno (20) | 2,17 | 4,74 | 5,32 | 5,32 |
| 8401/396 | actual | Página de historial (4) | 232,18 | 335,79 | 335,79 | 335,79 |
| 8401/396 | actual | Reporte de turnos (3) | 3.794,46 | 5.450,99 | 5.450,99 | 5.450,99 |
| 8401/396 | actual | Validación operativa (396) | 23,92 | 70,91 | 97,83 | 105,11 |

| Historial/ingresos | Versión | Bloque | Consultas RTDB | Nodos superiores |
| --- | --- | --- | ---: | ---: |
| 1000/100 | base | turnos | 20 | 6020 |
| 1000/100 | base | historial | 1204 | 1204 |
| 1000/100 | base | reporte | 42 | 6054 |
| 1000/100 | base | validacion | 700 | 30900 |
| 1000/100 | actual | turnos | 40 | 100 |
| 1000/100 | actual | historial | 404 | 1204 |
| 1000/100 | actual | reporte | 21 | 3033 |
| 1000/100 | actual | validacion | 800 | 1300 |
| 8401/396 | base | turnos | 20 | 6020 |
| 8401/396 | base | historial | 1204 | 1204 |
| 8401/396 | base | reporte | 216 | 50634 |
| 8401/396 | base | validacion | 2772 | 122364 |
| 8401/396 | actual | turnos | 40 | 100 |
| 8401/396 | actual | historial | 404 | 1204 |
| 8401/396 | actual | reporte | 108 | 25323 |
| 8401/396 | actual | validacion | 3168 | 5148 |

Tiempos de las operaciones internas durante la carga grande (muestras superpuestas, no sumables). Historial, asistencia y auditoría se publican en una misma operación de RTDB, por lo que no se les atribuyen tiempos de escritura separados.

| Versión | Operación (n) | Mediana ms | P95 ms | P99 ms | Máx. ms |
| --- | --- | ---: | ---: | ---: | ---: |
| base | lectura_turno (792) | 6,71 | 18,85 | 36,43 | 52,22 |
| base | otras_lecturas (1188) | 3,12 | 13,99 | 25,16 | 57,06 |
| base | transaccion (1584) | 2,22 | 9,20 | 17,71 | 60,81 |
| base | lectura_perfil (792) | 2,65 | 11,89 | 20,95 | 31,39 |
| base | publicacion_historial_auditoria (396) | 1,92 | 7,86 | 23,00 | 103,02 |
| actual | lectura_turno (1188) | 1,31 | 11,33 | 29,77 | 61,86 |
| actual | otras_lecturas (1188) | 1,83 | 12,05 | 27,72 | 56,12 |
| actual | transaccion (1584) | 1,92 | 9,46 | 24,12 | 62,62 |
| actual | lectura_perfil (792) | 2,29 | 12,35 | 27,65 | 38,56 |
| actual | publicacion_historial_auditoria (396) | 1,86 | 10,04 | 24,32 | 29,52 |

**Resultado y contrapartida.** El camino de turno activo usa dos lecturas pequeñas en vez de una descarga histórica: sube el número de solicitudes, pero cae el volumen devuelto. En el reporte con 8.401 registros, los nodos del emulador se redujeron aprox. a la mitad; el reporte aún puede superar 5 segundos en este caso. El P95 de 70,91 ms sólo corresponde al flujo operativo directo de validación; no demuestra el objetivo de ≤ 200 ms de la respuesta HTTP completa, ni las metas remotas o de cámara. Queda medir por separado Firebase Auth, middleware de sesión y HTTP en la pasada integral y confirmar métricas con dispositivos e infraestructura reales.
