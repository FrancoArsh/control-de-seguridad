# OBJ-19 — Validación en infraestructura real

**Estado: no ejecutado.** El emulador, la simulación de cámara y la compilación no acreditan validación institucional ni disponibilidad sostenida. No se asigna una aprobación en esta etapa.

## Requisitos

1. OBJ-18 aprobado y publicado; contrastar URL HTTPS, SHA exacto, rama, plan y salud/readiness. Conservar evidencia redactada del mismo SHA. Un 200 de liveness no prueba Firebase.
2. PC, Android e iPhone con cámara real y operador, navegadores y red aprobados. Registrar modelo/versión, red, iluminación, distancia, permisos, hora y si el servidor estaba frío o caliente. Si no se tiene equipo o permiso de cámara, marcar **no probado**. Una demo controlada no es un piloto institucional.
3. Únicamente cuentas demo autorizadas de estudiante, docente, guardia y administrador, más un buzón controlado cuyo uso esté autorizado. No utilizar ADM-02, cuentas o movimientos reales. No copiar contraseñas, RUT completos, códigos de recuperación, cookies, tokens o fotografías identificables.
4. Autorizar previamente los casos que escriben en Firebase principal (turno demo, ingreso autorizado, excepción de persona demo/externa sintética, recuperación). Acordar ventana, marca de prueba y responsable de cerrar turnos demo. Si no se pueden separar inequívocamente los eventos, pedir ventana o ambiente aislado; no borrar registros productivos en el cierre.
5. No lanzar ataques, saturación o pruebas de carga agresivas en publicado. Una pérdida controlada de red afecta solo al dispositivo demo, no al host; comprobar que la interfaz no confirma un ingreso sin evidencia.

## Evidencia y rendimiento

- **Servidor caliente:** medir solicitudes secuenciales acordadas y registrar medianas, P95, máximo, cantidad, fallos y hora. Comprobar Auth y RTDB con cuenta demo y escenario aprobado, no inferirlo de liveness.
- **Arranque en frío:** medir por separado después de inactividad documentada del plan Free y describir cuándo fue la última solicitud. No programar tráfico para eludir la suspensión. Una captura no mide SLA sostenido.
- **Cámara física:** tomar 60 mediciones, desde presentar QR legible hasta mostrar resultado, y guiar al propietario para las que requieran equipo físico. Conservar condiciones y fallos por plataforma. Reportar mediana/P95 por rango más cercano/máximo, unidades y tamaño de muestra. El P95 anterior de **1,81 s** frente a meta **1,50 s** no se transfiere al nuevo SHA.
- **Trazabilidad:** ficha privada con caso sintético, pasos, esperado/observado, fecha y zona, SHA, plataforma, evidencia redactada, defectos, riesgos residuales y recomendaciones. No subir evidencias al repositorio.

| Caso | PC | Android | iPhone |
| --- | --- | --- | --- |
| Inicio/cierre de sesión y permisos por los cuatro perfiles | Pendiente | Pendiente | Pendiente |
| Sustitución de la misma cuenta y pestañas de cuentas distintas | Pendiente | Pendiente | Pendiente |
| Credencial QR, renovación y rechazo por reutilización | Pendiente | Pendiente | Pendiente |
| Cámara física, permisos, foco, reinicio y tiempos | Pendiente | Pendiente | Pendiente |
| Autorización/rechazo y ausencia de duplicación | Pendiente | Pendiente | Pendiente |
| Apertura/cierre de turno y rechazo fuera de turno | Pendiente | Pendiente | Pendiente |
| Excepción de demo vinculada y visita sintética | Pendiente | Pendiente | Pendiente |
| Historial guardia/admin, trazabilidad, filtros y exportación | Pendiente | Pendiente | Pendiente |
| Gestión de usuarios (solo caso demo aprobado) | Pendiente | Pendiente | Pendiente |
| Recuperación mediante buzón autorizado | Pendiente | Pendiente | Pendiente |
| HTTPS, cabeceras, cookies y pérdida de red del dispositivo | Pendiente | Pendiente | Pendiente |

Informe final: URL real, SHA, fecha, personas responsables, pruebas, KPIs, defectos, incertidumbres y clasificación. Elegir solo con evidencia: aprobada para demostración, aprobada para piloto controlado, aprobada con observaciones o no aprobada para producción. Faltan despliegue verificado, equipo físico, ventana y autorización de casos demo.
