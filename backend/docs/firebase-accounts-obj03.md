# OBJ-03: revisión y depuración controlada

* El script `backend/scripts/inventory-accounts-primary.mjs` es de solo lectura y exige confirmar proyecto, URL y cuenta de servicio. Cruza Auth, perfiles y los vínculos de acceso. Ninguna coincidencia de nombre autoriza fusiones.
* El inventario usa UID, correo normalizado y RUT con dígito verificador; separa duplicados, inconsistencias, fichas y cuentas sin contraparte. Candidata a baja no equivale a baja autorizada. Las fichas privilegiadas se revisan en OBJ-02.
* La planilla del Escritorio apunta a la carpeta privada; la vista para decidir no contiene contraseñas, RUT completos ni tokens. La copia privada de estado conserva solo los campos relevantes para una eventual reversión: identidad, estado y vínculo. No reemplaza un respaldo completo de infraestructura de OBJ-07.
* Antes de cualquier depuración: confirmar login y recuperación del administrador de continuidad; revisar la planilla y aprobar los códigos exactos; tomar una nueva copia si han cambiado; preservar el UID y la ficha original usada por el historial. Priorizar desactivar de forma reversible y auditar el estado anterior y nuevo. No hacer eliminación ni fusión por lotes sin plan específico.
* Para revisar el estado:
  ```powershell
  node scripts/inventory-accounts-primary.mjs --project=control-de-seguridad-b4fa7
  ```
* La comparación posterior acepta `--baseline=<nombre-del-respaldo-privado>`. Comprueba la huella del respaldo y enumera altas, bajas y cambios en Auth, perfiles y vínculos. Antes de dar por terminada una futura depuración, contrastar los cambios con la lista autorizada y confirmar que no aparecen huérfanos nuevos ni se perdió el administrador de continuidad. La lectura no abarca ni toca historial, turnos o auditoría.
