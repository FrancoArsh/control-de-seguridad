# OBJ-14 · Lectura de cámara y pauta física

## Cambios
- El lector usa el `html5-qrcode` vendorizado, sólo para QR. Se acepta una decodificación válida; el servidor conserva todas las comprobaciones de fecha, sesión, estado y uso único. La cámara no cambia la vigencia de 60 s.
- No se exige resolución, enfoque ni proporción exactos. Se inicia con preferencia por trasera en móviles y una resolución moderada; se reintenta con preferencias mínimas si el dispositivo no las admite. Permiso denegado no genera solicitudes repetidas. El selector muestra cámaras cuando el navegador revela varios dispositivos. Se intenta enfoque continuo sólo si la pista declara que lo admite. Se permite la lectura invertida por la biblioteca.
- Hay una solicitud activa y como máximo un código diferente en espera. El resultado anterior no bloquea el siguiente; sigue visible hasta la próxima decisión y puede consultarse entre los últimos seis de la vista. Si el mismo QR sigue en cuadro, no se reenvía; se rearma tras 1,4 s sin una lectura de ese código. Esto es una protección local, no sustituye la del servidor. Los resultados de una pantalla o una sesión abandonadas no se muestran.
- Se distinguen autorización, rechazo, vencimiento, reutilización, ingreso reciente, revocación, sin conexión, auditoría pendiente y fallo sin confirmación. Si una solicitud quedó sin confirmar, consultar el historial antes de repetirla. Se detienen pistas al cambiar de pantalla, salir, ocultar la pestaña o abandonarla; no se reabre la cámara automáticamente.

## Cómo medir
1. Abrir **Validar QR → Mediciones de la cámara** y accionar **Marcar presentación** en el momento de mostrar la siguiente credencial. La marca humana estima el tiempo hasta el inicio de decodificación y no es un sensor óptico.
2. La interfaz separa ese intervalo de la duración del intento de decodificación exitoso, la cola, el tiempo total de solicitud/respuesta y la actualización del DOM. La última medida no incluye la confirmación de pintura en pantalla. Si la biblioteca no publica tiempo de decodificación en esta compilación, se presenta **No medido**. No se registran tokens, RUT ni nombres en las mediciones.
3. Registrar intentos totales, lecturas exitosas, fallidas y repetidas, p50 y p95 por escenario; medir separado el tiempo de decisión del servidor cuando el entorno autorizado tenga esa telemetría. Sin un instrumento externo no se conoce con exactitud cuándo el QR quedó visible en el cuadro.

| Variable | Escenarios |
| --- | --- |
| Cámara | Webcam, Android con cámara trasera, iPhone con cámara trasera |
| Navegador disponible | Chrome, Safari, Firefox, Edge, Opera |
| Brillo de la pantalla que presenta el QR | 25 %, 50 %, 75 %, 100 % |
| Distancia | 20 cm, 50 cm, 1 m, 1,5 m, 2 m |
| Iluminación / orientación | Baja, normal, alta; retrato, paisaje, ligera inclinación |
| Red | Wi‑Fi, datos móviles, sin conexión |
| Caso | Vigente, vencido, ya usado, sesión revocada, cuenta desactivada, dos personas seguidas |

Usar cuentas de demostración en un entorno de prueba. Repetir con una credencial fija y después con dos credenciales consecutivas. En otro caso, cambiar de vista, ocultar o salir mientras se está leyendo y verificar que el indicador del sistema se apague. Mantener un borde blanco alrededor del QR, limpiar la lente, evitar reflejos y no acercar más de lo que permite el enfoque. El píxel mínimo, el foco, la exposición y la pantalla determinan la distancia alcanzable; **no se garantiza lectura a dos metros**.

Prueba lógica: `node --test backend/test/unit/camera-scan.test.mjs`. Prueba de navegadores con cámara y red simuladas: desde `backend`, `node test/camera-browser.mjs` con Playwright y navegadores instalados. No reemplaza la matriz física.

## Mejora óptica local del 23 de diciembre de 2026
- Credenciales de acceso con borde libre de cuatro módulos, negro y blanco opacos, resolución PNG en múltiplos enteros de 10 píxeles por módulo y corrección M. El tamaño de presentación crece hasta 400 px y se adapta a pantallas pequeñas. Se conserva el contenido firmado original, vigencia de 60 s y consumo transaccional.
- La cámara solicita 1920 × 1080 y 30 fps como preferencias, no como requisitos. Se conserva la selección manual y el fallback de restricciones mínimas. Se amplía el área de lectura al 90 % del lado corto y se intenta foco y exposición continuos únicamente cuando la pista declara soporte.
- El lector vendorizado reducía el recorte a los píxeles de la vista previa; el adaptador opcional obtiene los píxeles originales del mismo recorte y limita su tamaño a 960 px, preservando el giro/reflejo del lector. Tras un fallo vuelve a la vista previa original en el siguiente intento. Si faltan capacidades o campos del lector, usa directamente su comportamiento original. No se cambia la autorización.
- Prueba óptica sintética reproducible: `node test/qr-reader-browser.mjs` (desde backend, con PLAYWRIGHT_MODULES configurado). En Chromium, Firefox y WebKit, el decodificador real recuperó íntegramente la misma credencial HMAC sintética desde el recorte de 960 px, mientras el recorte reducido a 160 px no la detectó. Además se verificó el retorno a la vista original tras un fallo. Es una prueba de imagen, no una medición P95 de campo, distancia o enfoque físico. Debe repetirse con webcam y teléfonos reales antes de publicar.