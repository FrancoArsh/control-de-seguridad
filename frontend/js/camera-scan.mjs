
export const HOLD_MS = 1400;
const MAX_PRESENTED = 8;

export function scanQueue() {
  let pending = null;
  const presented = new Map();
  return {
    reset() { pending = null; presented.clear(); },
    clearPending() { pending = null; },
    waiting() { return pending; },
    take() { const ready = pending; pending = null; return ready; },
    offer(token, now, busy, timing = null) {
      if (typeof token !== 'string' || !token || token.length > 4096) return null;
      for (const [seen, at] of presented) if (now - at >= HOLD_MS) presented.delete(seen);
      if (presented.has(token)) { presented.delete(token); presented.set(token, now); return null; }
      // Do not mark an ignored third scan as handled. It can be picked up if it remains in view.
      if (busy && pending) return null;
      presented.set(token, now);
      if (presented.size > MAX_PRESENTED) presented.delete(presented.keys().next().value);
      const scan = { token, receivedAt: now, timing };
      if (busy) { pending = scan; return null; }
      return scan;
    }
  };
}

export function cameraChoices(selected, preferRear) {
  const facingMode = preferRear ? 'environment' : 'user';
  // The pinned library accepts a string ID or a one-key fallback object.
  // Its videoConstraints replace, rather than extend, that argument.
  const resolution = { width: { ideal: 1920 }, height: { ideal: 1080 }, frameRate: { ideal: 30 } };
  return [
    ...(selected ? [{input:selected, constraints:{deviceId:{exact:selected}, ...resolution}}] : []),
    {input:{facingMode}, constraints:{facingMode:{ideal:facingMode}, ...resolution}},
    {input:{facingMode}}
  ];
}

export function shouldTryFallback(error) {
  return /Overconstrained|ConstraintNotSatisfied|NotFound|DevicesNotFound/i.test(String(error?.name || error));
}

export function cameraError(error) {
  const detail = String(error?.name || error || '');
  if (/NotAllowed|PermissionDenied|SecurityError/i.test(detail)) return 'Permiso de cámara denegado. Revisa los permisos del navegador.';
  if (/NotFound|DevicesNotFound/i.test(detail)) return 'No se encontró una cámara disponible.';
  if (/NotReadable|TrackStart/i.test(detail)) return 'La cámara está ocupada o no se puede iniciar. Cierra otras aplicaciones que la utilicen.';
  return 'No se pudo abrir la cámara. Usa un lector externo o registra una excepción por RUT desde Inicio.';
}

export function squareRegion(width, height) {
  const shorter = Math.max(1, Math.min(width, height));
  const side = Math.floor(shorter * 0.90);
  return { width: side, height: side };
}

// Capture the visible scan region from the actual camera pixels, not the
// reduced preview canvas. Bound the work on handheld/low-power devices.
export function sharperRegion(region, video, preview, maxSide = 960) {
  if (!region || !video?.videoWidth || !video?.videoHeight || !video.clientWidth || !video.clientHeight ||
      !preview?.width || !preview?.height) return null;
  const fx = video.videoWidth / video.clientWidth, fy = video.videoHeight / video.clientHeight;
  const x = Math.max(0, region.x * fx), y = Math.max(0, region.y * fy);
  const width = Math.min(video.videoWidth - x, region.width * fx);
  const height = Math.min(video.videoHeight - y, region.height * fy);
  if (![x, y, width, height].every(Number.isFinite) || width <= 0 || height <= 0) return null;
  const scale = Math.min(1, maxSide / Math.max(width, height));
  const outWidth = Math.floor(width * scale), outHeight = Math.floor(height * scale);
  if (outWidth < preview.width * 1.2 || outHeight < preview.height * 1.2) return null;
  return { x, y, width, height, outWidth, outHeight };
}

// The bundled reader already chooses BarcodeDetector where supported and
// falls back to its software decoder. Keep that decoder and its flip logic;
// only improve its input when the pinned reader exposes the expected fields.
function sharperFrame(scanner, preview, scratch) {
  try {
    if (typeof document === 'undefined' || scanner.canvasElement !== preview) return preview;
    const video = scanner.renderedCamera?.getSurface?.();
    if (!video || video.readyState < 2) return preview;
    const crop = sharperRegion(scanner.qrRegion, video, preview);
    if (!crop) return preview;
    const flip = preview.getContext('2d')?.getTransform?.().a < 0;
    const canvas = scratch.canvas ||= document.createElement('canvas');
    if (canvas.width !== crop.outWidth) canvas.width = crop.outWidth;
    if (canvas.height !== crop.outHeight) canvas.height = crop.outHeight;
    const ctx = canvas.getContext('2d');
    if (!ctx) return preview;
    ctx.setTransform(flip ? -1 : 1, 0, 0, 1, flip ? canvas.width : 0, 0);
    ctx.drawImage(video, crop.x, crop.y, crop.width, crop.height, 0, 0, canvas.width, canvas.height);
    return canvas;
  } catch { return preview; }
}
// The vendored reader has no timing callback. This guarded optional adapter
// observes the pinned build's decode promise, never its QR value. If the
// internal method changes, scanning still works and decoding time stays null.
export function observeDecoder(scanner, now = () => performance.now()) {
  let timing = null;
  const scratch = {};
  try {
    const decoder = scanner.qrcode;
    if (typeof decoder?.decodeAsync !== 'function') return () => null;
    const decode = decoder.decodeAsync;
    decoder.decodeAsync = function (...args) {
      const started = now();
      const frame = scratch.previewNext ? args[0] : sharperFrame(scanner, args[0], scratch);
      scratch.previewNext = false;
      return Promise.resolve(decode.call(this, frame, ...args.slice(1))).then(result => {
        timing = { started, duration: Math.max(0, now() - started) };
        return result;
      }, error => {
        // Alternate back to the original preview after a failed high-resolution
        // attempt; preserve the vendor's flip/retry cadence and CPU budget.
        if (frame !== args[0]) scratch.previewNext = true;
        throw error;
      });
    };
  } catch { return () => null; }
  return () => { const sample = timing; timing = null; return sample; };
}
