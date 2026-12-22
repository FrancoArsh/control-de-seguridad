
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
  const resolution = { width: { ideal: 1280 }, height: { ideal: 720 } };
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
  return 'No se pudo abrir la cámara. Puedes utilizar el campo de código QR.';
}

export function squareRegion(width, height) {
  const shorter = Math.max(1, Math.min(width, height));
  const side = Math.floor(shorter * 0.84);
  return { width: side, height: side };
}

// The vendored reader has no timing callback. This guarded optional adapter
// observes the pinned build's decode promise, never its QR value. If the
// internal method changes, scanning still works and decoding time stays null.
export function observeDecoder(scanner, now = () => performance.now()) {
  let timing = null;
  try {
    const decoder = scanner.qrcode;
    if (typeof decoder?.decodeAsync !== 'function') return () => null;
    const decode = decoder.decodeAsync;
    decoder.decodeAsync = function (...args) {
      const started = now();
      return Promise.resolve(decode.apply(this, args)).then(result => {
        timing = { started, duration: Math.max(0, now() - started) };
        return result;
      });
    };
  } catch { return () => null; }
  return () => { const sample = timing; timing = null; return sample; };
}
