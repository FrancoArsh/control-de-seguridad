import axios from 'axios';

export function validEmail(email: unknown): email is string {
  return typeof email === 'string' && email.length <= 254 &&
    /^[^\s@]+@[^\s@.]+(?:\.[^\s@.]+)+$/.test(email);
}

export function localMailbox(email: string) {
  return /(?:\.(?:test|invalid|example|localhost)|@(?:localhost|example\.(?:org|net|com)))$/i.test(email);
}

export function authEndpoint(action: 'signInWithPassword' | 'sendOobCode', env = process.env) {
  const emulator = env.FIREBASE_AUTH_EMULATOR_HOST;
  if (emulator && (!['development', 'test'].includes(env.NODE_ENV || 'development') ||
      !/^(localhost|127\.0\.0\.1):\d+$/.test(emulator))) return null;
  const key = emulator ? 'emulator' : env.FIREBASE_WEB_API_KEY?.trim();
  if (!key) return null;
  const host = emulator ? 'http://' + emulator + '/identitytoolkit.googleapis.com' : 'https://identitytoolkit.googleapis.com';
  return host + '/v1/accounts:' + action + '?key=' + encodeURIComponent(key);
}

// Never log the Firebase request, since the URL and payload contain credentials.
export async function requestPasswordReset(email: string, url: string) {
  try {
    await axios.post(url, { requestType: 'PASSWORD_RESET', email },
      { headers: { 'X-Firebase-Locale': 'es' }, timeout: 10000, maxRedirects: 0 });
    return 'accepted';
  } catch (error: any) {
    return resetResult(error.response?.data?.error?.message, error.response?.status);
  }
}

export function resetResult(code?: string, status?: number) {
  if (['EMAIL_NOT_FOUND', 'USER_DISABLED', 'INVALID_EMAIL'].includes(code || '')) return 'accepted';
  if (status === 429 || code === 'RESET_PASSWORD_EXCEED_LIMIT' || code?.startsWith('TOO_MANY_ATTEMPTS_TRY_LATER')) return 'limited';
  return 'unavailable';
}
