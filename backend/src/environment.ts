export function validateStaging(env: NodeJS.ProcessEnv, account: any) {
  if (env.NODE_ENV !== 'staging') return;
  const project = 'control-seguridad-staging';
  const expected = `https://${project}-default-rtdb.firebaseio.com/`;
  if (!env.FIREBASE_DATABASE_URL || new URL(env.FIREBASE_DATABASE_URL).href !== expected ||
      account?.project_id !== project || env.GCLOUD_PROJECT !== project ||
      (env.FIREBASE_PROJECT_ID && env.FIREBASE_PROJECT_ID !== project) ||
      (env.GOOGLE_CLOUD_PROJECT && env.GOOGLE_CLOUD_PROJECT !== project) ||
      env.FIREBASE_AUTH_EMULATOR_HOST || env.FIREBASE_DATABASE_EMULATOR_HOST) {
    throw new Error('Staging requires its isolated project, credentials and database URL.');
  }
  if (!env.QR_SECRET || !env.JWT_SECRET || env.QR_SECRET === env.JWT_SECRET) {
    throw new Error('Staging requires independent JWT and QR secrets.');
  }
}

// The server exposes test-only handlers in test mode. Keep the whole pair of
// services local so a partial emulator setup cannot write to a remote database.
export function validateServerIsolation(env: NodeJS.ProcessEnv) {
  const database = env.FIREBASE_DATABASE_EMULATOR_HOST;
  const auth = env.FIREBASE_AUTH_EMULATOR_HOST;
  if (!database && !auth && env.NODE_ENV !== 'test') return;
  const local = /^(127\.0\.0\.1|localhost):\d+$/;
  const project = env.GCLOUD_PROJECT || env.GOOGLE_CLOUD_PROJECT;
  if (!['test', 'development'].includes(env.NODE_ENV || 'development') ||
      !local.test(database || '') || !local.test(auth || '') ||
      !/^demo-[a-z0-9-]+$/.test(project || '') ||
      (env.GOOGLE_CLOUD_PROJECT && env.GOOGLE_CLOUD_PROJECT !== project)) {
    throw new Error('Para la API en pruebas se requieren Auth y RTDB locales y un proyecto demo-.');
  }
  const url = new URL(env.FIREBASE_DATABASE_URL || '');
  if (url.protocol !== 'http:' || url.host !== database || url.username || url.password ||
      url.pathname !== '/' || url.searchParams.getAll('ns').length !== 1 ||
      !/^demo-[a-z0-9-]+$/.test(url.searchParams.get('ns') || '')) {
    throw new Error('La URL de prueba debe apuntar al emulador de base de datos con un namespace demo-.');
  }
}
