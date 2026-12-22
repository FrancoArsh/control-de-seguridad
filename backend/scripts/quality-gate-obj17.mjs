import { spawn, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdir, readFile, stat, writeFile } from 'node:fs/promises';
import { performance } from 'node:perf_hooks';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const backend = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const repo = path.resolve(backend, '..');
const args = new Set(process.argv.slice(2));
if ([...args].some(a => !['--no-load', '--no-browser', '--no-network-audit'].includes(a))) {
  console.error('Uso: node scripts/quality-gate-obj17.mjs [--no-load] [--no-browser] [--no-network-audit]');
  process.exit(2);
}
if (process.platform !== 'win32' || !process.env.LOCALAPPDATA) throw new Error('Se requiere el equipo Windows del proyecto.');
const local = path.resolve(process.env.LOCALAPPDATA);
if (path.relative(repo, local).split(path.sep)[0] !== '..') throw new Error('La evidencia no se puede guardar dentro del repositorio.');
const out = path.join(local, 'ControlSeguridad', 'QA', 'reports');
const sha = s => createHash('sha256').update(s).digest('hex');
const git = (...argv) => {
  const x = spawnSync('git', ['--no-optional-locks', ...argv], { cwd: repo, encoding: 'utf8', windowsHide: true, timeout: 15000, maxBuffer: 8 * 1024 * 1024 });
  if (x.status !== 0) throw new Error('No se pudo inventariar Git.');
  return x.stdout;
};
const splitNames = s => s.split('\0').filter(Boolean);
async function snapshot() {
  const files = [...new Set(splitNames(git('ls-files', '-c', '-o', '--exclude-standard', '-z')))].sort();
  const digest = createHash('sha256');
  for (const f of files) {
    const p = path.resolve(repo, f);
    if (path.relative(repo, p).split(path.sep)[0] === '..') throw new Error('Ruta fuera del proyecto.');
    const meta = await stat(p).catch(() => null);
    digest.update(f + '\0');
    digest.update(meta?.isFile() && meta.size <= 8 * 1024 * 1024 ? sha(await readFile(p)) : 'not-fingerprinted');
  }
  const count = s => splitNames(s).length;
  return {
    branch: git('branch', '--show-current').trim(), head: git('rev-parse', 'HEAD').trim(),
    tracked: count(git('ls-files', '-z')), staged: count(git('diff', '--cached', '--name-only', '-z')),
    changed: count(git('diff', 'HEAD', '--name-only', '-z')), untracked: count(git('ls-files', '-o', '--exclude-standard', '-z')),
    sourceFingerprint: digest.digest('hex')
  };
}
const allowed = new Set(['SYSTEMROOT','SYSTEMDRIVE','WINDIR','COMSPEC','PATH','PATHEXT','USERPROFILE','HOMEDRIVE','HOMEPATH','APPDATA','LOCALAPPDATA','TEMP','TMP','JAVA_HOME','NPM_CONFIG_CACHE','PLAYWRIGHT_BROWSERS_PATH']);
const cleanEnv = Object.fromEntries(Object.entries(process.env).filter(([k]) => allowed.has(k.toUpperCase())));
delete cleanEnv.NODE_OPTIONS;
const env = { ...cleanEnv, CI: 'true', FIREBASE_CLI_DISABLE_UPDATE_CHECK: 'true', FIREBASE_CLI_PREVIEWS: '' };
const npm = input => [process.env.ComSpec || process.env.COMSPEC || 'cmd.exe', ['/d', '/s', '/c', 'npm.cmd ' + input]];
const node = (...input) => [process.execPath, input];
const variants = new Set(['chromium','firefox','webkit']);
const auditKeys = ['info','low','moderate','high','critical','total'];
const onlyNums = (obj, keys) => Object.fromEntries(keys.filter(k => Number.isFinite(obj?.[k])).map(k => [k, obj[k]]));
function filteredMetrics(log, id) {
  const totals = {};
  for (const [, k, n] of log.matchAll(/^# (tests|pass|fail|skipped|todo|cancelled) (\d+)\s*$/gm)) totals[k] = Number(n);
  const failedOrdinals = [...log.matchAll(/^not ok (\d+)\b/gm)].map(m => Number(m[1]));
  const skippedOrdinals=[...log.matchAll(/^ok (\d+)\b.*# SKIP\b/gm)].map(m => Number(m[1]));
  const browsers = [...log.matchAll(/^PASS (chromium|firefox|webkit) (\d{2,4}x\d{2,4}):/gm)]
    .filter(m => variants.has(m[1])).map(([, engine, viewport]) => ({engine, viewport}));
  const parseLine = prefix => {
    const row = log.split('\n').find(line => line.includes(prefix));
    if (!row) return null;
    try { return JSON.parse(row.slice(row.indexOf('{'))); } catch { return null; }
  };
  if (id === 'audit') {
    try { return { severities: onlyNums(JSON.parse(log.slice(log.indexOf('{'))).metadata?.vulnerabilities, auditKeys) }; }
    catch { return { severities: null }; }
  }
  if (id === 'release-audit') {
    try {
      const raw = JSON.parse(log);
      return { findings: raw.reviewAlerts?.length ?? 0, blockingFindings: raw.reviewAlerts?.filter(x => x.blocking).length ?? 0,
        categories: [...new Set(raw.reviewAlerts?.map(x => x.reason).filter(x => /^[a-z-]{1,65}$/.test(x)))] };
    } catch { return { findings: null }; }
  }
  const peak = parseLine('PEAK ');
  const drill = parseLine('"productionRtoAndRpoVerified"');
  return { totals, failedOrdinals, skippedOrdinals, browsers, load: peak ? onlyNums(peak,['sampleSize','speedup','elapsedMs','auditEvents']) : null,
    recovery: drill ? onlyNums(drill,['rtoObservedMs','rpoSimulatedWindowMs','collections','missingPostBackupEvents']) : null };
}
function stage(id, [command, params], extra = {}) {
  return new Promise(resolve => {
    const started = performance.now();
    const opt = { cwd: backend, windowsHide: true, env: { ...env, ...extra }, stdio: ['ignore','pipe','pipe'] };
    const child = spawn(command, params, opt);
    let output = '', failed = false;
    const append = data => { output = (output + data.toString('utf8')).slice(-8 * 1024 * 1024); };
    child.stdout.on('data', append);
    child.stderr.on('data', append);
    child.on('error', () => { failed = true; });
    child.on('close', code => {
      const metrics = filteredMetrics(output.replaceAll('\r',''), id);
      let ok = code === 0 && !failed;
      if ((id === 'unit' || id === 'emulator') && (!metrics.totals.tests || metrics.totals.fail !== 0)) ok = false;
      if (id === 'browser' && metrics.browsers.length !== 15) ok = false;
      if (id === 'audit' && metrics.severities?.critical !== 0) ok = false;
      if (id === 'release-audit' && metrics.blockingFindings !== 0) ok = false;
      if (id === 'emulator' && !args.has('--no-load') && (metrics.load?.sampleSize !== 396 || metrics.load.auditEvents !== 396)) ok = false;
      const result = { id, state: ok ? 'passed' : 'failed', exitCode: code, elapsedMs: Math.round(performance.now()-started), metrics };
      console.log(id + ': ' + result.state + ' (' + result.elapsedMs + ' ms)');
      resolve(result);
    });
  });
}
const skipped = (id, reason) => ({id,state:'skipped',reason});
const before = await snapshot();
const steps = [];
steps.push(await stage('build', npm('run build')));
steps.push(await stage('unit', npm('test')));
steps.push(await stage('emulator', npm('run emulator:test'), args.has('--no-load') ? {RUN_PEAK_TEST:'0'} : {
  RUN_PEAK_TEST:'1', PEAK_SAMPLE_MOVEMENTS:'396', PEAK_SPEEDUP:'60'
}));
steps.push(await stage('backup-drill', npm('run drill:backup')));
const privatePlaywright = path.join(local, 'ControlSeguridad', 'QA', 'toolchain');
const browserRoot = process.env.PLAYWRIGHT_MODULES || privatePlaywright;
const browserReady = await stat(path.join(browserRoot,'node_modules','playwright','package.json')).then(v=>v.isFile(),()=>false)
  || await stat(path.join(backend,'node_modules','playwright','package.json')).then(v=>v.isFile(),()=>false);
steps.push(args.has('--no-browser') ? skipped('browser','explicitly disabled') : browserReady ?
  await stage('browser', node('test/history-browser.mjs'), {PLAYWRIGHT_MODULES:browserRoot, TEST_BROWSERS:'chromium,firefox,webkit'}) :
  skipped('browser','Playwright not installed locally'));
steps.push(args.has('--no-network-audit') ? skipped('audit','explicitly disabled') : await stage('audit', npm('audit --json')));
steps.push(await stage('release-audit', node('scripts/release-preflight.mjs')));
const after = await snapshot();
const body = { version:1, createdAt:new Date().toISOString(), scope:'local-synthetic-emulator+browser-mocks-only',
  node:process.version, dependenciesLockSha256:sha(await readFile(path.join(backend,'package-lock.json'))),
  source:before, sourceUnchangedDuringRun:before.head===after.head && before.sourceFingerprint===after.sourceFingerprint,
  steps, intentionallySkipped:args.has('--no-load') ? ['load'] : [],
  requiresRealVerification:['physical-camera','production-proxy-and-HTTPS','onsite-role-journeys','sustained-availability','real-Firebase-quota-and-latency'] };
body.readyForReleaseReview = body.sourceUnchangedDuringRun && !body.intentionallySkipped.length && steps.every(x=>x.state==='passed');
await mkdir(out,{recursive:true});
const file = 'obj17-'+body.createdAt.replace(/[:.]/g,'-')+'.json';
// Never write raw TAP, token-bearing exceptions, test-user identifiers, credentials or environment values.
await writeFile(path.join(out,file), JSON.stringify(body,null,2)+'\n', {mode:0o600, flag:'wx'});
console.log('Informe privado: '+file);
process.exitCode = body.readyForReleaseReview ? 0 : 1;
