import { spawnSync } from 'node:child_process';
import { readFileSync, lstatSync, existsSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const repo = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const flags = process.argv.slice(2);
if (flags.some(flag => !['--remote-read', '--strict'].includes(flag))) {
  console.error('Uso: node backend/scripts/release-preflight.mjs [--remote-read] [--strict]');
  process.exit(2);
}
const git = (...cmd) => {
  const result = spawnSync('git', ['--no-optional-locks', ...cmd], {
    cwd: repo, encoding: 'utf8', timeout: 20000, maxBuffer: 8 * 1024 * 1024,
    windowsHide: true, env: { ...process.env, GIT_TERMINAL_PROMPT: '0', GCM_INTERACTIVE: 'never' }
  });
  if (result.status !== 0) throw new Error('Git no pudo comprobar ' + cmd[0]);
  return result.stdout;
};
const z = raw => raw.split('\0').filter(Boolean);
const file = rel => path.join(repo, rel);
const isSecretPath = rel => {
  const name = path.posix.basename(rel);
  if (/^\.env(?:$|\.)/i.test(name) && !/\.(sample|example|template)$/i.test(name)) return true;
  return /(^|[/\\])(?:backups?|recovery|evidence|evidencias|QRS|output|\.tmp)[/\\]|(?:serviceaccount[^/]*\.json|\.p(?:em|12|fx)|\.key|guards-created\.csv)$/i.test(rel);
};
const patterns = [
  ['private-key', /-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----/],
  ['google-service-account', /"type"\s*:\s*"service_account"[\s\S]{0,1800}"private_key"\s*:\s*"[^"]{24}/],
  ['github-token', /\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{35,})\b/],
  ['google-api-key', /\bAIza[A-Za-z0-9_-]{35}\b/],
  ['operational-email-review', /[A-Za-z0-9._%+-]+@(?:gmail\.com|inacap(?:mail)?\.cl)\b/i]
];
const branch = git('branch', '--show-current').trim();
const head = git('rev-parse', 'HEAD').trim();
const changed = z(git('diff', '--name-only', '-z', '--no-renames', 'HEAD'));
const staged = z(git('diff', '--cached', '--name-only', '-z', '--no-renames'));
const untracked = z(git('ls-files', '-z', '--others', '--exclude-standard'));
const tracked = z(git('ls-files', '-z'));
const current = [...new Set([...tracked, ...untracked])].sort();
const pending = new Set([...changed, ...staged, ...untracked]);
const alerts = [];
for (const name of current) {
  if (!existsSync(file(name))) continue;
  const state = pending.has(name) ? 'candidate' : 'baseline';
  if (isSecretPath(name)) {
    alerts.push({ name, state, reason: 'private-or-generated-path', blocking: true });
    continue;
  }
  if (!/\.(?:[cm]?[jts]s|json|md|txt|ya?ml|ps1|csv|env|html|css|sh)$/i.test(name)) continue;
  const stat = lstatSync(file(name));
  if (!stat.isFile() || stat.size > 1024 * 1024) {
    alerts.push({ name, state, reason: 'not-reviewed-automatically', blocking: true });
    continue;
  }
  const src = readFileSync(file(name), 'utf8');
  // Never print the matched value, context, or a secret configuration file's content.
  for (const [reason, regex] of patterns)
    if (regex.test(src) && name !== 'backend/scripts/release-preflight.mjs') alerts.push({ name, state, reason, blocking: true });
  if (state === 'candidate' && name === 'collect-evidence.ps1')
    alerts.push({ name, state, reason: 'unrelated-evidence-script-do-not-stage', blocking: true });
}
const localRefs = Object.fromEntries(['main','deploy/render-firebase','origin/main','origin/deploy/render-firebase']
  .map(ref => {
    try { return [ref, git('rev-parse', '--verify', ref).trim()]; }
    catch { return [ref, null]; }
  }));
const divergence = Object.fromEntries(['main','origin/main','origin/deploy/render-firebase'].map(ref => {
  if (!localRefs[ref]) return [ref, null];
  const [onlyRef, onlyHead] = git('rev-list','--left-right','--count',ref+'...HEAD').trim().split(/\s+/).map(Number);
  return [ref, { onlyRef, onlyHead }];
}));
let remoteRefs = null;
if (flags.includes('--remote-read')) {
  const origin = git('config', '--get', 'remote.origin.url').trim();
  if (!/^https:\/\/github\.com\/[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+(?:\.git)?$/.test(origin)) {
    console.error('Origen no apto para esta consulta pública.');
    process.exit(2);
  }
  remoteRefs = Object.fromEntries(git('ls-remote','--heads','origin','main','deploy/render-firebase').trim().split('\n')
    .filter(Boolean).map(line => {
      const [sha, name] = line.trim().split(/\s+/);
      return [name.replace('refs/heads/', ''), sha];
    }));
}
for (const name of staged) {
  if (isSecretPath(name)) {
    if (!alerts.some(a => a.name === name && a.state === 'candidate'))
      alerts.push({ name, state: 'index', reason: 'private-or-generated-path', blocking: true });
    continue;
  }
  if (!/\.(?:[cm]?[jts]s|json|md|txt|ya?ml|ps1|csv|env|html|css|sh)$/i.test(name)) continue;
  let indexed;
  try { indexed = git('show', ':' + name); }
  catch {
    // If deleted in the index and no working copy exists, it is not a new candidate.
    if (existsSync(file(name))) alerts.push({ name, state: 'index', reason: 'not-reviewed-automatically', blocking: true });
    continue;
  }
  for (const [reason, regex] of patterns)
    if (regex.test(indexed) && name !== 'backend/scripts/release-preflight.mjs')
      alerts.push({ name, state: 'index', reason, blocking: true });
}
const render = readFileSync(file('render.yaml'), 'utf8');
const manifest = {
  freeDeclared: /^\s*plan:\s*free\s*$/m.test(render),
  automaticDeployDisabled: /^\s*autoDeployTrigger:\s*["']?off["']?\s*$/m.test(render),
  node22: /key:\s*NODE_VERSION[\r\n]+\s*value:\s*["']?22\.x["']?\s*$/m.test(render),
  healthPath: /^\s*healthCheckPath:\s*\/health\s*$/m.test(render)
};
const result = { localOnly: true, stageChanged: false, deploymentAttempted: false, branch, head, localRefs, divergence, remoteRefs,
  counts: { tracked: tracked.length, changed: changed.length, staged: staged.length, untracked: untracked.length },
  changed, staged, untracked, reviewAlerts: alerts, manifest, readiness: 'manual-gated; scanner is not proof of secret absence' };
console.log(JSON.stringify(result, null, 2));
const blocked = alerts.some(a => a.blocking) || Object.values(manifest).some(v => !v) || branch !== 'deploy/render-firebase';
if (flags.includes('--strict') && blocked) process.exitCode = 1;
