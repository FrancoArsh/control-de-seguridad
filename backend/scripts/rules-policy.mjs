import { createHash } from 'node:crypto';

export function stableRules(value, parent = '') {
  if (parent === '.indexOn') return [...new Set([].concat(value))].sort();
  if (!value || typeof value !== 'object' || Array.isArray(value)) return value;
  return Object.fromEntries(Object.keys(value).sort().map(key => [key, stableRules(value[key], key)]));
}

export function rulesSha(value) {
  return createHash('sha256').update(JSON.stringify(stableRules(value))).digest('hex');
}

export function assertApiOnly(document) {
  if (document?.rules?.['.read'] !== false || document.rules['.write'] !== false) {
    throw new Error('Root must explicitly deny client reads and writes.');
  }
  function visit(node, path) {
    for (const [key, child] of Object.entries(node)) {
      if ((key === '.read' || key === '.write') && child !== false) {
        throw new Error('Direct client permission at ' + path + '/' + key);
      }
      if (child && typeof child === 'object' && !Array.isArray(child)) visit(child, path + '/' + key);
    }
  }
  visit(document.rules, '/rules');
}

export function mergeIndexes(current, wanted) {
  const merged = structuredClone(current);
  const additions = {};
  function visit(node, trail) {
    for (const [key, child] of Object.entries(node)) {
      if (key === '.indexOn') {
        const existingNode = trail.reduce((obj, segment) => obj?.[segment], merged.rules);
        const has = existingNode?.[key] === undefined ? [] : [].concat(existingNode[key]);
        const extra = [].concat(child).filter(index => !has.includes(index));
        if (!extra.length) continue;
        const target = trail.reduce((obj, segment) => obj[segment] ??= {}, merged.rules);
        target[key] = [...has, ...extra];
        additions[trail.join('/')] = extra;
      } else if (!key.startsWith('.') && child && typeof child === 'object') visit(child, [...trail, key]);
    }
  }
  visit(wanted.rules, []);
  return { merged, additions };
}
