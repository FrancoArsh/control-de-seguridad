import test from 'node:test';
import assert from 'node:assert/strict';
import { assertApiOnly, mergeIndexes, rulesSha } from '../../scripts/rules-policy.mjs';

test('OBJ-01: una regla secundaria no puede conceder acceso directo', () => {
  const root = { rules: { '.read': false, '.write': false } };
  assert.doesNotThrow(() => assertApiOnly(root));
  const changed = structuredClone(root);
  changed.rules.example = { '$user': { '.read': true } };
  assert.throws(() => assertApiOnly(changed), /Direct client permission/);
});

test('OBJ-01: agregar índices anidados conserva los permisos originales', () => {
  const original = { rules: { '.read': false, '.write': false, staff: { '$role': { '.indexOn': 'first', '.write': false } } } };
  const requested = { rules: { staff: { '$role': { '.indexOn': ['second', 'first'] } } } };
  const { merged, additions } = mergeIndexes(original, requested);
  assert.deepEqual(additions, { 'staff/$role': ['second'] });
  assert.equal(merged.rules.staff.$role['.write'], false);
  assert.equal(original.rules.staff.$role['.indexOn'], 'first');
  const reordered = structuredClone(merged);
  reordered.rules.staff.$role['.indexOn'].reverse();
  assert.equal(rulesSha(reordered), rulesSha(merged));
});
