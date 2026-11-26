const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

test('native descriptor traversal rejects path escapes and nested mounts', () => {
  const result = spawnSync('python3', ['-B', path.join(__dirname, 'nosh-session-traversal.test.py')], { encoding: 'utf8' });
  assert.equal(result.status, 0, result.stdout + result.stderr);
});
