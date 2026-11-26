const test = require('node:test');
const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const path = require('node:path');

test('launch diagnostic transport, redaction and bounded report', () => {
  const result = spawnSync('python3', ['-B', path.join(__dirname, 'nosh-launch-diagnostics.test.py')], { encoding: 'utf8' });
  assert.equal(result.status, 0, result.stdout + result.stderr);
});

test('shell launch and source selection explain failures', () => {
  const result = spawnSync('python3', ['-B', path.join(__dirname, 'nosh-shell-diagnostics.test.py')], { encoding: 'utf8' });
  assert.equal(result.status, 0, result.stdout + result.stderr);
});
