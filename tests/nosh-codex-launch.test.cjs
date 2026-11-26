const test = require('node:test');
const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const path = require('node:path');

test('image home, Codex launch generation, and per-session terminal contract', () => {
  const result = spawnSync('python3', ['-B', path.join(__dirname, 'nosh-codex-launch.test.py')], { encoding: 'utf8' });
  assert.equal(result.status, 0, result.stdout + result.stderr);
});
