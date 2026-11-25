'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const path = require('node:path');
test('Codex resource boundaries, lifetime locks and persistent QEMU layout', () => {
  const result = spawnSync('python3', ['-B', path.join(__dirname, 'codex-state.test.py')], { encoding: 'utf8' });
  assert.equal(result.status, 0, result.stdout + result.stderr);
});
