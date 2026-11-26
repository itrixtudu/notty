'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const path = require('node:path');

test('reinstall verifies ownership and dependencies, preserves user data, and resumes safely', () => {
  const result = spawnSync('python3', ['-B', path.join(__dirname, 'nosh-reinstall.test.py')], {
    encoding: 'utf8', timeout: 30000,
  });
  assert.ifError(result.error);
  assert.equal(result.status, 0, result.stdout + result.stderr);
});
