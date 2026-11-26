'use strict';

const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const path = require('node:path');
const test = require('node:test');

test('profile matrix replay, result integrity, denial evidence, and cleanup', () => {
  const result = spawnSync('python3', ['-B', path.join(__dirname, 'profile-matrix.test.py')], {
    encoding: 'utf8', timeout: 30000,
  });
  assert.equal(result.error, undefined, result.error?.message);
  assert.equal(result.status, 0, result.stdout + result.stderr);
});
