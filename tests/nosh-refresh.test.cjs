'use strict';
const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const path = require('node:path');
const test = require('node:test');

test('refresh preserves scope and resumes interruption using fixture state', () => {
  const result = spawnSync('python3', ['-B', path.join(__dirname, 'nosh-refresh.test.py')], {
    encoding: 'utf8', timeout: 60000,
  });
  assert.equal(result.status, 0, result.stdout + result.stderr);
});
