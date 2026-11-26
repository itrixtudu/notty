'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const path = require('node:path');

test('isolated service pairs pin identities, separate namespaces, and fail closed', () => {
  const result = spawnSync('python3', ['-B', path.join(__dirname, 'nosh-runtime-pair.test.py')], {
    encoding: 'utf8', timeout: 30000,
  });
  assert.ifError(result.error);
  assert.equal(result.status, 0, result.stdout + result.stderr);
});
