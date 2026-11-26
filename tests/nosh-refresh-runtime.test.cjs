'use strict';

const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const path = require('node:path');
const test = require('node:test');

test('refresh inventories verified workspace resources and respects Guard lifecycle ownership', () => {
  const result = spawnSync('python3', ['-B', path.join(__dirname, 'nosh-refresh-runtime.test.py')], {
    encoding: 'utf8', timeout: 30000,
  });
  assert.equal(result.error, undefined);
  assert.equal(result.status, 0, result.stdout + result.stderr);
});
