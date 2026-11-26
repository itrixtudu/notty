'use strict';

const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const path = require('node:path');
const test = require('node:test');

test('bundled Python modules preserve isolated imports and installation roots', () => {
  const result = spawnSync('python3', ['-B', path.join(__dirname, 'nosh-python-modules.test.py')], {
    encoding: 'utf8', timeout: 30000,
  });
  assert.equal(result.status, 0, result.stdout + result.stderr);
});
