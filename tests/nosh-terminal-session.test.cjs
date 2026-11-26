'use strict';

const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const path = require('node:path');
const test = require('node:test');

test('interactive launcher restores terminal modes after exit and crash', () => {
  const result = spawnSync('python3', ['-B', path.join(__dirname, 'nosh-terminal-session.test.py')], {
    encoding: 'utf8', timeout: 30000,
  });
  assert.equal(result.error, undefined);
  assert.equal(result.status, 0, result.stdout + result.stderr);
});
