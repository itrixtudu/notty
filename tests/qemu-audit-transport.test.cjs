'use strict';

const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const path = require('node:path');
const test = require('node:test');

test('persistent QEMU forwards only a host-owned audit capability', () => {
  const result = spawnSync('python3', [
    '-B', path.join(__dirname, 'qemu-audit-transport.test.py'),
  ], { encoding: 'utf8', timeout: 30000 });
  assert.equal(result.error, undefined, result.error?.message);
  assert.equal(result.status, 0, result.stdout + result.stderr);
});
