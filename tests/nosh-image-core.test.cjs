const test = require('node:test');
const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const path = require('node:path');

test('image-build contracts, snapshots, artifacts, execution and import', () => {
  const result = spawnSync('python3', ['-B', path.join(__dirname, 'nosh-image-core.test.py')], {
    encoding: 'utf8', timeout: 30000,
  });
  assert.equal(result.status, 0, `${result.stdout}\n${result.stderr}`);
});
