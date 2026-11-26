'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const test = require('node:test');

test('Guard seeds its private shell home once and refuses symlink inputs or destinations', async (t) => {
  const { runtimeHomeBootstrapScript } = await import('../lib/guardd/runner-spec.js');
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'nosh-guard-home-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const home = path.join(root, 'home');
  fs.mkdirSync(home, { mode: 0o700 });
  const template = path.join(root, 'template');
  fs.writeFileSync(template, 'export NOSH_IMAGE_SHELL=ready\n');
  const run = source => spawnSync(process.execPath, ['-e', runtimeHomeBootstrapScript(), source],
    { encoding: 'utf8', env: { ...process.env, HOME: home } });
  const target = path.join(home, '.bashrc');
  const created = run(template);
  assert.equal(created.status, 0, created.stderr);
  assert.equal(fs.readFileSync(target, 'utf8'), fs.readFileSync(template, 'utf8'));
  assert.equal(fs.statSync(target).mode & 0o777, 0o600);
  fs.writeFileSync(target, '# customized inside this workload\n');
  assert.equal(run(template).status, 0);
  assert.equal(fs.readFileSync(target, 'utf8'), '# customized inside this workload\n');
  fs.unlinkSync(target);
  fs.symlinkSync(template, target);
  assert.notEqual(run(template).status, 0);
  assert.equal(fs.readFileSync(template, 'utf8'), 'export NOSH_IMAGE_SHELL=ready\n');
  fs.unlinkSync(target);
  const redirected = path.join(root, 'redirected');
  fs.symlinkSync(template, redirected);
  assert.notEqual(run(redirected).status, 0);
  assert.equal(fs.existsSync(target), false);
  const missing = run(path.join(root, 'missing'));
  assert.notEqual(missing.status, 0);
  assert.match(missing.stderr, /rebuild the image/);
  assert.equal(fs.existsSync(target), false);
});
