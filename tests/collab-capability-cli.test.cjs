'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const test = require('node:test');
const { createCapabilityStore } = require('../lib/collab/capabilities.cjs');

test('operator helper provisions only scoped workload credentials and returns metadata, then revokes', t => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'collab-issue-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const env = { PATH: process.env.PATH, NOTTY_WORKDIR: '/logical/workspace',
    NOTTY_SERVICE_STATE_DIR: path.join(root, 'state'), NOTTY_CLIENT_RUNTIME_DIR: path.join(root, 'clients') };
  const run = (...args) => spawnSync(process.execPath,
    [path.resolve(__dirname, '../scripts/collab-capability-cli.mjs'), ...args], { env, encoding: 'utf8' });
  const issued = run('issue', '--agent', 'external-review', '--channel', 'review');
  assert.equal(issued.status, 0, issued.stderr);
  const metadata = JSON.parse(issued.stdout);
  const credential = JSON.parse(fs.readFileSync(metadata.credentialFile));
  assert.equal(fs.statSync(metadata.credentialFile).mode & 0o777, 0o600);
  assert.ok(!issued.stdout.includes(credential.token));
  const store = createCapabilityStore({ stateDir: path.join(env.NOTTY_SERVICE_STATE_DIR, 'collab'), workspaceRoot: env.NOTTY_WORKDIR });
  t.after(() => store.close());
  assert.equal(store.authenticate(credential.token).role, 'agent');
  assert.deepEqual(store.authenticate(credential.token).channels, ['review']);
  assert.deepEqual(store.authenticate(credential.token).tmuxWrite, []);
  assert.notEqual(run('issue', '--agent', 'external-review').status, 0);
  assert.notEqual(run('issue', '--agent', 'bad', '--role', 'operator').status, 0);
  assert.ok(!run('list').stdout.includes(credential.token));
  assert.equal(run('revoke', '--principal', metadata.principalId).status, 0);
  assert.ok(!fs.existsSync(metadata.credentialFile));
  assert.throws(() => store.authenticate(credential.token), /revoked/);
});
