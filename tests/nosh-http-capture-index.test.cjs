'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');

async function indexModule() {
  return import('../lib/guardd/http-capture-index.js');
}

function fixture(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'nosh-capture-index-'));
  const home = path.join(root, 'home');
  fs.mkdirSync(home, { mode: 0o700 });
  // An existing readable parent is safe; the index itself must be private.
  fs.mkdirSync(path.join(home, '.nosh'), { mode: 0o755 });
  fs.chmodSync(path.join(home, '.nosh'), 0o755);
  const user = { uid: process.getuid(), gid: process.getgid(), home };
  const flowRoot = path.join(root, 'profiles', 'http-capture', 'cold');
  const capture = {
    runId: 'capture-cold', phase: 'build', pass: 'cold', status: 'partial', policyEligible: false,
    flowPath: path.join(flowRoot, 'flows.mitm'), metadataPath: path.join(flowRoot, 'debug.ndjson'),
    gaps: ['private-body-truncated'],
  };
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  return { root, home, user, capture, options: { home, user } };
}

test('capture index is private, preserves diagnostics, and never overwrites a run', async t => {
  const { registerHttpCapture, readHttpCapture } = await indexModule();
  const current = fixture(t);
  await registerHttpCapture(current.capture, current.options);
  const directory = path.join(current.home, '.nosh', 'http-captures');
  const record = path.join(directory, 'capture-cold.json');
  assert.equal(fs.statSync(directory).mode & 0o777, 0o700);
  assert.equal(fs.statSync(record).mode & 0o777, 0o600);
  assert.deepEqual(await readHttpCapture('capture-cold', current.options), {
    schemaVersion: 1, ...current.capture,
  });
  await assert.rejects(registerHttpCapture(current.capture, current.options), { code: 'EEXIST' });
  await assert.rejects(readHttpCapture('../capture-cold', current.options), /run ID is invalid/);
  fs.chmodSync(record, 0o644);
  await assert.rejects(readHttpCapture('capture-cold', current.options), /record is unsafe/);
  fs.chmodSync(record, 0o600);
  fs.linkSync(record, path.join(current.root, 'second-link'));
  await assert.rejects(readHttpCapture('capture-cold', current.options), /record is unsafe/);
});

test('capture index rejects symlinked storage and invalid capture paths', async t => {
  const { registerHttpCapture, readHttpCapture } = await indexModule();
  const current = fixture(t);
  const directory = path.join(current.home, '.nosh', 'http-captures');
  const other = path.join(current.root, 'other');
  fs.mkdirSync(other, { mode: 0o700 });
  fs.symlinkSync(other, directory);
  await assert.rejects(registerHttpCapture(current.capture, current.options), /without symlinks/);
  fs.unlinkSync(directory);
  await registerHttpCapture(current.capture, current.options);
  const record = path.join(directory, 'capture-cold.json');
  for (const overrides of [
    { runId: 'different-run' }, { schemaVersion: 2 }, { phase: 'other' },
    { flowPath: '/etc/passwd' }, { flowPath: 'http-capture/flows.mitm' },
  ]) {
    fs.writeFileSync(record, JSON.stringify({ schemaVersion: 1, ...current.capture, ...overrides }));
    await assert.rejects(readHttpCapture('capture-cold', current.options), /identity is invalid/);
  }
  fs.unlinkSync(record);
  fs.writeFileSync(path.join(other, 'capture.json'), JSON.stringify({ schemaVersion: 1, ...current.capture }), { mode: 0o600 });
  fs.symlinkSync(path.join(other, 'capture.json'), record);
  await assert.rejects(readHttpCapture('capture-cold', current.options), { code: 'ELOOP' });
});

test('runtime viewer authorization binds daemon receipt to run, caller, and exact paths', async t => {
  const { authorizeRuntimeCapture } = await indexModule();
  const current = fixture(t);
  const runId = 'runtime-capture';
  const root = path.join(current.root, 'evidence', runId, 'http-capture');
  fs.mkdirSync(root, { recursive: true, mode: 0o700 });
  const capture = {
    runId, phase: 'dev', flowPath: path.join(root, 'flows.mitm'), metadataPath: path.join(root, 'debug.ndjson'),
  };
  const receipt = path.join(root, 'capture-owner.json');
  const owner = {
    schemaVersion: 1, runId, phase: capture.phase, ownerUid: current.user.uid, ownerGid: current.user.gid,
    flowPath: capture.flowPath, metadataPath: capture.metadataPath,
  };
  fs.writeFileSync(receipt, JSON.stringify(owner), { mode: 0o600 });
  if (process.getuid() !== 0) {
    await assert.rejects(authorizeRuntimeCapture(capture, current.options), /private daemon artifact/);
    return;
  }
  await authorizeRuntimeCapture(capture, current.options);
  // A workspace may use a shared group other than the owner's primary group.
  fs.writeFileSync(receipt, JSON.stringify({ ...owner, ownerGid: current.user.gid + 1 }));
  await authorizeRuntimeCapture(capture, current.options);
  fs.writeFileSync(receipt, JSON.stringify(owner));
  await assert.rejects(authorizeRuntimeCapture({ ...capture, runId: 'another-run' }, current.options), /bind its evidence run/);
  await assert.rejects(authorizeRuntimeCapture({ ...capture, metadataPath: path.join(current.root, 'debug.ndjson') }, current.options), /bind its evidence run/);
  await assert.rejects(authorizeRuntimeCapture(capture, {
    user: { ...current.user, uid: current.user.uid + 1 },
  }), /does not belong to the invoking user/);
  await assert.rejects(authorizeRuntimeCapture({ ...capture, phase: 'run' }, current.options), /does not belong/);
  fs.writeFileSync(receipt, JSON.stringify({ ...owner, flowPath: '/different/http-capture/flows.mitm' }));
  await assert.rejects(authorizeRuntimeCapture(capture, current.options), /does not belong/);
  fs.writeFileSync(receipt, JSON.stringify(owner));
  fs.chmodSync(receipt, 0o644);
  await assert.rejects(authorizeRuntimeCapture(capture, current.options), /private daemon artifact/);
});

test('elevated viewer cannot use a forged build phase to bypass runtime ownership', async () => {
  const { commandCapture } = await import('../lib/guardd/cli/guard.mjs');
  let opened = false;
  await assert.rejects(commandCapture(['open', 'capture-cold'], {
    getuid: () => 0,
    invokingUser: { uid: 1000 },
    readHttpCapture: async () => ({
      runId: 'capture-cold', phase: 'build',
      flowPath: '/var/lib/nosh-guard/evidence/other-run/http-capture/flows.mitm',
    }),
    managedHttpViewerOptions: async () => { opened = true; },
  }), /without sudo/);
  assert.equal(opened, false);
});

test('runtime viewer checks daemon ownership before opening the archive', async () => {
  const { commandCapture } = await import('../lib/guardd/cli/guard.mjs');
  let opened = false;
  await assert.rejects(commandCapture(['open', 'runtime-capture'], {
    getuid: () => 0,
    invokingUser: { uid: 1000 },
    readHttpCapture: async () => ({ runId: 'runtime-capture', phase: 'run' }),
    authorizeRuntimeCapture: async () => { throw new Error('owner mismatch'); },
    managedHttpViewerOptions: async () => { opened = true; },
  }), /owner mismatch/);
  assert.equal(opened, false);
});
