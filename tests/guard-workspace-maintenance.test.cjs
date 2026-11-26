'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const http = require('node:http');
const test = require('node:test');
const { pathToFileURL } = require('node:url');
const root = path.resolve(__dirname, '..');
const load = (name) => import(pathToFileURL(path.join(root, 'lib/guardd', name)).href);

async function fixture(t, overrides = {}) {
  const { WorkspaceMaintenance } = await load('workspace-maintenance.js');
  const directory = await fs.mkdtemp(path.join(os.tmpdir(), 'workspace-flush-'));
  t.after(() => fs.rm(directory, { recursive: true, force: true }));
  const workspace = path.join(directory, 'project');
  await fs.mkdir(workspace);
  const calls = [];
  const dependencies = {
    activationStore: (options) => ({ async clearCurrent({ dryRun }) {
      calls.push(['activation', options.workspaceKey, dryRun]); return { changed: false }; } }),
    tools: async (_workspace, { dryRun }) => { calls.push(['tools', dryRun]); return { changed: false }; },
    baselines: { async archiveWorkspace(_key, { dryRun }) { calls.push(['baselines', dryRun]); return { changed: false }; } },
    ...overrides,
  };
  const stateDir = path.join(directory, 'guard');
  return { workspace, directory, stateDir, calls, dependencies,
    manager: new WorkspaceMaintenance(stateDir, dependencies), WorkspaceMaintenance };
}

test('workspace dry-run is read-only and active runs prevent destructive work', async (t) => {
  const { manager, workspace, calls } = await fixture(t);
  const runs = async () => [{ runId: 'live', workdir: workspace, status: 'running' }];
  const result = await manager.flush({ workdir: workspace, dryRun: true }, { runs });
  assert.deepEqual(result.blocked, [{ runId: 'live', status: 'running' }]);
  assert.equal(result.reservation, null);
  await assert.rejects(fs.stat(manager.root), { code: 'ENOENT' });
  calls.length = 0;
  await assert.rejects(manager.flush({ workdir: workspace }, { runs }), /Stop affected/);
  assert.deepEqual(calls, []);
});

test('workspace flush persists reservation across restart, retries, then releases', async (t) => {
  const { manager, workspace, WorkspaceMaintenance, dependencies, stateDir } = await fixture(t);
  const receipt = await manager.flush({ workdir: workspace });
  assert.match(receipt.reservation, /^[a-f0-9]{64}$/);
  const restarted = new WorkspaceMaintenance(stateDir, dependencies);
  await assert.rejects(restarted.withAdmission(workspace, () => assert.fail('launched')), /reserved for refresh/);
  assert.equal((await restarted.status(workspace)).record.reservation, receipt.reservation);
  assert.deepEqual(await restarted.flush({ workdir: workspace, reservation: receipt.reservation }), receipt);
  await assert.rejects(restarted.release(workspace, 'f'.repeat(64)), /does not match/);
  assert.equal((await restarted.release(workspace, receipt.reservation)).released, true);
  assert.equal(await restarted.withAdmission(workspace, () => 7), 7);
  assert.equal((await restarted.release(workspace, receipt.reservation)).released, false);
});

test('caller-owned reservation is retryable and releasable without flushing authority', async (t) => {
  const { manager, workspace, calls, stateDir, WorkspaceMaintenance, dependencies } = await fixture(t);
  const token = crypto.randomUUID().replaceAll('-', '');
  const reserved = await manager.reserve(workspace, token);
  assert.equal(reserved.reservation, token);
  assert.equal(reserved.record.flushStarted, false);
  assert.deepEqual(calls, []);
  assert.deepEqual(await manager.reserve(workspace, token), reserved);
  await assert.rejects(manager.reserve(workspace, 'd'.repeat(32)), /another refresh/);
  const restarted = new WorkspaceMaintenance(stateDir, dependencies);
  await assert.rejects(restarted.withAdmission(workspace, () => true), /reserved/);
  assert.equal((await restarted.release(workspace, token)).released, true);
  assert.deepEqual(calls, []);
});

test('reserved workspace can flush with UUID token and preserve reservation until release', async (t) => {
  const { manager, workspace } = await fixture(t);
  const token = crypto.randomUUID().replaceAll('-', '');
  await manager.reserve(workspace, token);
  const receipt = await manager.flush({ workdir: workspace, reservation: token });
  assert.equal(receipt.reservation, token);
  assert.equal((await manager.status(workspace)).record.flushStarted, true);
  await manager.release(workspace, token);
});

test('installation reservation blocks unseen workspaces and survives daemon restart', async (t) => {
  const { manager, workspace, directory, stateDir, WorkspaceMaintenance, dependencies } = await fixture(t);
  const token = crypto.randomUUID().replaceAll('-', '');
  const result = await manager.reserve(workspace, token, { allWorkspaces: true });
  assert.equal(result.installation.reservation, token);
  const other = path.join(directory, 'other'); await fs.mkdir(other);
  const restarted = new WorkspaceMaintenance(stateDir, dependencies);
  await assert.rejects(restarted.withAdmission(other, () => assert.fail('launched')), /installation refresh/);
  await assert.rejects(restarted.withAdmission(null, () => assert.fail('launched')), /installation refresh/);
  await assert.rejects(restarted.reserve(other, 'd'.repeat(32)), /another refresh/);
  await assert.rejects(restarted.flush({ workdir: other, reservation: token }), /another refresh/);
  assert.equal((await restarted.status(other)).installation.reservation, token);
  await restarted.release(workspace, token);
  assert.equal(await restarted.withAdmission(other, () => 1), 1);
  assert.equal((await restarted.status(workspace)).installation, null);
});

test('installation reservation rejects launches already pending in an unrelated workspace', async (t) => {
  const { manager, workspace, directory } = await fixture(t);
  const other = path.join(directory, 'other'); await fs.mkdir(other);
  let release, entered;
  const ready = new Promise((resolve) => { entered = resolve; });
  const pending = manager.withAdmission(other, async () => {
    entered(); await new Promise((resolve) => { release = resolve; });
  });
  await ready;
  await assert.rejects(manager.reserve(workspace, 'c'.repeat(32), { allWorkspaces: true }), /active launch/);
  release(); await pending;
  assert.equal((await manager.status(workspace)).installation, null);
});

test('installation reservation refuses active and quarantined builds before creating any marker', async (t) => {
  const { manager, workspace } = await fixture(t);
  for (const status of ['preparing', 'sensors-ready', 'building', 'quarantined']) {
    await assert.rejects(manager.reserve(workspace, 'a'.repeat(32), { allWorkspaces: true,
      builds: async () => [{ runId: 'other-build', status, workspace: { path: '/elsewhere' } }] }),
    (error) => error.code === 'GUARD_WORKSPACE_MAINTENANCE'
      && error.message.includes(`other-build (${status})`));
    assert.equal((await manager.status(workspace)).record, null);
    assert.equal((await manager.status(workspace)).installation, null);
  }
  await assert.rejects(manager.reserve(workspace, 'a'.repeat(32), { allWorkspaces: true,
    builds: async () => [{ runId: 'quarantined-failure', status: 'failed', quarantineActive: true }] }),
  /quarantined-failure/);
  assert.equal(await manager.withAdmission(workspace, () => 1), 1);
});

test('pending starts and in-flight flush exclude each other only for the selected workspace', async (t) => {
  const { manager, workspace, directory } = await fixture(t);
  let entered;
  const ready = new Promise((resolve) => { entered = resolve; });
  let release;
  const pending = manager.withAdmission(workspace, async () => {
    entered(); await new Promise((resolve) => { release = resolve; });
  });
  await ready;
  await assert.rejects(manager.flush({ workdir: workspace }), /active launch/);
  release(); await pending;
  await manager.flush({ workdir: workspace });
  const other = path.join(directory, 'other'); await fs.mkdir(other);
  assert.equal(await manager.withAdmission(other, () => 'allowed'), 'allowed');
});

test('partial failure retains recoverable reservation and cannot release until retry completes', async (t) => {
  let fail = true;
  const { manager, workspace } = await fixture(t, { tools: async () => {
    if (fail) throw new Error('synthetic tool failure'); return { changed: false };
  } });
  await assert.rejects(manager.flush({ workdir: workspace }), /synthetic tool failure/);
  const record = (await manager.status(workspace)).record;
  assert.equal(record.complete, false);
  await assert.rejects(manager.release(workspace, record.reservation), /incomplete/);
  fail = false;
  await manager.flush({ workdir: workspace, reservation: record.reservation });
  assert.equal((await manager.release(workspace, record.reservation)).released, true);
});

test('eBPF clear preserves replay history and imports while advancing grant set only once', async (t) => {
  const { EbpfActivationStore } = await load('ebpf-activation-store.js');
  const { stableStringify } = await import(pathToFileURL(path.join(root, 'lib/guard/stable.js')).href);
  const directory = await fs.mkdtemp(path.join(os.tmpdir(), 'ebpf-flush-'));
  t.after(() => fs.rm(directory, { recursive: true, force: true }));
  const store = new EbpfActivationStore({ stateRoot: path.join(directory, 'state'), workspaceKey: 'a'.repeat(64) });
  const initial = await store.initialize();
  const { stateDigest, ...unsigned } = initial;
  unsigned.current = { workspaceKey: 'a'.repeat(64), nonce: 'retained' };
  unsigned.usedGrants = [{ nonce: 'retained' }];
  const seeded = { ...unsigned, stateDigest: 'sha256:' + crypto.createHash('sha256').update(stableStringify(unsigned)).digest('hex') };
  await fs.writeFile(store.statePath, JSON.stringify(seeded), { mode: 0o600 });
  await fs.writeFile(path.join(store.importsDir, 'retain'), 'evidence');
  assert.equal((await store.clearCurrent({ dryRun: true })).changed, true);
  assert.ok((await store.readState()).current);
  const result = await store.clearCurrent();
  const after = await store.readState();
  assert.equal(after.current, null);
  assert.notEqual(after.activeGrantSetDigest, initial.activeGrantSetDigest);
  assert.deepEqual(after.usedGrants, seeded.usedGrants);
  assert.equal(await fs.readFile(path.join(store.importsDir, 'retain'), 'utf8'), 'evidence');
  assert.equal((await store.clearCurrent()).changed, false);
  assert.equal((await store.readState()).activeGrantSetDigest, result.activeGrantSetDigest);
  const operationId = 'e'.repeat(64);
  const inactiveFlush = await store.clearCurrent({ operationId });
  assert.equal(inactiveFlush.changed, true);
  assert.notEqual(inactiveFlush.activeGrantSetDigest, result.activeGrantSetDigest);
  assert.equal((await store.clearCurrent({ operationId })).changed, false);
  assert.equal((await store.readState()).activeGrantSetDigest, inactiveFlush.activeGrantSetDigest);
});

test('workspace CLI forwards exact scope and always emits a JSON receipt', async () => {
  const { commandWorkspace } = await load('cli/guard.mjs');
  const calls = []; let printed;
  await commandWorkspace(['flush', '--workdir', '/project', '--dry-run'], {
    geteuid: () => 0, client: { async workspace(operation, input) { calls.push([operation, input]); return { dryRun: true }; } },
    print: (value) => { printed = value; },
  });
  assert.deepEqual(calls, [['flush', { workdir: '/project', dryRun: true }]]);
  assert.deepEqual(printed, { dryRun: true });
  await commandWorkspace(['reserve', '--workdir', '/project', '--reservation', 'a'.repeat(32), '--all-workspaces'], {
    geteuid: () => 0, client: { async workspace(operation, input) { calls.push([operation, input]); return {}; } }, print() {},
  });
  assert.deepEqual(calls[1], ['reserve', { workdir: '/project', reservation: 'a'.repeat(32), allWorkspaces: true }]);
});

test('baseline flush archives only the selected workspace and is idempotent', async (t) => {
  const { ExecutableBaselineStore } = await load('executable-baseline.js');
  const directory = await fs.mkdtemp(path.join(os.tmpdir(), 'baseline-flush-'));
  t.after(() => fs.rm(directory, { recursive: true, force: true }));
  const store = new ExecutableBaselineStore({ stateDir: directory });
  const document = { schemaVersion: 1, apiVersion: 'notty.dev/v1alpha1', kind: 'NoshExecutableBaseline',
    createdAt: '2026-10-01T00:00:00.000Z', reviewedAt: '2026-10-01T00:00:00.000Z', reviewer: 'test',
    acknowledged: true, workspaceKey: 'a'.repeat(64), imageDigest: 'sha256:' + 'b'.repeat(64),
    sourceInventoryDigest: 'sha256:' + 'c'.repeat(64), mode: 'observe-and-alert', enforcing: false,
    executables: ['/bin/bash'] };
  await store.activate(document);
  await store.activate({ ...document, workspaceKey: 'd'.repeat(64) });
  const planned = await store.archiveWorkspace(document.workspaceKey, { dryRun: true });
  assert.equal(planned.files.length, 1);
  assert.ok(await store.loadActive(document));
  const result = await store.archiveWorkspace(document.workspaceKey);
  assert.equal(result.changed, true);
  assert.equal(await store.loadActive(document), null);
  assert.deepEqual(JSON.parse(await fs.readFile(result.files[0].archive, 'utf8')), document);
  assert.ok(await store.loadActive({ ...document, workspaceKey: 'd'.repeat(64) }));
  assert.equal((await store.archiveWorkspace(document.workspaceKey)).changed, false);
});

test('runtime admission and build HTTP admission honor the same retained reservation', async (t) => {
  const { manager, workspace, stateDir } = await fixture(t);
  const { GuardService } = await load('service.js');
  const { GuardClient } = await load('client.js');
  const { createGuardServer } = await load('server.js');
  const runtime = new GuardService({ stateDir, workspaceMaintenance: manager, auditLedger: null });
  runtime.startRunAdmitted = async () => ({ admitted: true });
  assert.deepEqual(await runtime.startRun({ workdir: workspace }), { admitted: true });
  const service = { workspaceMaintenance: manager, auditLedger: null,
    async initialize() {}, async listRuns() { return []; }, health() { return { ok: true }; },
    docker: { async inspectContainer() { assert.fail('there are no runs'); } } };
  let builds = 0;
  const buildService = { async initialize() {}, async listRuns() { return []; },
    async begin() { builds++; return { admitted: true }; } };
  const { server } = await createGuardServer({ service, buildService, auditLedger: null, watchdogIntervalMs: 0 });
  t.after(() => new Promise((resolve) => server.close(resolve)));
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const client = new GuardClient({ requestImpl(options, callback) {
    const forwarded = { ...options }; delete forwarded.socketPath;
    return http.request({ ...forwarded, hostname: '127.0.0.1', port: server.address().port }, callback);
  } });
  const receipt = await client.workspace('flush', { workdir: workspace });
  await assert.rejects(runtime.startRun({ workdir: workspace }), { code: 'GUARD_WORKSPACE_MAINTENANCE' });
  await assert.rejects(client.startBuildRun({ workdir: workspace }), { code: 'GUARD_WORKSPACE_MAINTENANCE' });
  assert.equal(builds, 0);
  const status = await client.workspace('status', { workdir: workspace });
  assert.equal(status.record.reservation, receipt.reservation);
  await client.workspace('release', { workdir: workspace, reservation: receipt.reservation });
  assert.deepEqual(await client.startBuildRun({ workdir: workspace }), { admitted: true });
  assert.equal(builds, 1);
});
