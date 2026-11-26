'use strict';

const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const { pathToFileURL } = require('node:url');

const appRoot = path.resolve(__dirname, '..');

async function importModule(relativePath) {
  return import(pathToFileURL(path.join(appRoot, relativePath)).href);
}

function tempDir(t) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'nosh-audit-run-'));
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
  return directory;
}

async function unixServer(socketPath, mode = 0o660) {
  const server = net.createServer((socket) => socket.end());
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(socketPath, resolve);
  });
  fs.chmodSync(socketPath, mode);
  return server;
}

test('Guard accepts only the exact bounded collector readiness schema', async () => {
  const { validateCollectorReadiness } = await importModule(
    'lib/guardd/service.js',
  );
  const readiness = {
    schemaVersion: 1,
    kind: 'NoshCodexAuditCollectorReady',
    ready: true,
    cursorDurable: true,
    stats: { files: 1, records: 2, emitted: 2, malformed: 0, gaps: 0 },
  };

  assert.deepEqual(validateCollectorReadiness(readiness), readiness);
  assert.throws(
    () => validateCollectorReadiness({ ...readiness, extra: true }),
    /invalid schema/,
  );
  assert.throws(
    () => validateCollectorReadiness({ ...readiness, cursorDurable: false }),
    /durable readiness/,
  );
  assert.throws(
    () => validateCollectorReadiness({
      ...readiness,
      stats: { ...readiness.stats, records: -1 },
    }),
    /stat records is invalid/,
  );
});

test('runner installs only the exact Guard audit capability with invariant env', async (t) => {
  const root = tempDir(t);
  const socketPath = path.join(root, 'run.sock');
  const server = await unixServer(socketPath);
  t.after(() => new Promise((resolve) => server.close(resolve)));
  const {
    installAuditCapability,
    RUNNER_AUDIT_SOCKET,
    verifyAndRemoveAuditCapability,
  } = await importModule('lib/guardd/runner-spec.js');
  const uid = process.getuid();
  const gid = process.getgid();
  const runId = 'audit-run';
  const workspaceKey = crypto.createHash('sha256').update(root).digest('hex');
  const spec = {
    User: `${uid}:${gid}`,
    Env: [
      'NOSH_AUDIT_REQUIRED=false',
      'NOSH_AUDIT_SOCKET=/run/nosh-guardd.sock',
      'SAFE=value',
    ],
    HostConfig: { Binds: [`${root}:${root}:rw`] },
  };

  installAuditCapability(spec, { socketPath, runId, workspaceKey });

  assert.deepEqual(spec.HostConfig.Binds, [
    `${root}:${root}:rw`,
    `${socketPath}:${RUNNER_AUDIT_SOCKET}:ro`,
  ]);
  assert.ok(spec.Env.includes('NOSH_AUDIT_REQUIRED=true'));
  assert.ok(spec.Env.includes(`NOSH_AUDIT_RUN_ID=${runId}`));
  assert.ok(spec.Env.includes(`NOSH_AUDIT_SOCKET=${RUNNER_AUDIT_SOCKET}`));
  assert.ok(spec.Env.includes(`NOSH_AUDIT_WORKSPACE_KEY=${workspaceKey}`));
  assert.equal(
    spec.Env.filter((entry) => entry.startsWith('NOSH_AUDIT_SOCKET=')).length,
    1,
  );
  assert.doesNotMatch(spec.HostConfig.Binds.join('\n'), /nosh-guardd\.sock/);

  const inspected = {
    Config: { Env: spec.Env },
    Mounts: [
      { Type: 'bind', Source: root, Destination: root, RW: true },
      {
        Type: 'bind',
        Source: socketPath,
        Destination: RUNNER_AUDIT_SOCKET,
        RW: false,
      },
    ],
  };
  const sanitized = verifyAndRemoveAuditCapability(inspected, {
    socketPath,
    runId,
    workspaceKey,
  });
  assert.equal(sanitized.Mounts.length, 1);
  assert.equal(
    sanitized.Config.Env.some((entry) => entry.startsWith('NOSH_AUDIT_')),
    false,
  );
  assert.equal(inspected.Mounts.length, 2, 'verification must not mutate Docker inspection');
  assert.throws(
    () => verifyAndRemoveAuditCapability({
      ...inspected,
      Mounts: inspected.Mounts.map((mount) => (
        mount.Destination === RUNNER_AUDIT_SOCKET
          ? { ...mount, Source: '/run/nosh-guardd.sock' }
          : mount
      )),
    }, { socketPath, runId, workspaceKey }),
    /does not match its Guard capability/,
  );
});

test('Guard per-run audit server records readiness and is removed on close', async (t) => {
  const root = tempDir(t);
  const workspace = path.join(root, 'workspace');
  const stateDir = path.join(root, 'state');
  const socketDir = path.join(root, 'sockets');
  fs.mkdirSync(workspace, { mode: 0o700 });
  fs.mkdirSync(stateDir, { mode: 0o700 });
  const stat = fs.statSync(workspace, { bigint: true });
  const run = {
    runId: 'guard-audit-lifecycle',
    workspaceKey: crypto.createHash('sha256').update(workspace).digest('hex'),
    workspaceIdentity: { dev: String(stat.dev), ino: String(stat.ino) },
    workdir: workspace,
    mode: 'learn',
    workload: 'dev',
  };
  const events = [];
  const listenerOptions = [];
  const store = {
    root: stateDir,
    async readRun() { return run; },
  };
  const { GuardService } = await importModule('lib/guardd/service.js');
  const service = new GuardService({
    store,
    auditSocketDir: socketDir,
    auditLedger: {
      async append(event) {
        events.push(event);
        return { accepted: true, durable: true };
      },
    },
    listenAuditServer: async (options) => {
      listenerOptions.push(options);
      fs.mkdirSync(path.dirname(options.socketPath), { recursive: true, mode: 0o700 });
      const server = await unixServer(options.socketPath, options.socketMode);
      return { server, socketPath: options.socketPath };
    },
    docker: {},
    adapters: {},
    egress: {},
    scopedEgress: {},
  });

  const capability = await service.startAuditCapability(run);
  assert.equal(listenerOptions.length, 1);
  assert.equal(listenerOptions[0].socketMode, 0o660);
  assert.equal(listenerOptions[0].socketUid, Number(stat.uid));
  assert.equal(listenerOptions[0].socketGid, Number(stat.gid));
  assert.equal(fs.statSync(capability.socketPath).mode & 0o7777, 0o660);
  assert.deepEqual(
    events.map((event) => event.eventType),
    ['guard.run.preparing', 'guard.audit.ready'],
  );

  await service.closeAuditCapability(run, {
    eventType: 'guard.run.stopped',
    payload: { evidenceComplete: true },
  });
  assert.equal(fs.existsSync(capability.socketPath), false);
  assert.equal(events.at(-1).eventType, 'guard.run.stopped');
});

test('Guard fails audit capability setup closed before a workload can start', async (t) => {
  const root = tempDir(t);
  const workspace = path.join(root, 'workspace');
  fs.mkdirSync(workspace, { mode: 0o700 });
  const stat = fs.statSync(workspace, { bigint: true });
  const run = {
    runId: 'guard-audit-refused',
    workspaceKey: crypto.createHash('sha256').update(workspace).digest('hex'),
    workspaceIdentity: { dev: String(stat.dev), ino: String(stat.ino) },
    workdir: workspace,
    mode: 'learn',
    workload: 'dev',
  };
  const events = [];
  const { GuardService } = await importModule('lib/guardd/service.js');
  const service = new GuardService({
    store: {
      root: path.join(root, 'state'),
      async readRun() { return run; },
    },
    auditSocketDir: path.join(root, 'sockets'),
    auditLedger: {
      async append(event) {
        events.push(event);
        return { accepted: true, durable: true };
      },
    },
    listenAuditServer: async () => {
      throw new Error('listener unavailable');
    },
    docker: {},
    adapters: {},
    egress: {},
    scopedEgress: {},
  });

  await assert.rejects(
    service.startAuditCapability(run),
    /listener unavailable/,
  );
  assert.deepEqual(
    events.map((event) => event.eventType),
    ['guard.run.preparing', 'guard.audit.unavailable'],
  );
  assert.equal(service.auditServers.size, 0);
});

test('failed stop keeps the audit capability live for a possibly running workload', async () => {
  const { GuardService } = await importModule('lib/guardd/service.js');
  const run = {
    runId: 'guard-stop-failure',
    workspaceKey: 'a'.repeat(64),
    workspaceIdentity: { dev: '1', ino: '2' },
  };
  const events = [];
  let closes = 0;
  const service = Object.create(GuardService.prototype);
  service.store = {
    async findRun() { return run; },
  };
  service.pendingRunActions = new Set();
  service.runActionExclusive = async () => {
    throw Object.assign(new Error('Docker stop failed'), { code: 'DOCKER_STOP_FAILED' });
  };
  service.appendAuditEvent = async (_runId, event) => {
    events.push(event);
  };
  service.closeAuditCapability = async () => {
    closes += 1;
  };

  await assert.rejects(service.runAction(run.runId, 'stop'), /Docker stop failed/);
  assert.equal(closes, 0);
  assert.equal(events.at(-1).eventType, 'guard.run.stop-failed');
  assert.equal(service.pendingRunActions.has(run.runId), false);
});

test('failed quarantine containment keeps the audit capability live', async () => {
  const { GuardService } = await importModule('lib/guardd/service.js');
  const run = {
    runId: 'guard-quarantine-failure',
    workspaceKey: 'b'.repeat(64),
    workspaceIdentity: { dev: '3', ino: '4' },
    containerRemoved: false,
    containerPaused: false,
    quarantineActive: true,
  };
  const events = [];
  let closes = 0;
  const service = Object.create(GuardService.prototype);
  service.store = {
    async readRun() { return run; },
  };
  service.quarantineRunExclusive = async () => run;
  service.appendAuditEvent = async (_runId, event) => {
    events.push(event);
  };
  service.closeAuditCapability = async () => {
    closes += 1;
  };

  const quarantined = await service.quarantineRun(run, [{
    name: 'runtime-identity',
    code: 'RUNTIME_DRIFT',
  }]);
  assert.equal(quarantined, run);
  assert.equal(closes, 0);
  assert.equal(events.at(-1).eventType, 'guard.run.quarantine-failed');
});
