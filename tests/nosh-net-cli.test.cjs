'use strict';

const assert = require('node:assert/strict');
const { EventEmitter } = require('node:events');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const { pathToFileURL } = require('node:url');

const appRoot = path.resolve(__dirname, '..');

async function cliModule() {
  return import(
    pathToFileURL(path.join(appRoot, 'scripts', 'nosh-guard.mjs')).href
  );
}

function fixture(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'notty-net-cli-'));
  const workdir = path.join(root, 'workspace');
  const evidenceDir = path.join(root, 'evidence', 'learn-run');
  fs.mkdirSync(workdir);
  fs.mkdirSync(evidenceDir, { recursive: true });
  const manifestPath = path.join(evidenceDir, 'evidence-manifest.json');
  fs.writeFileSync(manifestPath, JSON.stringify({
    apiVersion: 'notty.dev/v1alpha1',
    kind: 'NoshSecurityEvidenceManifest',
    runId: 'learn-run',
    mode: 'egress-learn',
    complete: true,
  }));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  return { root, workdir, manifestPath };
}

function fakeRegistry(initial = null) {
  let state = initial;
  return {
    async initialize() {},
    async readWorkspace() {
      return state;
    },
    async setLatestCandidate(workdir, reference) {
      state ||= {
        canonicalPath: workdir,
        workspaceKey: 'a'.repeat(64),
        latestCandidate: null,
        approved: null,
        audits: [],
        lastLaunch: null,
      };
      state.latestCandidate = reference;
    },
    async setApproved(workdir, reference) {
      state ||= {
        canonicalPath: workdir,
        workspaceKey: 'a'.repeat(64),
        latestCandidate: null,
        approved: null,
        audits: [],
        lastLaunch: null,
      };
      state.approved = reference;
    },
    async recordAudit(workdir, audit) {
      state.audits.push(audit);
    },
    async recordLastLaunch(workdir, launch) {
      state.lastLaunch = launch;
    },
    state() {
      return state;
    },
  };
}

function attachment(runId, workdir) {
  return {
    runId,
    name: 'nosh-workspace-deadbeef',
    status: 'running',
    containerId: 'a'.repeat(64),
    imageDigest: `sha256:${'b'.repeat(64)}`,
    imageReference: `sha256:${'b'.repeat(64)}`,
    workdir,
    attachment: {
      validated: true,
      containerId: 'a'.repeat(64),
      dockerSocket: '/run/docker-test.sock',
      adapters: [{ name: 'nosh-l4', required: true, ok: true }],
    },
  };
}

test('net learn owns shell finalization, compilation, registration, and removal', async (t) => {
  const { executeNetCommand } = await cliModule();
  const { canonicalNetworkInput } = await import('../lib/guardd/network-inputs.js');
  const hash = value => `sha256:${require('node:crypto').createHash('sha256').update(value).digest('hex')}`;
  const current = fixture(t);
  const inputRecord = { kind: 'NoshPolicyInput', schemaVersion: 1, type: 'net', name: 'BASE-NET',
    revision: 'one', rules: [{ destination: 'login.example.test', protocol: 'tcp', ports: [443],
      action: 'allow', direction: 'egress', topology: 'external' }], includes: [], provenance: [{ kind: 'manual' }] };
  inputRecord.digest = hash(canonicalNetworkInput(inputRecord));
  const inputRef = { type: inputRecord.type, name: inputRecord.name, revision: inputRecord.revision, digest: inputRecord.digest };
  const inputBytes = `${canonicalNetworkInput({ kind: 'NoshNetworkReviewInput', schemaVersion: 1,
    inputs: [inputRef], library: { kind: 'NoshPolicyLibraryExport', schemaVersion: 1,
      authority: 'review-only', inputs: [inputRecord] } })}\n`;
  const inputPath = path.join(current.root, 'input.json');
  fs.writeFileSync(inputPath, inputBytes, { mode: 0o600 });
  const inputDigest = hash(inputBytes);
  const registry = fakeRegistry();
  const calls = [];
  const started = attachment('learn-run', current.workdir);
  const client = {
    async startRun(request) {
      calls.push(['start', request.mode]);
      return started;
    },
    async action(identifier, action) {
      calls.push([action, identifier]);
      if (action === 'attach') return started;
      if (action === 'stop') {
        return {
          ...started,
          evidenceManifest: current.manifestPath,
        };
      }
      return { runId: identifier, status: 'removed' };
    },
  };

  const status = await executeNetCommand('learn', { agents: 'none',
    workdir: current.workdir,
    image: 'nosh',
    'no-collab': true,
    'no-start-app': true,
    'net-input': `${inputPath}@${inputDigest}`,
  }, {
    client,
    registry,
    interactive: true,
    geteuid: () => 0,
    spawnSyncImpl: () => ({ status: 4, signal: null }),
    loadEvidenceInputs: async () => ({
      records: [],
      runProvenance: [],
      ingestion: {},
    }),
    compileNetworkArtifact: () => ({
      spec: {
        egress: [{ destination: 'registry.example', protocol: 'tcp', ports: [443] }],
        unresolvedObservations: [],
      },
    }),
    createCandidate: async (input) => {
      assert.equal(input.launchConfig.networkInputDigest, inputDigest);
      assert.deepEqual(input.launchConfig.networkInputs, [inputRef]);
      const importedRule = input.rules.find(rule => rule.destination === 'login.example.test');
      assert.equal(importedRule.observations[0].authority, 'review-only');
      assert.equal(importedRule.observations[0].input.digest, inputRecord.digest);
      return ({
      revision: input.runId,
      directory: path.join(current.root, 'profiles', input.runId),
      workspaceKey: 'a'.repeat(64),
      profile: {
        metadata: { createdAt: '2026-08-08T00:00:00.000Z' },
        spec: { target: { imageDigest: input.imageDigest } },
      },
      artifacts: { 'egress-policy.json': `sha256:${'c'.repeat(64)}` },
      });
    },
    mirrorWriter: () => current.root,
  });

  assert.equal(status, 4);
  assert.deepEqual(calls.map((entry) => entry[0]), [
    'start',
    'attach',
    'stop',
    'rm',
  ]);
  assert.equal(registry.state().latestCandidate.revision, 'learn-run');
  assert.equal(registry.state().lastLaunch.mode, 'egress-learn');
  assert.equal(
    registry.state().lastLaunch.profileDirectory,
    registry.state().latestCandidate.directory,
  );
});

test('paired learning exports each role separately without sharing workload network inputs or homes', async t => {
  const { executeNetCommand } = await cliModule();
  const current = fixture(t);
  const registry = fakeRegistry();
  const serviceRegistry = fakeRegistry();
  const created = [];
  const mirrors = [];
  const pairDigest = `sha256:${'c'.repeat(64)}`;
  const policy = { roles: { service: { services: ['collab', 'notty-mcp'] } } };
  const started = { ...attachment('learn-run', current.workdir),
    roleBinding: { role: 'workload', pairDigest },
    pair: { pairId: 'pair-fixture', role: 'workload', policy } };
  started.pairService = { ...attachment('service-run', current.workdir),
    imageDigest: `sha256:${'d'.repeat(64)}`, imageReference: `sha256:${'d'.repeat(64)}`,
    roleBinding: { role: 'service', pairDigest },
    pair: { pairId: 'pair-fixture', role: 'service', policy } };
  const serviceManifest = path.join(current.root, 'service-manifest.json');
  fs.writeFileSync(serviceManifest, JSON.stringify({ complete: true, runId: 'service-run' }));
  const status = await executeNetCommand('learn', { agents: 'none', workdir: current.workdir,
    image: 'nosh', services: 'collab,notty-mcp', 'no-start-app': true,
  }, {
    registry, serviceRegistry, interactive: true, geteuid: () => 0,
    client: { async startRun(request) { assert.deepEqual(request.servicePair.selection.services, ['collab', 'notty-mcp']); return started; },
      async action(id, action) {
        if (action === 'attach') return started;
        if (action === 'stop') return { ...started, evidenceManifest: current.manifestPath,
          pairService: { ...started.pairService, evidenceManifest: serviceManifest } };
        return { runId: id, status: 'removed' };
      } },
    spawnSyncImpl: () => ({ status: 0 }),
    loadEvidenceInputs: async () => ({ records: [], runProvenance: [], ingestion: {} }),
    compileNetworkArtifact: () => ({ spec: { egress: [], unresolvedObservations: [] } }),
    createCandidate: async input => {
      created.push(input);
      return { revision: input.runId, directory: path.join(current.root, input.runId),
        workspaceKey: 'a'.repeat(64), profile: { metadata: { createdAt: '2026-08-08T00:00:00.000Z' },
          spec: { target: { imageDigest: input.imageDigest } } }, artifacts: {} };
    },
    reviewCandidateSources: async () => ({ targetContextSource: 'fixture' }),
    mirrorWriter: async value => { mirrors.push(value); return current.root; },
  });
  assert.equal(status, 0);
  assert.deepEqual(created.map(entry => entry.launchConfig.roleBinding.role), ['workload', 'service']);
  assert.equal(created[1].launchConfig.networkInputDigest, null);
  assert.deepEqual(created[1].launchConfig.agentHomes.mounts, []);
  assert.equal(created[1].launchConfig.applicationLaunch, null);
  assert.equal(registry.state().latestCandidate.revision, 'learn-run');
  assert.equal(serviceRegistry.state().latestCandidate.revision, 'service-run');
  assert.ok(mirrors[1].reviewCandidate);
});

test('timed net learn observes headlessly and still compiles and removes the run', async (t) => {
  const { executeNetCommand } = await cliModule();
  const current = fixture(t);
  const registry = fakeRegistry();
  const calls = [];
  const started = attachment('learn-run', current.workdir);
  let compiled = false;
  let printed = null;
  let mirroredReviewCandidate = null;
  const client = {
    async startRun(request) {
      calls.push(['start', request.mode]);
      return started;
    },
    async action(identifier, action) {
      calls.push([action, identifier]);
      if (action === 'attach') return started;
      if (action === 'stop') {
        return { ...started, evidenceManifest: current.manifestPath };
      }
      return { runId: identifier, status: 'removed' };
    },
  };

  const status = await executeNetCommand('learn', { agents: 'none',
    workdir: current.workdir,
    image: 'nosh',
    duration: '180',
    json: true,
    'no-collab': true,
    'no-start-app': true,
  }, {
    client,
    registry,
    interactive: false,
    geteuid: () => 0,
    spawnSyncImpl: () => assert.fail('timed learning must not run docker exec'),
    waitForDuration: async (durationSeconds, waitOptions) => {
      assert.equal(durationSeconds, 180);
      assert.equal(calls.at(-1)[0], 'attach');
      await waitOptions.revalidate();
      return {
        status: 0,
        signal: null,
        requestedDurationSeconds: 180,
        observedDurationMilliseconds: 180_250,
        observationComplete: true,
      };
    },
    loadEvidenceInputs: async () => ({
      records: [],
      runProvenance: [],
      ingestion: {},
    }),
    compileNetworkArtifact: () => {
      compiled = true;
      return {
        spec: {
          egress: [{ destination: 'registry.example', protocol: 'tcp', ports: [443] }],
          unresolvedObservations: [],
        },
      };
    },
    createCandidate: async (input) => ({
      revision: input.runId,
      directory: path.join(current.root, 'profiles', input.runId),
      workspaceKey: 'a'.repeat(64),
      profile: {
        metadata: { createdAt: '2026-08-08T00:00:00.000Z' },
        spec: { target: { imageDigest: input.imageDigest } },
      },
      manifestHash: `sha256:${'d'.repeat(64)}`,
      artifacts: {
        'egress-policy.json': `sha256:${'c'.repeat(64)}`,
        'egress-profile.json': `sha256:${'e'.repeat(64)}`,
      },
    }),
    reviewCandidateSources: async () => ({
      profileSource: '{"kind":"NoshEgressProfile"}\n',
      policySource: '{"kind":"NoshEgressPolicy"}\n',
      manifestSource: '{"kind":"NoshEgressBundleManifest"}\n',
      targetContextSource: '{"kind":"NoshGuardEbpfTargetContext"}\n',
    }),
    mirrorWriter(payload) {
      mirroredReviewCandidate = payload.reviewCandidate;
      return current.root;
    },
    print(value) {
      printed = value;
    },
  });

  assert.equal(status, 0);
  assert.equal(compiled, true);
  assert.equal(mirroredReviewCandidate.kind, undefined);
  assert.equal(
    JSON.parse(mirroredReviewCandidate.targetContextSource).kind,
    'NoshGuardEbpfTargetContext',
  );
  assert.deepEqual(calls.map((entry) => entry[0]), [
    'start',
    'attach',
    'attach',
    'stop',
    'rm',
  ]);
  assert.equal(registry.state().latestCandidate.revision, 'learn-run');
  assert.equal(
    registry.state().latestCandidate.launchConfig.observationDurationSeconds,
    180,
  );
  assert.deepEqual(printed, {
    apiVersion: 'notty.dev/v1alpha1',
    kind: 'NoshEgressLearnResult',
    runId: 'learn-run',
    revision: 'learn-run',
    imageDigest: `sha256:${'b'.repeat(64)}`,
    imageReference: `sha256:${'b'.repeat(64)}`,
    profileDirectory: path.join(current.root, 'profiles', 'learn-run'),
    mirrorDirectory: current.root,
    authoritativePolicy: path.join(
      current.root,
      'profiles',
      'learn-run',
      'egress-policy.json',
    ),
    mirrorPolicy: path.join(current.root, 'candidate-egress-policy.json'),
    candidatePolicy: path.join(current.root, 'candidate-egress-policy.json'),
    reviewCandidateDirectory: path.join(
      current.root,
      'review-candidates',
      'a'.repeat(64),
      'learn-run',
    ),
    reviewTargetContext: path.join(
      current.root,
      'review-candidates',
      'a'.repeat(64),
      'learn-run',
      'guard-ebpf-target-context.json',
    ),
    evidenceManifest: current.manifestPath,
    durationSeconds: 180,
    requestedDurationSeconds: 180,
    observedDurationMilliseconds: 180_250,
    observationComplete: true,
    policyHash: `sha256:${'c'.repeat(64)}`,
    profileHash: `sha256:${'e'.repeat(64)}`,
    manifestHash: `sha256:${'d'.repeat(64)}`,
  });
});

test('interrupted timed learning stops but never advances a candidate', async (t) => {
  const { executeNetCommand } = await cliModule();
  const current = fixture(t);
  const registry = fakeRegistry();
  const calls = [];
  const started = attachment('learn-run', current.workdir);
  const signalSource = new EventEmitter();
  const client = {
    async startRun() {
      calls.push('start');
      return started;
    },
    async action(identifier, action) {
      calls.push(action);
      if (action === 'attach') return started;
      assert.equal(signalSource.listenerCount('SIGINT'), 1);
      assert.equal(signalSource.listenerCount('SIGTERM'), 1);
      if (action === 'stop') {
        return { ...started, evidenceManifest: current.manifestPath };
      }
      return { runId: identifier, status: 'removed' };
    },
  };

  const status = await executeNetCommand('learn', { agents: 'none',
    workdir: current.workdir,
    image: 'nosh',
    duration: '180',
    'no-collab': true,
    'no-start-app': true,
  }, {
    client,
    registry,
    interactive: false,
    geteuid: () => 0,
    signalSource,
    waitForDuration: async () => {
      signalSource.emit('SIGTERM');
      return {
        status: 143,
        signal: 'SIGTERM',
        requestedDurationSeconds: 180,
        observedDurationMilliseconds: 30_000,
        observationComplete: false,
      };
    },
    createCandidate: async () => assert.fail('interrupted learning must not advance'),
    mirrorWriter: () => current.root,
  });
  assert.equal(status, 143);
  assert.deepEqual(calls, ['start', 'attach', 'stop']);
  assert.equal(registry.state(), null);
  assert.equal(signalSource.listenerCount('SIGINT'), 0);
  assert.equal(signalSource.listenerCount('SIGTERM'), 0);
});

test('signal latched during stop prevents the timed candidate commit', async (t) => {
  const { executeNetCommand } = await cliModule();
  const current = fixture(t);
  const registry = fakeRegistry();
  const signalSource = new EventEmitter();
  const calls = [];
  const started = attachment('learn-run', current.workdir);
  const client = {
    async startRun() {
      calls.push('start');
      return started;
    },
    async action(identifier, action) {
      calls.push(action);
      if (action === 'attach') return started;
      if (action === 'stop') {
        signalSource.emit('SIGINT');
        return { ...started, evidenceManifest: current.manifestPath };
      }
      return { runId: identifier, status: 'removed' };
    },
  };

  const status = await executeNetCommand('learn', { agents: 'none',
    workdir: current.workdir,
    duration: '180',
    'no-collab': true,
    'no-start-app': true,
  }, {
    client,
    registry,
    signalSource,
    interactive: false,
    geteuid: () => 0,
    waitForDuration: async () => ({
      status: 0,
      signal: null,
      requestedDurationSeconds: 180,
      observedDurationMilliseconds: 180_000,
      observationComplete: true,
    }),
    createCandidate: async () => assert.fail('a pre-commit signal must not advance'),
  });

  assert.equal(status, 130);
  assert.deepEqual(calls, ['start', 'attach', 'stop']);
  assert.equal(registry.state(), null);
  assert.equal(signalSource.listenerCount('SIGINT'), 0);
  assert.equal(signalSource.listenerCount('SIGTERM'), 0);
});

test('signal latched during admission skips attach and retains the stopped run', async (t) => {
  const { executeNetCommand } = await cliModule();
  const current = fixture(t);
  const registry = fakeRegistry();
  const signalSource = new EventEmitter();
  const calls = [];
  const started = attachment('learn-run', current.workdir);
  const client = {
    async startRun() {
      calls.push('start');
      signalSource.emit('SIGTERM');
      return started;
    },
    async action(identifier, action) {
      calls.push(action);
      assert.notEqual(action, 'attach');
      if (action === 'stop') {
        return { ...started, evidenceManifest: current.manifestPath };
      }
      return { runId: identifier, status: 'removed' };
    },
  };

  const status = await executeNetCommand('learn', { agents: 'none',
    workdir: current.workdir,
    duration: '180',
    'no-collab': true,
    'no-start-app': true,
  }, {
    client,
    registry,
    signalSource,
    interactive: false,
    geteuid: () => 0,
    waitForDuration: async () => assert.fail('an admission signal must skip the window'),
    createCandidate: async () => assert.fail('an admission signal must not advance'),
  });

  assert.equal(status, 143);
  assert.deepEqual(calls, ['start', 'stop']);
  assert.equal(registry.state(), null);
  assert.equal(signalSource.listenerCount('SIGINT'), 0);
  assert.equal(signalSource.listenerCount('SIGTERM'), 0);
});

test('timed learning rejects a failed in-window attach health check', async (t) => {
  const { executeNetCommand } = await cliModule();
  const current = fixture(t);
  const registry = fakeRegistry();
  const calls = [];
  const started = attachment('learn-run', current.workdir);
  let attachCount = 0;
  const client = {
    async startRun() {
      calls.push('start');
      return started;
    },
    async action(identifier, action) {
      calls.push(action);
      if (action === 'attach') {
        attachCount += 1;
        if (attachCount > 1) {
          throw new Error('required adapter nosh-l4 exited');
        }
        return started;
      }
      if (action === 'stop') {
        return { ...started, evidenceManifest: current.manifestPath };
      }
      return { runId: identifier, status: 'removed' };
    },
  };

  await assert.rejects(
    executeNetCommand('learn', { agents: 'none',
      workdir: current.workdir,
      duration: '180',
      'no-collab': true,
      'no-start-app': true,
    }, {
      client,
      registry,
      interactive: false,
      geteuid: () => 0,
      waitForDuration: async (durationSeconds, waitOptions) => {
        assert.equal(durationSeconds, 180);
        await waitOptions.revalidate();
        assert.fail('failed health revalidation must reject the wait');
      },
      createCandidate: async () => assert.fail('unhealthy learning must not advance'),
    }),
    /guarded shell failed: required adapter nosh-l4 exited.*retained for diagnostics/,
  );
  assert.deepEqual(calls, ['start', 'attach', 'attach', 'stop']);
  assert.equal(registry.state(), null);
});

test('observation wait converts a termination signal to a cleanup-safe status', async () => {
  const { waitForObservationWindow } = await cliModule();
  const signalSource = new EventEmitter();
  const timer = {};
  let cleared = null;
  let delay = null;
  let forcedExit = null;
  const waiting = waitForObservationWindow(180, {
    signalSource,
    setTimeoutImpl(callback, milliseconds) {
      assert.equal(typeof callback, 'function');
      delay = milliseconds;
      return timer;
    },
    clearTimeoutImpl(value) {
      cleared = value;
    },
    forceExitImpl(status, signal) {
      forcedExit = { status, signal };
    },
  });

  signalSource.emit('SIGINT');
  signalSource.emit('SIGTERM');

  assert.deepEqual(await waiting, {
    status: 130,
    signal: 'SIGINT',
    requestedDurationSeconds: 180,
    observedDurationMilliseconds: 0,
    observationComplete: false,
  });
  assert.equal(delay, 5_000);
  assert.equal(cleared, timer);
  assert.deepEqual(forcedExit, { status: 143, signal: 'SIGTERM' });
  assert.equal(signalSource.listenerCount('SIGINT'), 0);
  assert.equal(signalSource.listenerCount('SIGTERM'), 0);
});

test('observation wait coalesces a relayed duplicate but honors a later second signal', async () => {
  const { waitForObservationWindow } = await cliModule();
  const signalSource = new EventEmitter();
  let signalTime = 10_000;
  let forcedExit = null;
  const waiting = waitForObservationWindow(180, {
    signalSource,
    signalNow: () => signalTime,
    setTimeoutImpl: () => ({}),
    clearTimeoutImpl() {},
    forceExitImpl(status, signal) {
      forcedExit = { status, signal };
    },
  });

  signalSource.emit('SIGINT');
  signalSource.emit('SIGINT');
  assert.equal(forcedExit, null);
  signalTime += 1_001;
  signalSource.emit('SIGINT');

  assert.equal((await waiting).status, 130);
  assert.deepEqual(forcedExit, { status: 130, signal: 'SIGINT' });
  assert.equal(signalSource.listenerCount('SIGINT'), 0);
  assert.equal(signalSource.listenerCount('SIGTERM'), 0);
});

test('observation wait serializes runner health checks through its deadline', async () => {
  const { waitForObservationWindow } = await cliModule();
  const signalSource = new EventEmitter();
  let now = 0;
  let checks = 0;
  let activeChecks = 0;
  const result = await waitForObservationWindow(1, {
    signalSource,
    pollIntervalMilliseconds: 250,
    monotonicNow: () => now,
    setTimeoutImpl(callback, milliseconds) {
      const timer = { milliseconds };
      queueMicrotask(() => {
        now += milliseconds;
        callback();
      });
      return timer;
    },
    clearTimeoutImpl() {},
    async revalidate() {
      activeChecks += 1;
      assert.equal(activeChecks, 1);
      await Promise.resolve();
      checks += 1;
      activeChecks -= 1;
    },
  });

  assert.deepEqual(result, {
    status: 0,
    signal: null,
    requestedDurationSeconds: 1,
    observedDurationMilliseconds: 1_000,
    observationComplete: true,
  });
  assert.equal(checks, 4);
  assert.equal(activeChecks, 0);
  assert.equal(signalSource.listenerCount('SIGINT'), 0);
  assert.equal(signalSource.listenerCount('SIGTERM'), 0);
});

test('net learn duration is validated and represented numerically in dry-run output', async () => {
  const { executeNetCommand } = await cliModule();
  let printed = null;
  const status = await executeNetCommand('learn', { agents: 'none',
    duration: '180',
    'dry-run': true,
  }, {
    interactive: false,
    print(value) {
      printed = value;
    },
  });
  assert.equal(status, 0);
  assert.equal(printed.durationSeconds, 180);

  for (const duration of ['', '0', '-1', '1.5', '86401', 'unbounded']) {
    await assert.rejects(
      executeNetCommand('learn', { agents: 'none',
        duration,
        'dry-run': true,
      }, { print: () => {} }),
      /--duration must be an integer from 1 to 86400/,
    );
  }
});

test('duration is learn-only and learn without it remains interactive', async () => {
  const { executeNetCommand } = await cliModule();
  await assert.rejects(
    executeNetCommand('audit', {
      duration: '180',
      'dry-run': true,
    }),
    /--duration is supported only by nosh net learn/,
  );
  await assert.rejects(
    executeNetCommand('learn', { agents: 'none',
      json: true,
      'dry-run': true,
    }),
    /nosh net learn --json requires --duration/,
  );
  await assert.rejects(
    executeNetCommand('learn', { agents: 'none',}, {
      interactive: false,
      geteuid: () => 0,
    }),
    /nosh net learn requires an interactive terminal/,
  );
});

test('net learn retains a stopped run when finalized evidence is incomplete', async (t) => {
  const { executeNetCommand } = await cliModule();
  const current = fixture(t);
  const manifest = JSON.parse(fs.readFileSync(current.manifestPath, 'utf8'));
  manifest.complete = false;
  fs.writeFileSync(current.manifestPath, JSON.stringify(manifest));
  const calls = [];
  const started = attachment('learn-run', current.workdir);
  const client = {
    async startRun() {
      calls.push('start');
      return started;
    },
    async action(identifier, action) {
      calls.push(action);
      if (action === 'attach') return started;
      if (action === 'stop') {
        return { ...started, evidenceManifest: current.manifestPath };
      }
      return { runId: identifier };
    },
  };

  await assert.rejects(
    executeNetCommand('learn', { agents: 'none',
      workdir: current.workdir,
      image: 'nosh',
      'no-collab': true,
      'no-start-app': true,
    }, {
      client,
      registry: fakeRegistry(),
      interactive: true,
      geteuid: () => 0,
      spawnSyncImpl: () => ({ status: 0, signal: null }),
      mirrorWriter: () => current.root,
    }),
    /evidence is incomplete/,
  );
  assert.deepEqual(calls, ['start', 'attach', 'stop']);
});

test('net learn never registers evidence when the guarded shell cannot launch', async (t) => {
  const { executeNetCommand } = await cliModule();
  const current = fixture(t);
  const registry = fakeRegistry();
  const calls = [];
  const started = attachment('learn-run', current.workdir);
  const client = {
    async startRun() {
      calls.push('start');
      return started;
    },
    async action(identifier, action) {
      calls.push(action);
      if (action === 'attach') return started;
      if (action === 'stop') {
        return { ...started, evidenceManifest: current.manifestPath };
      }
      return { runId: identifier };
    },
  };

  await assert.rejects(
    executeNetCommand('learn', { agents: 'none',
      workdir: current.workdir,
      image: 'nosh',
      'no-collab': true,
      'no-start-app': true,
    }, {
      client,
      registry,
      interactive: true,
      geteuid: () => 0,
      spawnSyncImpl: () => { throw new Error('docker executable missing'); },
      createCandidate: async () => {
        assert.fail('a failed shell must not create a candidate');
      },
    }),
    /guarded shell failed: docker executable missing.*retained for diagnostics/,
  );
  assert.deepEqual(calls, ['start', 'attach', 'stop']);
  assert.equal(registry.state(), null);
});

test('net enforce ignores legacy approval and uses current learned launch settings', async (t) => {
  const { executeNetCommand } = await cliModule();
  const current = fixture(t);
  const launchConfig = { workload: 'dev',
    image: 'nosh',
    imageReference: `sha256:${'b'.repeat(64)}`,
    imageDigest: `sha256:${'b'.repeat(64)}`,
    name: 'nosh-workspace-deadbeef',
    agentId: 'nosh-workspace-deadbeef',
    roles: [],
    configPath: null,
    configHash: null,
    collab: false,
    startApp: false,
  };
  const approved = {
    runId: 'old-run',
    revision: 'old-run',
    directory: path.join(current.root, 'old-run'),
    imageDigest: launchConfig.imageDigest,
    launchConfig,
  };
  const registry = fakeRegistry({
    canonicalPath: current.workdir,
    workspaceKey: 'a'.repeat(64),
    latestCandidate: {
      ...approved,
      runId: 'new-run',
      revision: 'new-run',
      directory: path.join(current.root, 'new-run'),
    },
    approved,
    audits: [],
    lastLaunch: null,
  });
  let startedRequest;
  const running = attachment('enforce-run', current.workdir);
  const client = {
    async startRun(request) {
      startedRequest = request;
      return running;
    },
    async action(identifier, action) {
      if (action === 'attach') return running;
      if (action === 'stop') {
        return { ...running, evidenceManifest: current.manifestPath };
      }
      return { runId: identifier };
    },
  };

  const status = await executeNetCommand('enforce', { workload: 'dev',
    workdir: current.workdir,
  }, {
    client,
    registry,
    interactive: true,
    geteuid: () => 0,
    confirm: async () => {
      assert.fail('legacy approval must not prompt or authorize eBPF enforcement');
    },
    verifyCandidate: async () => ({ ok: true }),
    spawnSyncImpl: () => ({ status: 0, signal: null }),
    mirrorWriter: () => current.root,
  });
  assert.equal(status, 0);
  assert.equal(startedRequest.mode, 'egress-enforce');
  assert.equal(startedRequest.profileDir, null);
  assert.equal(registry.state().lastLaunch.revision, 'new-run');
  assert.equal(registry.state().lastLaunch.launchCandidateRevision, 'new-run');
  assert.equal(registry.state().lastLaunch.profileDirectory, null);
});

test('non-interactive net enforce launches current settings while Guard supplies signed policy', async (t) => {
  const { executeNetCommand } = await cliModule();
  const current = fixture(t);
  const launchConfig = { workload: 'dev',
    image: 'nosh',
    imageReference: `sha256:${'b'.repeat(64)}`,
    imageDigest: `sha256:${'b'.repeat(64)}`,
    name: 'nosh-workspace-deadbeef',
    agentId: 'nosh-workspace-deadbeef',
    roles: [],
    configPath: null,
    configHash: null,
    collab: false,
    startApp: false,
  };
  const candidate = {
    runId: 'candidate-run',
    revision: 'candidate-run',
    directory: path.join(current.root, 'candidate-run'),
    imageDigest: launchConfig.imageDigest,
    launchConfig,
  };
  const registry = fakeRegistry({
    canonicalPath: current.workdir,
    workspaceKey: 'a'.repeat(64),
    latestCandidate: candidate,
    approved: {
      ...candidate,
      runId: 'legacy-approved-run',
      revision: 'legacy-approved-run',
      directory: path.join(current.root, 'legacy-approved-run'),
    },
    audits: [],
    lastLaunch: null,
  });
  let startedRequest;
  let printed;
  const running = {
    ...attachment('noninteractive-enforce', current.workdir),
    profileRevision: 'signed-activation-001',
  };

  await assert.rejects(
    executeNetCommand('enforce', { workload: 'dev',
      workdir: current.workdir,
      revision: 'not-the-current-candidate',
    }, {
      registry,
      interactive: false,
      geteuid: () => 0,
    }),
    /is not the (?:current learned|applied) launch-settings revision/,
  );
  const status = await executeNetCommand('enforce', { workload: 'dev',
    workdir: current.workdir,
  }, {
    client: {
      async startRun(request) {
        startedRequest = request;
        return running;
      },
    },
    registry,
    interactive: false,
    geteuid: () => 0,
    verifyCandidate: async () => ({ ok: true }),
    mirrorWriter: () => current.root,
    print: (value) => { printed = value; },
  });

  assert.equal(status, 0);
  assert.equal(startedRequest.mode, 'egress-enforce');
  assert.equal(startedRequest.profileDir, null);
  assert.equal(printed.runId, running.runId);
  assert.equal(registry.state().lastLaunch.status, 'running');
  assert.equal(registry.state().lastLaunch.revision, candidate.revision);
  assert.equal(
    registry.state().lastLaunch.activationRevision,
    'signed-activation-001',
  );
  assert.equal(registry.state().lastLaunch.profileDirectory, null);
});

test('paired enforcement requires both exact role activations before starting', async t => {
  const { executeNetCommand } = await cliModule();
  const { servicePairDigest } = await import('../lib/guard/service-pair.js');
  const current = fixture(t);
  const stat = fs.statSync(current.workdir);
  const key = require('node:crypto').createHash('sha256').update(current.workdir).digest('hex');
  const limits = { memoryBytes: 1073741824, nanoCpus: 500000000, pids: 128, tmpBytes: 134217728 };
  const policy = { schemaVersion: 1, boundary: 'nosh-unix-pair-v1', workload: 'dev',
    workspace: { key, dev: String(stat.dev), ino: String(stat.ino) }, roles: {
      workload: { imageDigest: `sha256:${'b'.repeat(64)}`, command: [], workingDirectory: current.workdir, resources: limits },
      service: { imageDigest: `sha256:${'c'.repeat(64)}`, services: ['collab'], resources: limits },
    } };
  const pairDigest = servicePairDigest(policy);
  const launchConfig = { workload: 'dev', image: 'nosh', imageReference: policy.roles.workload.imageDigest,
    imageDigest: policy.roles.workload.imageDigest, name: 'paired', workdir: current.workdir,
    agentId: 'paired', agentHomes: { agents: [], mounts: [] }, roles: [], collab: false, startApp: false,
    roleBinding: { role: 'workload', pairDigest }, servicePairPolicy: policy };
  const candidate = { revision: 'paired-learn', directory: path.join(current.root, 'candidate'), launchConfig };
  const registry = fakeRegistry({ latestCandidate: candidate, audits: [], lastLaunch: null });
  const active = { workspaceKey: key, leafBundleDigest: `sha256:${'d'.repeat(64)}`,
    roleBinding: launchConfig.roleBinding, launchReference: candidate };
  let serviceActive = { leafBundleDigest: `sha256:${'e'.repeat(64)}`, roleBinding: { role: 'service', pairDigest } };
  const requests = [];
  const dependencies = { registry, interactive: false, geteuid: () => 0,
    readActiveDeployment: async () => active,
    readRoleDeployment: async role => role === 'service' ? serviceActive : active,
    verifyCandidate: async () => ({ ok: true }), mirrorWriter: () => current.root, print: () => {},
    client: { async startRun(request) { requests.push(request); return attachment('paired-run', current.workdir); } } };
  assert.equal(await executeNetCommand('enforce', { workdir: current.workdir, agents: 'none' }, dependencies), 0);
  assert.deepEqual(requests[0].servicePair.deployments,
    { workload: active.leafBundleDigest, service: serviceActive.leafBundleDigest });
  await assert.rejects(executeNetCommand('enforce', { workdir: current.workdir, agents: 'none',
    services: 'notty-mcp' }, dependencies), /selected services changed/);
  await assert.rejects(executeNetCommand('enforce', { workdir: current.workdir, agents: 'none',
    'service-image': 'changed-service' }, { ...dependencies, inspectImage: async () => `sha256:${'f'.repeat(64)}` }),
  /selected service image changed/);
  serviceActive = null;
  await assert.rejects(executeNetCommand('enforce', { workdir: current.workdir, agents: 'none' }, dependencies), /signed service deployment is missing/);
  assert.equal(requests.length, 1);
});

test('net enforce compares verified launch settings canonically before starting a runner', async (t) => {
  const { executeNetCommand } = await cliModule();
  const current = fixture(t);
  const launchConfig = { workload: 'dev',
    image: 'nosh', imageReference: `sha256:${'b'.repeat(64)}`,
    imageDigest: `sha256:${'b'.repeat(64)}`, name: 'verified-launch',
    agentId: 'verified-launch', roles: [], configPath: null, configHash: null,
    collab: false, startApp: false,
  };
  const candidate = {
    revision: 'verified-run', directory: path.join(current.root, 'verified-run'),
    workspaceKey: 'a'.repeat(64), imageDigest: launchConfig.imageDigest, launchConfig,
  };
  const registry = fakeRegistry({ canonicalPath: current.workdir,
    workspaceKey: candidate.workspaceKey, latestCandidate: candidate,
    approved: null, audits: [], lastLaunch: null });
  // Equivalent JSON may have a different key order after reading its bundle.
  const verifiedLaunch = Object.fromEntries(Object.entries(launchConfig).reverse());
  let starts = 0;
  const dependencies = {
    registry, interactive: false, geteuid: () => 0,
    readActiveDeployment: async () => null,
    verifyCandidate: async () => ({
      ok: true, directory: candidate.directory, revision: candidate.revision,
      workspaceKey: candidate.workspaceKey, imageDigest: candidate.imageDigest,
      profile: { spec: { launch: { config: verifiedLaunch } } },
    }),
    client: { async startRun(request) {
      starts += 1;
      assert.equal(request.mode, 'egress-enforce');
      return attachment('verified-enforced-run', current.workdir);
    } },
    mirrorWriter: () => current.root, print: () => {},
  };
  verifiedLaunch.startApp = true;
  await assert.rejects(executeNetCommand('enforce', { workload: 'dev', workdir: current.workdir }, dependencies),
    /candidate workspace reference does not match its verified bundle: launchConfig/);
  assert.equal(starts, 0);
  assert.equal(registry.state().lastLaunch, null);

  verifiedLaunch.startApp = false;
  assert.equal(await executeNetCommand('enforce', { workload: 'dev', workdir: current.workdir }, dependencies), 0);
  assert.equal(starts, 1);
  assert.equal(registry.state().lastLaunch.revision, candidate.revision);
});

test('application enforcement binds the exact reviewed launch, input composition and signed deployment', async (t) => {
  const { executeNetCommand } = await cliModule();
  const { workspaceKey } = await import(pathToFileURL(path.join(appRoot, 'lib/guardd/net-profile-store.js')).href);
  const current = fixture(t);
  const key = await workspaceKey(current.workdir);
  const applicationLaunch = { command: ['app', '--check'], workingDirectory: '/opt/app' };
  const inputDigest = `sha256:${'c'.repeat(64)}`;
  const deploymentDigest = `sha256:${'d'.repeat(64)}`;
  const launchConfig = { workload: 'run', image: 'app',
    imageReference: `sha256:${'b'.repeat(64)}`, imageDigest: `sha256:${'b'.repeat(64)}`,
    name: 'application', agentId: 'application', agentHomes: { agents: [], mounts: [] },
    roles: [], configPath: null, configHash: null, collab: false, startApp: true,
    applicationLaunch, networkInputDigest: inputDigest };
  const reference = { revision: 'reviewed-run', directory: path.join(current.root, 'reviewed'),
    workspaceKey: key, imageDigest: launchConfig.imageDigest, launchConfig };
  const registry = fakeRegistry({ canonicalPath: current.workdir, workspaceKey: key,
    latestCandidate: reference, approved: null, audits: [], lastLaunch: null });
  const requests = [];
  const dependencies = { registry, interactive: false, geteuid: () => 0,
    inspectImage: async () => launchConfig.imageDigest,
    readActiveDeployment: async () => ({ workspaceKey: key, leafBundleDigest: deploymentDigest,
      imageDigest: launchConfig.imageDigest, launchReference: reference }),
    verifyCandidate: async () => ({ ok: true, directory: reference.directory,
      revision: reference.revision, workspaceKey: key, imageDigest: reference.imageDigest,
      profile: { spec: { launch: { config: launchConfig } } } }),
    confirm: async () => assert.fail('application launch mismatch must not offer legacy replay'),
    client: { async startRun(request) { requests.push(request); return attachment('app-run', current.workdir); } },
    mirrorWriter: () => current.root, print: () => {},
  };
  const options = { workload: 'run', agents: 'none', workdir: current.workdir, image: 'app',
    revision: reference.revision, 'expected-deployment': deploymentDigest,
    'application-launch': JSON.stringify(applicationLaunch), 'expected-net-input-digest': inputDigest };
  for (const changed of [
    { 'application-launch': JSON.stringify({ ...applicationLaunch, command: ['different'] }) },
    { 'application-launch': JSON.stringify({ ...applicationLaunch, workingDirectory: '/tmp' }) },
    { 'expected-net-input-digest': `sha256:${'e'.repeat(64)}` },
    { 'expected-net-input-digest': undefined },
    { 'expected-deployment': `sha256:${'f'.repeat(64)}` },
    { image: 'other-app' },
  ]) {
    await assert.rejects(executeNetCommand('enforce', { ...options, ...changed }, dependencies),
      /launch settings changed|deployment changed/);
    assert.equal(requests.length, 0);
  }
  assert.equal(await executeNetCommand('enforce', options, dependencies), 0);
  assert.equal(requests.length, 1);
  assert.deepEqual(requests[0].applicationLaunch, applicationLaunch);
  assert.equal(requests[0].image, launchConfig.imageReference);
  assert.equal(requests[0].expectedDeploymentDigest, deploymentDigest);
  assert.equal(requests[0].expectedNetworkInputDigest, inputDigest);
  assert.deepEqual(requests[0].agentMounts, []);
  await assert.rejects(executeNetCommand('enforce', options, {
    ...dependencies, inspectImage: async () => `sha256:${'9'.repeat(64)}`,
  }), /selected application image changed/);
  assert.equal(requests.length, 1);
});

test('explicit mirror repair propagates a writer failure', async (t) => {
  const { executeNetCommand } = await cliModule();
  const current = fixture(t);
  const candidate = {
    runId: 'candidate-run',
    revision: 'candidate-run',
    directory: path.join(current.root, 'candidate-run'),
    workspaceKey: 'a'.repeat(64),
    imageDigest: `sha256:${'b'.repeat(64)}`,
    launchConfig: { roles: [], collab: false, startApp: false },
  };
  const registry = fakeRegistry({
    canonicalPath: current.workdir,
    workspaceKey: candidate.workspaceKey,
    latestCandidate: candidate,
    approved: null,
    audits: [],
    lastLaunch: null,
  });

  await assert.rejects(
    executeNetCommand('status', {
      workdir: current.workdir,
      repair: true,
    }, {
      registry,
      geteuid: () => 0,
      verifyCandidate: async () => ({ ok: true }),
      mirrorWriter: () => { throw new Error('mirror write denied'); },
    }),
    /mirror write denied/,
  );
});

test('non-root net status reads only the user mirror', async (t) => {
  const { executeNetCommand } = await cliModule();
  const current = fixture(t);
  let read = false;
  const status = await executeNetCommand('status', {
    workdir: current.workdir,
    json: true,
  }, {
    geteuid: () => 1000,
    readMirror: async () => {
      read = true;
      return {
        receipt: {
          workspace: { path: current.workdir },
          enforcementScope: 'egress-only',
          latestCandidate: null,
          approved: null,
          lastLaunch: null,
        },
      };
    },
  });
  assert.equal(status, 0);
  assert.equal(read, true);
});

test('an applied revision remains selected after a newer learning candidate', async t => {
  const { executeNetCommand } = await cliModule();
  const { workspaceKey } = await import('../lib/guardd/net-profile-store.js');
  const current = fixture(t);
  const launchConfig = { workload: 'dev', image: 'nosh', imageReference: `sha256:${'b'.repeat(64)}`,
    imageDigest: `sha256:${'b'.repeat(64)}`, name: 'nosh-applied', agentId: 'nosh-applied',
    roles: [], configPath: null, configHash: null, collab: false, startApp: false };
  const applied = { revision: 'applied-run', runId: 'applied-run',
    directory: path.join(current.root, 'applied-run'), imageDigest: launchConfig.imageDigest, launchConfig };
  const registry = fakeRegistry({ canonicalPath: current.workdir, workspaceKey: await workspaceKey(current.workdir),
    latestCandidate: { ...applied, revision: 'new-learning-run' }, approved: null, audits: [], lastLaunch: null });
  let verified;
  const deploymentDigest = `sha256:${'c'.repeat(64)}`;
  await executeNetCommand('enforce', { workload: 'dev', workdir: current.workdir, revision: 'applied-run',
    'expected-deployment': deploymentDigest }, {
    registry, interactive: false, geteuid: () => 0,
    readActiveDeployment: async () => ({ workspaceKey: await workspaceKey(current.workdir),
      launchReference: applied, leafBundleDigest: deploymentDigest }),
    verifyCandidate: async directory => { verified = directory; return { ok: true }; },
    client: { async startRun(request) {
      assert.equal(request.expectedDeploymentDigest, deploymentDigest);
      return { ...attachment('enforce-applied', current.workdir), profileRevision: 'signed' };
    } },
    mirrorWriter: () => current.root, print: () => {},
  });
  assert.equal(verified, applied.directory);
  assert.equal(registry.state().lastLaunch.revision, 'applied-run');
  await assert.rejects(executeNetCommand('enforce', { workload: 'dev', workdir: current.workdir,
    'expected-deployment': deploymentDigest }, {
    registry, geteuid: () => 0,
    readActiveDeployment: async () => ({ leafBundleDigest: `sha256:${'d'.repeat(64)}` }),
    verifyCandidate: () => assert.fail('changed policy must stop before candidate verification'),
  }), /applied deployment changed/);
});

test('combined runtime and stop failures expose both causes and the retained run ID', async () => {
  const { executeNetShellRun } = await cliModule();
  const runtimeError = new Error('required adapter nosh-egress exited');
  const stopError = new Error('evidence collector did not complete');
  const calls = [];
  await assert.rejects(executeNetShellRun({}, async () => {
    assert.fail('failed runtime must not compile a candidate');
  }, {
    durationSeconds: 180,
    client: {
      async startRun() { return { runId: 'retained-runtime-123' }; },
      async action(runId, action) {
        calls.push(action);
        assert.equal(runId, 'retained-runtime-123');
        if (action === 'attach') throw runtimeError;
        if (action === 'stop') throw stopError;
        assert.fail(`unexpected cleanup action: ${action}`);
      },
    },
  }), error => {
    assert.ok(error instanceof AggregateError);
    assert.deepEqual(error.errors, [runtimeError, stopError]);
    assert.equal(error.runId, 'retained-runtime-123');
    assert.match(error.message, /runtime: required adapter nosh-egress exited/);
    assert.match(error.message, /finalization: evidence collector did not complete/);
    assert.match(error.message, /retained-runtime-123/);
    return true;
  });
  assert.deepEqual(calls, ['attach', 'stop']);
});


test('HTTPS capture is learn-only and appears in dry-run settings', async () => {
  const { executeNetCommand } = await cliModule();
  let printed;
  for (const provider of ['mitmproxy', 'burp']) {
    assert.equal(await executeNetCommand('learn', {
      agents: 'none', duration: '1', 'http-capture': provider, 'dry-run': true,
    }, { print(value) { printed = value; } }), 0);
    assert.equal(printed.httpCapture, provider);
  }
  for (const stage of ['audit', 'enforce', 'approve', 'status']) {
    await assert.rejects(executeNetCommand(stage, {
      'http-capture': 'mitmproxy', 'dry-run': true,
    }), /http-capture is supported only by net learn/);
  }
  await assert.rejects(executeNetCommand('learn', {
    agents: 'none', duration: '1', 'http-capture': 'invalid-provider', 'dry-run': true,
  }), /must be none, mitmproxy, or burp/);
});

test('diagnostic HTTPS learning indexes private traffic without creating policy authority', async t => {
  const { executeNetCommand } = await cliModule();
  for (const scenario of ['complete', 'interrupted', 'missing-manifest']) await t.test(scenario, async t => {
    const current = fixture(t);
    const registry = fakeRegistry();
    const started = attachment('learn-run', current.workdir);
    const calls = [];
    const captures = [];
    const signalSource = new EventEmitter();
    let printed = null;
    const capture = {
      provider: 'mitmproxy', phase: 'dev', status: 'complete', policyEligible: false,
      flowPath: path.join(current.root, 'evidence', 'learn-run', 'http-capture', 'flows.mitm'),
      metadataPath: path.join(current.root, 'evidence', 'learn-run', 'http-capture', 'debug.ndjson'),
      gaps: ['managed HTTP origin route lacks independent proxy-leg L4 provenance'],
    };
    const run = executeNetCommand('learn', {
      agents: 'none', workdir: current.workdir, image: 'nosh', duration: '1', json: true,
      'no-collab': true, 'no-start-app': true, 'http-capture': 'mitmproxy',
    }, {
      client: {
        async startRun(request) {
          assert.equal(request.httpCapture, 'mitmproxy');
          assert.equal(request.mode, 'egress-learn');
          calls.push('start');
          return started;
        },
        async action(identifier, action) {
          calls.push(action);
          if (action === 'attach') return started;
          if (action === 'stop') return {
            ...started, httpCapture: capture,
            ...(scenario === 'missing-manifest' ? {} : { evidenceManifest: current.manifestPath }),
          };
          return { runId: identifier, status: 'removed' };
        },
      },
      registry, interactive: false, geteuid: () => 0, signalSource,
      spawnSyncImpl: () => assert.fail('headless capture must not launch an interactive shell'),
      waitForDuration: async () => {
        if (scenario === 'interrupted') signalSource.emit('SIGTERM');
        return {
          status: scenario === 'interrupted' ? 143 : 0,
          signal: scenario === 'interrupted' ? 'SIGTERM' : null,
          requestedDurationSeconds: 1,
          observedDurationMilliseconds: scenario === 'interrupted' ? 200 : 1000,
          observationComplete: scenario !== 'interrupted',
        };
      },
      registerHttpCapture: async value => { calls.push('capture-index'); captures.push(value); },
      loadEvidenceInputs: async () => assert.fail('diagnostic capture must not compile candidate evidence'),
      compileNetworkArtifact: () => assert.fail('diagnostic capture must not compile policy'),
      createCandidate: async () => assert.fail('diagnostic capture must not advance a candidate'),
      mirrorWriter: () => assert.fail('diagnostic capture must not update policy mirrors'),
      print(value) { printed = value; },
    });
    if (scenario === 'missing-manifest') {
      await assert.rejects(run, /network evidence was not finalized/);
    } else {
      assert.equal(await run, scenario === 'interrupted' ? 143 : 0);
    }
    assert.equal(captures.length, 1);
    assert.equal(captures[0].runId, started.runId);
    assert.equal(captures[0].status, 'complete');
    assert.equal(captures[0].policyEligible, false);
    assert.equal(registry.state(), null);
    assert.deepEqual(calls, scenario === 'complete'
      ? ['start', 'attach', 'stop', 'capture-index', 'rm']
      : ['start', 'attach', 'stop', 'capture-index']);
    if (scenario === 'complete') {
      assert.equal(printed.kind, 'NoshEgressCaptureResult');
      assert.equal(printed.policyEligible, false);
      assert.equal(printed.evidenceManifest, current.manifestPath);
      assert.deepEqual(printed.httpCapture, captures[0]);
      assert.equal(printed.observationComplete, true);
    }
    assert.equal(signalSource.listenerCount('SIGTERM'), 0);
  });
});
