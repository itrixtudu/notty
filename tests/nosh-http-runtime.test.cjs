'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const tls = require('node:tls');
const test = require('node:test');

function captureRun() {
  return {
    runId: 'runtime-capture', mode: 'egress-learn', workload: 'run', evidenceComplete: true,
    egress: { networkName: 'nosh-existing-bridge' },
    httpCaptureSession: { runId: 'runtime-capture', stopped: false,
      containerName: 'nosh-http-proxy-runtime-capture', containerId: 'c'.repeat(64),
      attemptId: '11111111-1111-1111-1111-111111111111', ownsNetwork: false,
      flowPath: '/private/flows.mitm', debugPath: '/private/debug.ndjson' },
    httpCapture: { runId: 'runtime-capture', provider: 'mitmproxy', phase: 'run',
      status: 'running', policyEligible: false, gaps: [] },
  };
}

test('runtime proxy uses the free gateway slot without claiming the reserved runner address', async () => {
  const { runtimeHttpProxyIpv4 } = await import('../lib/guardd/service.js');
  for (const [runnerIp, dockerGateway, expected] of [
    ['10.240.1.3', '10.240.1.1', '10.240.1.2'],
    ['10.240.2.11', '10.240.2.9', '10.240.2.10'],
  ]) {
    assert.equal(runtimeHttpProxyIpv4({ runnerIp, dockerGateway, gatewayContainerId: null }), expected);
  }
  assert.throws(() => runtimeHttpProxyIpv4({ runnerIp: '10.240.0.2' }), /deterministic/);
  assert.throws(() => runtimeHttpProxyIpv4({ runnerIp: '10.240.0.3', gatewayContainerId: 'gateway' }), /reserved/);
});

test('capture owner receipt is root-owned, private, minimal and cannot be overwritten',
  { skip: process.getuid() !== 0 }, async t => {
    const { writeHttpCaptureOwner } = await import('../lib/guardd/service.js');
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'nosh-http-owner-'));
    fs.chmodSync(root, 0o700);
    t.after(() => fs.rmSync(root, { recursive: true, force: true }));
    const session = { root, runId: 'owned-runtime', phase: 'dev',
      flowPath: path.join(root, 'flows.mitm'), debugPath: path.join(root, 'debug.ndjson'),
      caPath: path.join(root, 'conf/mitmproxy-ca.pem'), token: 'must-not-appear' };
    const file = await writeHttpCaptureOwner(session, { uid: 1001, gid: 1002 });
    const details = fs.statSync(file);
    assert.equal(details.uid, 0);
    assert.equal(details.gid, 0);
    assert.equal(details.mode & 0o7777, 0o600);
    const before = fs.readFileSync(file, 'utf8');
    assert.deepEqual(JSON.parse(before), { schemaVersion: 1, runId: 'owned-runtime', phase: 'dev',
      ownerUid: 1001, ownerGid: 1002, flowPath: session.flowPath, metadataPath: session.debugPath });
    assert.doesNotMatch(before, /must-not-appear|caPath|mitmproxy-ca\.pem/);
    await assert.rejects(writeHttpCaptureOwner(session, { uid: 2001, gid: 2002 }), { code: 'EEXIST' });
    assert.equal(fs.readFileSync(file, 'utf8'), before);
  });

test('runtime capture mounts only the public CA and keeps the guarded network and argv', async t => {
  const { buildRunnerSpec, installHttpCaptureCapability } = await import('../lib/guardd/runner-spec.js');
  const { managedHttpRuntimeOptions } = await import('../lib/guardd/http-capture-manager.js');
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'nosh-http-runtime-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const workdir = path.join(root, 'workspace');
  fs.mkdirSync(workdir);
  if (process.getuid() === 0) fs.chownSync(workdir, 1000, 1000);
  const caPath = path.join(root, 'public-ca.pem');
  fs.writeFileSync(caPath, tls.rootCertificates[0], { mode: 0o644 });
  fs.chmodSync(caPath, 0o644);
  const runtime = managedHttpRuntimeOptions({ stopped: false, caPath, networkName: 'scoped-bridge',
    proxyIpv4: '172.31.0.4', proxyPort: 8080 });
  const command = ['node', 'app.js', 'literal;touch nope', '', '$HOME'];
  const runner = buildRunnerSpec({ mode: 'egress-learn', workload: 'run', image: 'nosh',
    name: 'http-runtime', runId: 'http-runtime', workdir, network: 'none',
    applicationLaunch: { command, workingDirectory: '/app' }, imageConfig: {} });
  runner.spec.Env.push('HTTPS_PROXY=http://unselected.invalid:8080');
  installHttpCaptureCapability(runner.spec, runtime, runner.command);
  assert.equal(runner.spec.HostConfig.NetworkMode, 'none');
  assert.deepEqual(runner.spec.NetworkingConfig.EndpointsConfig, {});
  assert.deepEqual(runner.spec.HostConfig.Binds, [`${caPath}:/run/nosh-http-ca.pem:ro`]);
  assert.equal(runner.spec.Env.filter(value => value.startsWith('HTTPS_PROXY=')).length, 1);
  assert.ok(runner.spec.Env.includes('HTTPS_PROXY=http://172.31.0.4:8080'));
  assert.ok(runner.spec.Env.includes('NODE_USE_ENV_PROXY=1'));
  assert.ok(runner.spec.Env.includes('NODE_EXTRA_CA_CERTS=/run/nosh-http-ca.pem'));
  assert.ok(runner.spec.Env.includes('SSL_CERT_FILE=/home/nosh-guard/.runtime/nosh-http-ca-bundle.pem'));
  assert.ok(runner.spec.Env.includes('REQUESTS_CA_BUNDLE=/home/nosh-guard/.runtime/nosh-http-ca-bundle.pem'));
  assert.deepEqual(runner.command, command);
  const gate = runner.spec.Cmd[0];
  assert.ok(gate.indexOf('nosh-http-ca-bundle.pem') < gate.indexOf('phase=gate-ready'));
  assert.ok(gate.indexOf('phase=gate-ready') < gate.indexOf('/run/nosh-guard/release'));
  assert.match(gate, /allowedNodeEnvironmentFlags\.has\("--use-env-proxy"\)/);
  assert.match(gate, /REQUESTS_CA_BUNDLE="\$SSL_CERT_FILE"/);
  assert.doesNotMatch(gate, /NODE_TLS_REJECT_UNAUTHORIZED|strict-ssl=false/);
  const encoded = /export NOSH_GUARD_COMMAND_B64=([A-Za-z0-9_-]+)/.exec(gate)[1];
  assert.deepEqual(JSON.parse(Buffer.from(encoded, 'base64url')), command);
  fs.appendFileSync(caPath, '\n-----BEGIN PRIVATE KEY-----\n');
  assert.throws(() => installHttpCaptureCapability(runner.spec, runtime, command), /private key/);
});

test('capture finalizes before the last eBPF snapshot and never grants policy authority', async () => {
  const { GuardService } = await import('../lib/guardd/service.js');
  const service = Object.create(GuardService.prototype);
  const operations = [];
  service.httpCaptureManager = { async stop(session) {
    operations.push('stop-proxy');
    assert.equal(session.ownsNetwork, false);
    session.stopped = true;
    return { records: [{ coverageGaps: ['certificate pinning'] }],
      debugArtifacts: { flowPath: session.flowPath, debugPath: session.debugPath,
        stats: { complete: true, issues: [] } } };
  } };
  service.scopedEgress = { async snapshotRun(run) {
    operations.push('snapshot-kernel');
    assert.equal(run.httpCapture.status, 'complete');
    return { complete: true };
  } };
  const result = await service.captureFinalEgressSnapshot(captureRun());
  assert.deepEqual(operations, ['stop-proxy', 'snapshot-kernel']);
  assert.equal(result.httpCapture.policyEligible, false);
  assert.equal(result.httpCapture.runId, result.runId);
  assert.equal(result.httpCapture.metadataPath, '/private/debug.ndjson');
  assert.ok(result.httpCapture.gaps.includes('certificate pinning'));
  assert.ok(result.httpCapture.gaps.some(gap => gap.includes('independent L4 provenance')));
  await service.finalizeHttpCapture(result);
  assert.equal(operations.filter(value => value === 'stop-proxy').length, 1);
});

test('failed collector exit remains a capture failure and cleanup retries preserve the bridge', async () => {
  const { GuardService } = await import('../lib/guardd/service.js');
  const service = Object.create(GuardService.prototype);
  const removed = [];
  service.httpCaptureManager = { async stop(session) {
    session.stopped = true;
    const error = new Error('collector exited 9 and proxy removal failed');
    error.managedHttpResources = { containerMayExist: true, containerName: session.containerName,
      containerId: session.containerId, attemptId: session.attemptId,
      networkName: 'nosh-existing-bridge', networkMayExist: false };
    throw error;
  } };
  service.scopedEgress = { async snapshotRun() { return { complete: true }; } };
  service.httpCaptureManager.cleanupContainer = async pending => {
    removed.push([pending.containerId, true]);
    pending.containerMayExist = false;
  };
  service.docker = { async removeContainer() { assert.fail('capture cleanup must use the ownership-aware manager'); } };
  const failed = await service.captureFinalEgressSnapshot(captureRun());
  assert.equal(failed.httpCapture.status, 'failed');
  assert.equal(failed.evidenceComplete, false);
  assert.equal(failed.httpCapture.policyEligible, false);
  const resumed = await service.finalizeHttpCapture(JSON.parse(JSON.stringify(failed)));
  assert.deepEqual(removed, [['c'.repeat(64), true]]);
  assert.equal(resumed.httpCaptureCleanupResources, null);
  assert.equal(resumed.httpCapture.status, 'failed');
  assert.equal(resumed.egress.networkName, 'nosh-existing-bridge');
});

test('stopped collector retries CA cleanup without erasing its original failure', async () => {
  const { GuardService } = await import('../lib/guardd/service.js');
  const service = Object.create(GuardService.prototype);
  const run = captureRun();
  Object.assign(run.httpCaptureSession, { stopped: true, caCleanupPending: true,
    confdir: '/private/runtime-capture/conf' });
  Object.assign(run.httpCapture, { status: 'failed', error: 'collector exited 9' });
  run.httpCaptureCleanupResources = { containerMayExist: true, containerName: 'residual-proxy',
    caMayExist: true, caDirectory: run.httpCaptureSession.confdir };
  const operations = [];
  let firstAttempt = true;
  service.docker = { async removeContainer() { operations.push('remove-proxy'); } };
  service.httpCaptureManager = { async cleanupContainer(pending) {
    operations.push('remove-proxy');
    pending.containerMayExist = false;
  }, async cleanupCa(session) {
    operations.push('remove-ca');
    assert.equal(session.confdir, '/private/runtime-capture/conf');
    if (firstAttempt) { firstAttempt = false; throw new Error('CA removal denied'); }
    session.caCleanupPending = false;
  } };

  const failed = await service.finalizeHttpCapture(run);
  assert.equal(failed.httpCaptureCleanupResources.containerMayExist, false);
  assert.equal(failed.httpCaptureCleanupResources.caMayExist, true);
  assert.equal(failed.httpCapture.error, 'collector exited 9');
  assert.ok(failed.httpCapture.gaps.includes('CA removal denied'));
  const restored = JSON.parse(JSON.stringify(failed));
  const cleaned = await service.finalizeHttpCapture(restored);
  assert.deepEqual(operations, ['remove-proxy', 'remove-ca', 'remove-ca']);
  assert.equal(cleaned.httpCaptureCleanupResources, null);
  assert.equal(cleaned.httpCaptureSession.caCleanupPending, false);
  assert.equal(cleaned.httpCapture.status, 'failed');
  assert.equal(cleaned.httpCapture.error, 'collector exited 9');
  assert.equal(cleaned.egress.networkName, run.egress.networkName);
});

test('kernel snapshot failure preserves already finalized diagnostic capture', async () => {
  const { GuardService } = await import('../lib/guardd/service.js');
  const service = Object.create(GuardService.prototype);
  service.httpCaptureManager = { async stop(session) {
    session.stopped = true;
    return { records: [], debugArtifacts: { flowPath: session.flowPath, debugPath: session.debugPath,
      stats: { complete: true, issues: [] } } };
  } };
  service.scopedEgress = { async snapshotRun() { throw new Error('sensor snapshot unavailable'); } };
  const result = await service.captureFinalEgressSnapshot(captureRun());
  assert.equal(result.httpCapture.status, 'complete');
  assert.equal(result.evidenceComplete, false);
  assert.equal(result.egress.finalSnapshotError.message, 'sensor snapshot unavailable');
});

test('debug capture gaps report partial even when the collector exits successfully', async () => {
  const { GuardService } = await import('../lib/guardd/service.js');
  const service = Object.create(GuardService.prototype);
  service.httpCaptureManager = { async stop(session) {
    session.stopped = true;
    return { records: [], debugArtifacts: { flowPath: session.flowPath, debugPath: session.debugPath,
      stats: { complete: false, issues: ['archive quota exceeded'] } } };
  } };
  const result = await service.finalizeHttpCapture(captureRun());
  assert.equal(result.httpCapture.status, 'partial');
  assert.ok(result.httpCapture.gaps.includes('archive quota exceeded'));
  assert.equal(result.httpCapture.policyEligible, false);
});

test('restart finishes a stopped runner proxy without removing its retained bridge', async () => {
  const { GuardService } = await import('../lib/guardd/service.js');
  const service = Object.create(GuardService.prototype);
  const run = { ...captureRun(), status: 'stopped', containerId: 'stopped-runner' };
  const operations = [];
  service.auditExplicitlyDisabled = true;
  service.store = {
    async listRuns() { return [run]; },
    async writeRun(value) { operations.push('persist'); return value; },
  };
  service.httpCaptureManager = { async stop(session) {
    operations.push('stop-proxy');
    session.stopped = true;
    return { records: [], debugArtifacts: { stats: { complete: true, issues: [] } } };
  } };
  service.closeAuditCapability = async () => { operations.push('close-audit'); };
  service.scopedEgress = { async detachRun() { assert.fail('retained runner still owns bridge'); } };

  const [recovered] = await service.recoverAuditState();
  assert.deepEqual(operations, ['stop-proxy', 'persist', 'close-audit']);
  assert.equal(recovered.status, 'stopped');
  assert.equal(recovered.httpCapture.status, 'complete');
  assert.equal(recovered.httpCaptureSession.stopped, true);
  assert.equal(recovered.egress.networkName, run.egress.networkName);
});

test('restart cleans the bridge if startup stopped its proxy before recording network cleanup', async () => {
  const { GuardService } = await import('../lib/guardd/service.js');
  const service = Object.create(GuardService.prototype);
  const run = { ...captureRun(), status: 'network-prepared', containerId: null };
  run.httpCaptureSession.stopped = true;
  run.httpCapture.status = 'failed';
  const operations = [];
  service.store = {
    async listRuns() { return [run]; },
    async writeRun(value) { return value; },
  };
  service.httpCaptureManager = { async stop() { assert.fail('proxy is already stopped'); } };
  service.scopedEgress = {
    async snapshotRun() { operations.push('snapshot'); return { complete: false }; },
    async detachRun(value) {
      assert.equal(value.httpCaptureSession.stopped, true);
      operations.push('detach-bridge');
    },
  };
  service.closeAuditCapability = async () => {};

  const [recovered] = await service.recoverAuditState();
  assert.deepEqual(operations, ['snapshot', 'detach-bridge']);
  assert.equal(recovered.status, 'failed');
  assert.equal(recovered.failure.cleanupVerified, true);
  assert.equal(recovered.evidenceComplete, false);
});

test('restart retries private CA cleanup after the proxy container is already gone', async () => {
  const { GuardService } = await import('../lib/guardd/service.js');
  const service = Object.create(GuardService.prototype);
  const run = { ...captureRun(), status: 'stopped', containerId: 'stopped-runner' };
  Object.assign(run.httpCaptureSession, { stopped: true, caCleanupPending: true,
    confdir: '/private/runtime-capture/conf' });
  run.httpCaptureCleanupResources = { containerMayExist: false, caMayExist: true,
    caDirectory: run.httpCaptureSession.confdir };
  run.httpCapture.status = 'failed';
  let cleanups = 0;
  service.auditExplicitlyDisabled = true;
  service.store = {
    async listRuns() { return [run]; },
    async writeRun(value) { return value; },
  };
  service.docker = { async removeContainer() { assert.fail('proxy was already removed'); } };
  service.httpCaptureManager = { async cleanupCa(session) {
    cleanups += 1;
    session.caCleanupPending = false;
  } };
  service.closeAuditCapability = async () => {};

  const [recovered] = await service.recoverAuditState();
  assert.equal(cleanups, 1);
  assert.equal(recovered.httpCaptureCleanupResources, null);
  assert.equal(recovered.httpCaptureSession.caCleanupPending, false);
  assert.equal(recovered.httpCapture.status, 'failed');
});

test('startup recovery retains private CA cleanup failures before releasing the bridge', async () => {
  const { GuardService } = await import('../lib/guardd/service.js');
  const service = Object.create(GuardService.prototype);
  const run = { ...captureRun(), status: 'failed', containerId: null };
  Object.assign(run.httpCaptureSession, { stopped: true, caCleanupPending: true,
    confdir: '/private/runtime-capture/conf' });
  service.store = {
    async listRuns() { return [run]; },
    async writeRun(value) { return value; },
  };
  service.httpCaptureManager = { async cleanupCa() { throw new Error('CA removal denied'); } };
  service.scopedEgress = {
    async snapshotRun() { return { complete: false }; },
    async detachRun() { assert.fail('private CA cleanup is still pending'); },
  };
  service.closeAuditCapability = async () => {};

  const [recovered] = await service.recoverAuditState();
  assert.equal(recovered.status, 'quarantined');
  assert.equal(recovered.failure.cleanupVerified, false);
  assert.equal(recovered.httpCaptureCleanupResources.caMayExist, true);
  assert.equal(recovered.httpCapture.error, 'CA removal denied');
  assert.equal(recovered.cleanupFailures[0].cleanupCritical, true);
});

test('restart retains a critical cleanup failure when a stopped runner proxy cannot be removed', async () => {
  const { GuardService } = await import('../lib/guardd/service.js');
  const service = Object.create(GuardService.prototype);
  const run = { ...captureRun(), status: 'stopped', containerId: 'stopped-runner' };
  run.httpCaptureSession.stopped = true;
  run.httpCapture.status = 'failed';
  run.httpCapture.error = 'proxy removal failed';
  run.httpCaptureCleanupResources = { containerMayExist: true, containerName: 'residual-proxy' };
  service.store = {
    async listRuns() { return [run]; },
    async writeRun(value) { return value; },
  };
  service.docker = { async removeContainer() { throw new Error('still unavailable'); } };
  service.closeAuditCapability = async () => {};

  const [recovered] = await service.recoverAuditState();
  assert.equal(recovered.status, 'quarantined');
  assert.equal(recovered.httpCapture.status, 'failed');
  assert.equal(recovered.cleanupFailures[0].name, 'http-capture');
  assert.equal(recovered.cleanupFailures[0].cleanupCritical, true);
});

test('failed runner containment still stops its diagnostic proxy and retains its bridge', async () => {
  const { GuardService } = await import('../lib/guardd/service.js');
  const service = Object.create(GuardService.prototype);
  const run = { ...captureRun(), status: 'running', containerId: 'uncontained-runner' };
  service.captureStoppedRuntimeLogTail = async () => null;
  service.store = { async writeRun(value) { return value; } };
  service.docker = {
    async pauseContainer() { throw new Error('pause failed'); },
    async removeContainer() { throw new Error('remove failed'); },
  };
  service.httpCaptureManager = { async stop(session) {
    session.stopped = true;
    return { records: [], debugArtifacts: { stats: { complete: true, issues: [] } } };
  } };
  service.scopedEgress = { async detachRun() { assert.fail('uncontained runner still owns bridge'); } };

  const result = await service.quarantineRunExclusive(run, []);
  assert.equal(result.httpCaptureSession.stopped, true);
  assert.equal(result.httpCapture.policyEligible, false);
  assert.equal(result.quarantineActive, true);
  assert.equal(result.evidenceComplete, false);
  assert.equal(result.cleanupFailures[0].name, 'docker-containment');
});

test('runtime capture rejects unsupported modes before any launch work', async () => {
  const { GuardService } = await import('../lib/guardd/service.js');
  const service = Object.create(GuardService.prototype);
  for (const mode of ['egress-audit', 'egress-enforce', 'observe']) {
    await assert.rejects(service.startRunExclusive({ workload: 'run', mode, httpCapture: 'mitmproxy' }),
      /only for egress-learn/);
  }
  await assert.rejects(service.startRunExclusive({ workload: 'run', mode: 'egress-learn', httpCapture: 'unsupported' }),
    /none, mitmproxy, or burp/);
});
