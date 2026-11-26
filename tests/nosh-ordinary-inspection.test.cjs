const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const path = require('node:path');
const os = require('node:os');
const tls = require('node:tls');
const test = require('node:test');

const containerId = 'b'.repeat(64);
const proxyId = 'c'.repeat(64);
const networkId = 'e'.repeat(64);

async function fixture(t) {
  const { OrdinaryInspection } = await import('../lib/guardd/ordinary-inspection.js');
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'nosh-inspection-'));
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  const workdir = path.join(root, 'workspace');
  await fs.mkdir(workdir);
  const runs = new Map();
  const events = [];
  const docker = {
    items: new Map(),
    async listContainers({ filters }) {
      const [key, id] = filters.label[0].split('=');
      return [...this.items.values()].filter(item => item.Config.Labels[key] === id);
    },
    async inspectContainer(id) {
      if (!this.items.has(id)) throw Object.assign(new Error('absent'), { statusCode: 404 });
      return this.items.get(id);
    },
    async inspectImage() { return { Id: 'sha256:' + 'a'.repeat(64), Config: {} }; },
    async inspectNetwork() { return { Id: networkId, Name: 'private-network' }; },
    async connectNetwork(id, container) {
      assert.equal(id, networkId);
      this.items.get(container).NetworkSettings.Networks['private-network'] = { NetworkID: id };
    },
    async disconnectNetwork(id, container) {
      assert.equal(id, networkId);
      delete this.items.get(container).NetworkSettings.Networks['private-network'];
    },
    async removeContainer(id, force) {
      assert.equal(this.items.get(id).State.Status, 'created');
      assert.equal(force, false);
      this.items.delete(id);
    },
    async stopContainer(id) {
      assert.equal(id, containerId);
      this.items.get(id).State = { Running: false, Status: 'exited' };
    },
    async readPublicTrustArchive(_id, source) {
      if (source !== '/etc/ssl/certs/ca-certificates.crt') return { statusCode: 404 };
      const cert = Buffer.from(tls.rootCertificates[1]);
      const header = Buffer.alloc(512);
      header.write(cert.length.toString(8), 124);
      header[156] = 48;
      return { statusCode: 200, body: Buffer.concat([header, cert]), truncated: false };
    },
  };
  const store = { root: path.join(root, 'state'), evidencePath: id => path.join(root, id),
    async writeRun(run) { runs.set(run.runId, structuredClone(run)); },
    async readRun(id) { return structuredClone(runs.get(id)); }, async listRuns() { return [...runs.values()]; } };
  const service = { store, docker, async startAuditCapability() { return { socketPath: path.join(root, 'audit', 'socket') }; },
    async closeAuditCapability() {}, verifyRunnerAuditCapability() {}, async startCodexAuditCollector() {},
    async appendAuditEvent(id, event) { events.push([id, event.eventType]); },
    httpCaptureManager: {
      async start(input) {
        const caPath = path.join(input.bundleDir, 'ca.pem');
        const collector = path.join(input.bundleDir, 'http-capture');
        await fs.mkdir(collector, { mode: 0o700 });
        const evidencePath = path.join(collector, 'http.ndjson');
        await fs.writeFile(caPath, tls.rootCertificates[0]);
        await fs.writeFile(evidencePath, '', { mode: 0o600 });
        const attemptId = '11111111-1111-4111-a111-111111111111';
        const session = { runId: input.runId, attemptId, caPath, evidencePath, networkId,
          networkName: 'private-network', proxyIpv4: '172.30.0.2', proxyPort: 8080, containerId: proxyId };
        docker.items.set(proxyId, { Id: proxyId, State: { Running: true },
          Config: { Labels: { 'io.notty.guard.http-attempt': attemptId } },
          NetworkSettings: { Networks: { 'private-network': { IPAddress: session.proxyIpv4, NetworkID: networkId } } } });
        await input.onAttempt(session);
        return session;
      },
    },
  };
  const manager = new OrdinaryInspection(service);
  const owner = { ownerUid: process.getuid(), ownerGid: process.getgid(), ownerHome: root };
  const prepare = failureMode => manager.action('prepare', { ...owner, phase: 'dev', workdir,
    provider: 'mitmproxy', failureMode });
  const create = receipt => {
    const item = { Id: containerId, State: { Running: false, Status: 'created' }, Image: 'sha256:' + 'a'.repeat(64),
      Config: { Env: Object.entries(receipt.environment).map(([k,v]) => k + '=' + v), Labels: receipt.labels },
      Mounts: [{ Type: 'bind', Source: workdir, Destination: workdir }, ...receipt.mounts.map(m =>
        ({ Type: 'bind', Source: m.source, Destination: m.target, RW: false }))],
      HostConfig: { NetworkMode: 'bridge' }, NetworkSettings: { Networks: {} } };
    docker.items.set(containerId, item);
    return item;
  };
  const bind = r => manager.action('bind', { ...owner, captureId: r.captureId, containerId });
  return { service, manager, owner, runs, prepare, create, bind, events, docker };
}

test('startup records a collector gap and distinguishes required and best effort', async t => {
  const f = await fixture(t);
  f.service.httpCaptureManager.start = async () => { throw new Error('collector image absent'); };
  const r = await f.prepare('best-effort');
  assert.equal(r.environment.HTTP_PROXY, undefined);
  assert.equal(r.environment.NOSH_AUDIT_RUN_ID, r.runId);
  assert.deepEqual(r.gaps, ['collector-start-failed']);
  f.create(r);
  await f.bind(r);
  await assert.rejects(f.prepare('required'), /collector image absent/);
  assert.equal([...f.runs.values()].at(-1).httpCapture.status, 'failed');
});

test('ordinary bind verifies ownership, workspace, private mounts and image trust before admission', async t => {
  const f = await fixture(t);
  const r = await f.prepare('required');
  await assert.rejects(f.manager.action('status', { ownerUid: f.owner.ownerUid + 1, captureId: r.captureId }), /owner mismatch/);
  const item = f.create(r);
  item.Config.Labels = {};
  await assert.rejects(f.bind(r), /identity changed/);
  item.Config.Labels = r.labels;
  item.Mounts[0].Source = '/another-workspace';
  await assert.rejects(f.bind(r), /workspace or role/);
  item.Mounts[0].Source = item.Mounts[0].Destination;
  item.Mounts.push({ Type: 'bind', Source: f.service.store.root, Destination: '/untrusted' });
  await assert.rejects(f.bind(r), /private Guard resources/);
  item.Mounts.pop();
  await f.bind(r);
  const bundle = await fs.readFile(r.mounts.find(m => m.target === '/run/nosh-inspection-trust.pem').source, 'utf8');
  assert.equal((bundle.match(/BEGIN CERTIFICATE/g) || []).length, 2);
  assert.equal(item.NetworkSettings.Networks['private-network'].NetworkID, networkId);
});

test('pre-start collector loss safely recreates only a never-started best-effort workload', async t => {
  const f = await fixture(t);
  const r = await f.prepare('best-effort');
  f.create(r);
  f.docker.items.delete(proxyId);
  f.service.httpCaptureManager.stop = async session => { session.stopped = true; };
  const replacement = await f.bind(r);
  assert.equal(replacement.recreate, true);
  assert.equal(f.docker.items.has(containerId), false);
  assert.equal(replacement.captureId, r.captureId);
  assert.equal(replacement.environment.HTTPS_PROXY, undefined);
  f.create(replacement);
  await f.bind(replacement);
});

for (const mode of ['best-effort','required']) {
  test('collector loss in ' + mode + ' mode follows the explicit workload policy', async t => {
    const f = await fixture(t);
    const r = await f.prepare(mode);
    const item = f.create(r);
    await f.bind(r);
    item.State = { Status: 'running', Running: true };
    f.docker.items.delete(proxyId);
    const run = await f.service.store.readRun(r.captureId);
    run.recoveryAttempts = 3; // exercise exhaustion without live Docker recovery
    // Exercise real containment with evidence I/O covered in separate importer tests.
    f.manager.cleanSession = async state => { state.captureCleaned = true; };
    await f.manager.supervise(run, false);
    const stored = f.runs.get(r.runId);
    assert.equal(item.State.Running, mode === 'best-effort');
    assert.equal(stored.httpCapture.intervals[0].endedAt, null);
    assert.equal(stored.httpCapture.status, mode === 'required' ? 'failed' : 'partial');
    assert.ok(f.events.some(([id, type]) => id === r.runId && type === 'inspection.coverage.gap'));
  });
}

test('best-effort recovery closes the gap only after the original endpoint is usable', async t => {
  const f = await fixture(t);
  const r = await f.prepare('best-effort');
  const item = f.create(r);
  await f.bind(r);
  item.State = { Status: 'running', Running: true };
  const run = await f.service.store.readRun(r.captureId);
  const prior = run.inspectionSession;
  const proxy = f.docker.items.get(proxyId);
  f.docker.items.delete(proxyId);
  // The first writer exited before any bytes reached disk.
  await fs.unlink(prior.evidencePath);
  f.service.httpCaptureManager.recover = async previous => {
    assert.equal(previous.networkId, networkId);
    const attemptId = '33333333-3333-4333-a333-333333333333';
    const replacement = { ...previous, containerId: 'f'.repeat(64), attemptId,
      evidencePath: path.join(run.evidenceDir, 'http-capture', 'attempt-' + attemptId, 'http.ndjson') };
    await fs.mkdir(path.dirname(replacement.evidencePath));
    await fs.writeFile(replacement.evidencePath, '', { mode: 0o600 });
    f.docker.items.set(replacement.containerId, { ...proxy, Id: replacement.containerId,
      Config: { Labels: { 'io.notty.guard.http-attempt': replacement.attemptId } } });
    return replacement;
  };
  await f.manager.supervise(run, false);
  const state = f.runs.get(r.runId);
  assert.equal(item.State.Running, true);
  assert.equal(state.httpCapture.status, 'running');
  assert.equal(state.inspectionSession.proxyIpv4, prior.proxyIpv4);
  assert.ok(state.httpCapture.intervals[0].endedAt);
  assert.ok(f.events.some(([id,type]) => id === run.runId && type === 'inspection.coverage.resumed'));
});

test('lost Docker create response cleans up only the uniquely receipt-bound stopped workload', async t => {
  const f = await fixture(t);
  f.service.httpCaptureManager.start = async () => { throw new Error('collector absent'); };
  const r = await f.prepare('best-effort');
  const item = f.create(r);
  const other = { ...item, Id: 'd'.repeat(64) };
  f.docker.items.set(other.Id, other);
  const stop = () => f.manager.action('stop', { ...f.owner, captureId: r.captureId });
  await assert.rejects(stop(), /ambiguous/);
  assert.ok(f.docker.items.has(containerId));
  f.docker.items.delete(other.Id);
  await stop();
  assert.equal(f.docker.items.has(containerId), false);
});
