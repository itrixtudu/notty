const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');
const { randomUUID } = require('node:crypto');
async function fixture(t, extra = {}) {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'burp-manager-'));
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  const id = randomUUID(), directory = path.join(root, id);
  await fs.mkdir(directory, { mode: 0o700 });
  const session = { schemaVersion: 1, captureId: id, root: directory, ownerUid: process.getuid(), state: 'review', stopped: false, markers: [], ...extra };
  await fs.writeFile(path.join(directory, 'session.json'), JSON.stringify(session), { mode: 0o600 });
  return { root, id, session, manager: await import('../lib/guardd/burp-capture-manager.js') };
}
test('Burp records are owner-bound and immutable identities are validated', async t => {
  const f = await fixture(t);
  assert.equal((await f.manager.readManagedBurpCapture(f.id, { root: f.root })).captureId, f.id);
  await assert.rejects(f.manager.readManagedBurpCapture('../escape', { root: f.root }), /invalid/);
  await fs.chmod(path.join(f.session.root, 'session.json'), 0o644);
  await assert.rejects(f.manager.readManagedBurpCapture(f.id, { root: f.root }), /unsafe/);
});
test('Burp session symlink is refused without following another record', async t => {
  const f = await fixture(t);
  const target = path.join(f.session.root, 'session.json');
  await fs.rename(target, target + '.real'); await fs.symlink(target + '.real', target);
  await assert.rejects(f.manager.readManagedBurpCapture(f.id, { root: f.root }), /ELOOP/);
});
test('profile completion preserves the interactive session and marks its timeline', async t => {
  const f = await fixture(t, { state: 'running' });
  const result = await f.manager.finishManagedBurpProfile(f.id, { root: f.root });
  assert.equal(result.state, 'review'); assert.equal(result.stopped, false);
  assert.equal(result.markers[0].kind, 'profile-finished');
});
test('completed capture opens only its existing archive', async t => {
  const f = await fixture(t, { state: 'complete', stopped: true, phase: 'build' });
  assert.deepEqual(await f.manager.openManagedBurpCapture(f.id, { root: f.root }, { startArchiveViewer: async () => ({ viewer: { containerId: 'a'.repeat(64) }, url: 'http://127.0.0.1:8081' }) }), { viewer: 'mitmproxy', url: 'http://127.0.0.1:8081' });
});
test('missing approved image stops before creating a session or Docker resources', async t => {
  const f = await fixture(t, { state: 'complete', stopped: true });
  let calls = 0;
  await assert.rejects(f.manager.startManagedBurpCapture({ root: f.root, phase: 'build', workspace: '/workspace' }, { imageReceipt: path.join(f.root, 'missing'), spawnSyncImpl() { calls++; } }), /ENOENT/);
  assert.equal(calls, 0); assert.equal((await fs.readdir(f.root)).length, 1);
});

async function chain(t, options = {}) {
  const f = await fixture(t, { state: 'complete', stopped: true });
  const sync = require('node:fs');
  const { spawnSync } = require('node:child_process');
  const cert = path.join(f.root, 'test-ca.pem');
  const generated = spawnSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', path.join(f.root, 'test-key.pem'), '-out', cert, '-days', '1', '-subj', '/CN=Nosh fixture'], { encoding: 'utf8' });
  assert.equal(generated.status, 0, generated.stderr);
  const imageId = `sha256:${'e'.repeat(64)}`;
  const receipt = path.join(f.root, 'image.json');
  await fs.writeFile(receipt, JSON.stringify({ imageId, jarSha256: 'f'.repeat(64) }), { mode: 0o600 });
  const calls = [];
  const state = { container: null, network: null, recordStopped: false, removed: false };
  const deps = {
    imageReceipt: receipt, startupTimeoutMs: options.timeout ?? 1000,
    recorderStart: async input => ({ runId: input.runId, containerId: 'a'.repeat(64), networkName: 'recorder-egress', networkId: 'b'.repeat(64), caPath: cert, proxyPort: 8080, attemptId: 'recorder-attempt', flowPath: path.join(input.bundleDir, 'http-capture/flows.mitm'), debugPath: path.join(input.bundleDir, 'http-capture/debug.ndjson'), stopped: false }),
    recorderStop: async recorder => { calls.push(['recorder-stop']); recorder.stopped = true; state.recordStopped = true; return { debugArtifacts: { stats: { complete: true } } }; },
    recorderCleanup: () => calls.push(['recorder-cleanup']), stopProfile: async () => calls.push(['profile-stop']),
    spawnSyncImpl(command, args) {
      assert.equal(command, 'docker'); calls.push(args);
      const result = value => ({ status: 0, stdout: typeof value === 'string' ? value : JSON.stringify(value), stderr: '' });
      const labels = () => Object.fromEntries(args.flatMap((value, i) => value === '--label' ? [args[i + 1].split('=')] : []));
      if (args[0] === 'image') return result([{ Id: imageId, Config: { Labels: { 'io.notty.burp.ui-abi': '1', 'io.notty.burp.version': '2026.11.1', 'io.notty.burp.jar-sha256': 'f'.repeat(64) } } }]);
      if (args[0] === 'network' && args[1] === 'create') { state.network = { Id: 'c'.repeat(64), Labels: labels() }; return result(state.network.Id); }
      if (args[0] === 'network' && args[1] === 'connect') {
        state.network.Containers = { [args.at(-1)]: { IPv4Address: '172.30.0.3/16', MacAddress: '02:42:ac:1e:00:03' } };
        return result('');
      }
      if (args[0] === 'run') {
        const capture = labels()['io.notty.burp.capture'];
        state.container = { Id: 'd'.repeat(64), Image: imageId, State: { Running: true }, Config: { Labels: labels() }, NetworkSettings: { Networks: { [`nosh-burp-${capture}`]: { IPAddress: '172.30.0.2' } } } };
        const mount = args[args.indexOf('--mount') + 1].split(',').find(value => value.startsWith('src=')).slice(4);
        sync.copyFileSync(cert, path.join(mount, 'burp-ca.pem'));
        sync.writeFileSync(path.join(mount, 'ready.json'), JSON.stringify({ proxyPort: 8080, uiPort: 6080, caFile: '/private/burp-ca.pem' }), { mode: 0o600 });
        if (options.unknownCreate) return { status: 1, stderr: 'timeout', stdout: '' };
        return result(state.container.Id);
      }
      if (args[0] === 'inspect') {
        if (args[1] === 'a'.repeat(64)) return result([{ Id: args[1], State: { Running: !state.recordStopped }, Config: { Labels: { 'io.notty.guard.http-attempt': 'recorder-attempt' } } }]);
        return state.removed ? { status: 1, stderr: 'No such container' } : result([state.container]);
      }
      if (args[0] === 'ps') return result(state.container?.Id || '');
      if (args[0] === 'stop') { state.container.State.Running = false; return result(''); }
      if (args[0] === 'rm') { state.removed = true; return result(''); }
      if (args[0] === 'network' && args[1] === 'inspect') return state.network ? result([state.network]) : { status: 1, stderr: options.networkError || 'No such network' };
      if (args[0] === 'network' && args[1] === 'rm') return result('');
      throw new Error('unexpected docker call: ' + args.join(' '));
    },
  };
  const input = { root: f.root, workspace: f.root, phase: 'dev', runId: 'profile-one' };
  return { ...f, calls, state, input, deps };
}
test('managed chain gates admission on its CA and uses an internal isolated Burp container', async t => {
  const f = await chain(t);
  const session = await f.manager.startManagedBurpCapture(f.input, f.deps);
  assert.equal(session.state, 'running'); assert.equal(session.proxyIpv4, '172.30.0.2'); assert.equal(session.policyEligible, false);
  const created = f.calls.find(args => args[0] === 'run');
  assert.ok(created.includes('--pull=never')); assert.ok(created.includes('--read-only')); assert.ok(created.includes('1')); assert.ok(created.includes('2g'));
  assert.ok(f.calls.find(args => args[0] === 'network' && args[1] === 'create').includes('--internal'));
  await assert.rejects(f.manager.startManagedBurpCapture(f.input, f.deps), /is active/);
  const done = await f.manager.stopManagedBurpCapture(session.captureId, f.input, f.deps);
  assert.equal(done.state, 'complete'); assert.equal(done.stopped, true);
  assert.ok(f.calls.findIndex(args => args[0] === 'profile-stop') < f.calls.findIndex(args => args[0] === 'stop'));
  assert.ok(f.calls.findIndex(args => args[0] === 'rm') < f.calls.findIndex(args => args[0] === 'recorder-stop'));
});
test('pending first-run session is reused after setup and repeated opens rotate tokens', async t => {
  const f = await chain(t, { timeout: 0 });
  let id;
  await assert.rejects(f.manager.startManagedBurpCapture(f.input, f.deps), e => { id = e.captureId; return /setup is pending/.test(e.message); });
  const first = await f.manager.openManagedBurpCapture(id, f.input, f.deps);
  const second = await f.manager.openManagedBurpCapture(id, f.input, f.deps);
  assert.notEqual(first.url, second.url);
  const resumed = await f.manager.startManagedBurpCapture({ ...f.input, runId: 'profile-two' }, f.deps);
  assert.equal(resumed.captureId, id); assert.equal(resumed.profileRunId, 'profile-two');
  assert.equal(f.calls.filter(args => args[0] === 'run').length, 1);
  await f.manager.stopManagedBurpCapture(id, f.input, f.deps);
});

test('ordinary Burp binds the recorder to the audit run, ignores the profile watchdog and finalizes on workload exit', async t => {
  const f = await chain(t);
  const bundleDir = path.join(f.root, 'ordinary-evidence');
  const input = { ...f.input, purpose: 'inspection', bundleDir, archive: false,
    scanRules: [{ id: 'fixture', keyword: 'private-marker' }] };
  const start = f.deps.recorderStart;
  f.deps.recorderStart = async options => {
    assert.equal(options.purpose, 'inspection');
    assert.equal(options.runId, input.runId);
    assert.equal(options.bundleDir, bundleDir);
    assert.deepEqual(options.scanRules, input.scanRules);
    assert.equal(options.archive, false);
    return { ...await start(options), flowPath: null, evidencePath: path.join(bundleDir, 'http-capture/http.ndjson') };
  };
  f.deps.recorderStop = async recorder => {
    recorder.stopped = true;
    return { source: { hash: 'sha256:' + 'c'.repeat(64), complete: true, content: Buffer.from('private') } };
  };
  const session = await f.manager.startManagedBurpCapture(input, f.deps);
  assert.equal(session.metadataPath, session.recorder.evidencePath);
  f.state.recordStopped = true;
  const link = Object.values(f.state.network.Containers)[0];
  const newId = '9'.repeat(64);
  f.deps.recorderRecover = async old => {
    f.state.network.Containers = {};
    return { ...old, containerId: newId };
  };
  f.deps.dockerClient = { async request(method, endpoint, data) {
    assert.equal(method, 'POST');
    assert.equal(endpoint, `/networks/${session.networkId}/connect`);
    assert.deepEqual(data, { Container: newId, EndpointConfig: { Aliases: ['nosh-recorder'], MacAddress: link.MacAddress } });
    f.state.network.Containers[newId] = link;
  } };
  const recovered = await f.manager.recoverManagedBurpCapture(session, f.deps);
  assert.equal(recovered.proxyIpv4, session.proxyIpv4);
  assert.equal(recovered.recorder.containerId, newId);
  assert.deepEqual(recovered.recorderLink, session.recorderLink);
  f.state.container.State.Running = false;
  assert.deepEqual(await f.manager.checkManagedBurpCaptures(input, f.deps), []);
  await f.manager.finishManagedBurpProfile(session.captureId, input);
  const result = await f.manager.stopManagedBurpCapture(session.captureId, input, f.deps);
  assert.equal(result.state, 'complete');
  assert.deepEqual(result.recorder.normalizedSource, { hash: 'sha256:' + 'c'.repeat(64), complete: true });
  await assert.rejects(f.manager.openManagedBurpCapture(session.captureId, input, f.deps), /retention was disabled/);
  await assert.rejects(fs.stat(session.burpRoot), { code: 'ENOENT' });
});
test('lost create reply reconciles exact attempt identity and retains cleanup receipts', async t => {
  const f = await chain(t, { unknownCreate: true });
  let id;
  await assert.rejects(f.manager.startManagedBurpCapture(f.input, f.deps), e => { id = e.captureId; return /failed/.test(e.message); });
  const session = await f.manager.readManagedBurpCapture(id, f.input);
  assert.equal(session.containerId, 'd'.repeat(64)); assert.equal(session.containerCreationUnknown, false); assert.equal(session.state, 'cleanup-pending');
  await f.manager.stopManagedBurpCapture(id, f.input, f.deps);
});
test('daemon health reconciliation stops a failed proxy and retains a partial archive', async t => {
  const f = await chain(t);
  const s = await f.manager.startManagedBurpCapture(f.input, f.deps);
  f.state.container.State.Running = false;
  const health = await f.manager.checkManagedBurpCaptures(f.input, f.deps);
  assert.deepEqual(health.map(value => value.healthy), [false]);
  const saved = await f.manager.readManagedBurpCapture(s.captureId, f.input);
  assert.equal(saved.state, 'partial'); assert.match(saved.failure, /exited/);
});

test('detached BUILD monitor observes only its capture until it closes', { skip: process.getuid() === 0 }, async () => {
  const { monitorCapture } = await import('../scripts/nosh-burp-monitor.mjs');
  const id = '11111111-1111-4111-8111-111111111111';
  let reads = 0; let checks = 0; let sleeps = 0;
  await monitorCapture(id, {
    read: async (captureId, input) => { assert.equal(captureId, id); assert.equal(input.ownerUid, process.getuid()); return { phase: 'build', stopped: ++reads === 3 }; },
    check: async (input, deps) => { assert.equal(input.captureId, id); assert.equal(typeof deps.stopProfile, 'function'); checks++; if (checks === 1) throw new Error('transient Docker outage'); },
    sleep: async delay => { assert.equal(delay, 2000); sleeps++; },
  });
  assert.equal(checks, 2); assert.equal(sleeps, 2);
});


test('capture cleanup resumes after exact desktop and internal network are already absent', async t => {
  const f = await chain(t);
  const session = await f.manager.startManagedBurpCapture(f.input, f.deps);
  f.state.removed = true; f.state.network = null;
  const stopped = await f.manager.stopManagedBurpCapture(session.captureId, f.input, f.deps);
  assert.equal(stopped.stopped, true);
  assert.equal(stopped.networkId, null);
  assert.equal(f.calls.some(args => args[0] === 'network' && args[1] === 'rm'), false);
});
test('network inspection failure retains pending cleanup instead of treating it as missing', async t => {
  const f = await chain(t, { networkError: 'permission denied' });
  const session = await f.manager.startManagedBurpCapture(f.input, f.deps);
  f.state.network = null;
  await assert.rejects(f.manager.stopManagedBurpCapture(session.captureId, f.input, f.deps), /permission denied/);
  assert.equal((await f.manager.readManagedBurpCapture(session.captureId, f.input)).state, 'cleanup-pending');
});
