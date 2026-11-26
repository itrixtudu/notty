const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const { spawn } = require('node:child_process');
const { pathToFileURL } = require('node:url');
const { EventEmitter } = require('node:events');
const { Readable } = require('node:stream');

const image = letter => `sha256:${letter.repeat(64)}`;

function fixture(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'guard-pair-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const workdir = path.join(root, 'workspace');
  fs.mkdirSync(workdir, { mode: 0o700 });
  if (process.getuid() === 0) fs.chownSync(workdir, 1000, 1000);
  const stat = fs.statSync(workdir);
  const limits = { memoryBytes: 1024 * 1024 * 1024, nanoCpus: 500_000_000, pids: 128, tmpBytes: 128 * 1024 * 1024 };
  const policy = {
    schemaVersion: 1, boundary: 'nosh-unix-pair-v1', workload: 'dev',
    workspace: { key: crypto.createHash('sha256').update(workdir).digest('hex'), dev: String(stat.dev), ino: String(stat.ino) },
    roles: {
      workload: { imageDigest: image('a'), command: ['sh', '-l'], workingDirectory: workdir, resources: { ...limits } },
      service: { imageDigest: image('b'), services: ['collab', 'notty-mcp'], resources: { ...limits } },
    },
  };
  return { root, workdir, policy, uid: stat.uid, gid: stat.gid };
}

test('pair policy binds images, roles, commands and the existing aggregate resource budget', async t => {
  const { policy } = fixture(t);
  const { servicePairDigest, assertRoleBinding, normalizeServicePairPolicy } = await import('../lib/guard/service-pair.js');
  const digest = servicePairDigest(policy);
  assert.equal(servicePairDigest({ ...policy, roles: { ...policy.roles,
    service: { ...policy.roles.service, services: ['notty-mcp', 'collab'] } } }), digest);
  const changed = structuredClone(policy);
  changed.roles.workload.command.push('-c', 'true');
  assert.notEqual(servicePairDigest(changed), digest);
  assert.throws(() => assertRoleBinding({ role: 'service', pairDigest: digest },
    { role: 'workload', pairDigest: digest }), /exact service-pair role/);
  assert.throws(() => assertRoleBinding(null, { role: 'service', pairDigest: digest }), /exact service-pair role/);
  changed.roles.service.resources.memoryBytes = 4 * 1024 * 1024 * 1024;
  assert.throws(() => normalizeServicePairPolicy(changed), /aggregate memoryBytes/);
});

test('role activation slots cannot consume a standalone or other-role approval', async t => {
  const { policy, root } = fixture(t);
  const { servicePairDigest } = await import('../lib/guard/service-pair.js');
  const { EbpfActivationStore } = await import('../lib/guardd/ebpf-activation-store.js');
  const options = { stateDir: root, workspaceKey: policy.workspace.key, workload: 'dev' };
  const standalone = new EbpfActivationStore(options);
  const service = new EbpfActivationStore({ ...options, role: 'service' });
  const workload = new EbpfActivationStore({ ...options, role: 'workload' });
  assert.equal(new Set([standalone.stateRoot, service.stateRoot, workload.stateRoot]).size, 3);
  const expected = { workspaceKey: policy.workspace.key,
    roleBinding: { role: 'service', pairDigest: servicePairDigest(policy) } };
  await assert.rejects(workload.verifyActive(expected), /another service-pair role/);
  await assert.rejects(standalone.importActivation('/does-not-exist', { expected }), /another service-pair role/);
});

test('paired runner specs isolate service state and secrets and gate only the workload command', async t => {
  const { root, workdir, policy } = fixture(t);
  const { buildRunnerSpec } = await import('../lib/guardd/runner-spec.js');
  const { GUARD_PAIR_ROLE } = await import('../lib/guardd/service-pair-runtime.js');
  const paths = Object.fromEntries(['state', 'broker', 'collab', 'client'].map(name => [name, path.join(root, name)]));
  const common = { mode: 'egress-learn', workdir, workload: 'dev', guardGatewayToken: 'g'.repeat(43),
    guardGatewayPeerIp: '10.240.0.1', network: 'none', image: image('a'), command: ['sh', '-l'] };
  const make = role => buildRunnerSpec({ ...common, runId: `${role}-id`, name: role,
    ...(role === 'service' ? { image: image('b'), command: ['node', '/app/scripts/nosh-services.mjs', '--services', 'collab,notty-mcp', '--'] } : {}),
    [GUARD_PAIR_ROLE]: { role, pairId: 'pair-id', peerRunId: 'peer', paths, policy } });
  const workload = make('workload');
  const service = make('service');
  assert.match(workload.command.join(' '), /nosh-workload-broker.* -- sh -l$/);
  assert.equal(service.command.includes('/app/scripts/nosh-workload-broker.mjs'), false);
  assert.ok(workload.spec.HostConfig.Binds.includes(`${paths.broker}:/run/notty-workload:rw`));
  assert.ok(service.spec.HostConfig.Binds.includes(`${paths.broker}:/run/notty-workload:ro`));
  assert.ok(service.spec.HostConfig.Binds.includes(`${paths.state}:/var/lib/notty:rw`));
  assert.equal(workload.spec.HostConfig.Binds.some(bind => bind.includes(paths.state)), false);
  assert.equal(service.spec.HostConfig.Binds.some(bind => bind.startsWith(`${workdir}:`)), false);
  assert.equal(service.spec.WorkingDir, '/app');
  for (const runner of [workload, service]) {
    assert.equal(runner.spec.Env.some(entry => entry.startsWith('NOTTY_GUARD_GATEWAY_TOKEN=')), false);
    assert.equal(JSON.stringify(runner.spec).includes('g'.repeat(43)), false);
    assert.equal(runner.spec.HostConfig.Memory, policy.roles.workload.resources.memoryBytes);
    assert.deepEqual(runner.spec.HostConfig.CapDrop, ['ALL']);
  }
  assert.equal(workload.spec.Env.some(entry => entry.startsWith('NOTTY_GUARD_GATEWAY_PEER_IP=')), false);
  assert.throws(() => buildRunnerSpec({ ...common, name: 'fake', startApp: true,
    pairRole: { role: 'service', paths, policy } }), /paired service\/workload admission/);
});

test('isolated Guard gateway reads one pipe credential and never retains its value in the environment', async () => {
  const url = pathToFileURL(path.resolve(__dirname, '../lib/guardGatewayAuth.js')).href;
  const token = 't'.repeat(43);
  const script = `import { authenticateGuardGatewayRequest } from ${JSON.stringify(url)};
    const request = {headers:{'x-nosh-guard-gateway-token':${JSON.stringify(token)},
      'x-nosh-guard-principal':'operator','x-nosh-guard-upstream-run':'service-run'},
      socket:{remoteAddress:'10.240.0.1'}};
    const first = authenticateGuardGatewayRequest(request);
    const second = authenticateGuardGatewayRequest(request);
    process.stdout.write(JSON.stringify({first:first.ok,second:second.ok,
      descriptor:process.env.NOTTY_GUARD_GATEWAY_TOKEN_FD || null,
      envToken:process.env.NOTTY_GUARD_GATEWAY_TOKEN || null}));`;
  const child = spawn(process.execPath, ['--input-type=module', '-e', script], {
    env: { NOTTY_ISOLATED_SERVICE: 'true', NOTTY_GUARD_MTLS: 'true',
      NOTTY_GUARD_GATEWAY_TOKEN_FD: '4', NOTTY_GUARD_GATEWAY_PEER_IP: '10.240.0.1' },
    stdio: ['ignore', 'pipe', 'pipe', 'ignore', 'pipe'],
  });
  let output = '', errors = '';
  child.stdout.on('data', chunk => { output += chunk; });
  child.stderr.on('data', chunk => { errors += chunk; });
  child.stdio[4].end(JSON.stringify({ token }));
  const code = await new Promise((resolve, reject) => { child.on('close', resolve); child.on('error', reject); });
  assert.equal(code, 0, errors);
  assert.deepEqual(JSON.parse(output), { first: true, second: true, descriptor: null, envToken: null });
});

async function mockedPair(t, failRole = null) {
  const fixtureData = fixture(t);
  const { root, workdir, policy, uid, gid } = fixtureData;
  const { startServicePair, GUARD_PAIR_ROLE, pairRuntimeRecord } = await import('../lib/guardd/service-pair-runtime.js');
  const records = new Map();
  const events = [];
  let runtime;
  const service = {
    pendingRunIdentities: new Set(),
    guardGatewayToken: () => 'g'.repeat(43),
    store: { root: path.join(root, 'guard-state'), async readRun(id) { return records.get(id); },
      async writeRun(run) { records.set(run.runId, run); return run; } },
    docker: {
      async inspectImage(id) { return { Id: id, Config: { Labels: { 'io.notty.service-abi': '1' } } }; },
      async exec(id, command, options) {
        events.push('initialize');
        assert.match(id, /^service-/);
        assert.deepEqual(command, ['node', '/app/scripts/auth-state-cli.mjs', 'init']);
        assert.equal(options.user, `${uid}:${gid}`);
        const ready = path.join(runtime.paths.client, 'ready.json');
        fs.writeFileSync(ready, JSON.stringify({ pairId: runtime.pairId, ready: true }), { mode: 0o600 });
        fs.chownSync(ready, uid, gid);
        return 'fixture-exec';
      }, async waitForExec() {},
    },
    async startRun(request) {
      runtime = request[GUARD_PAIR_ROLE];
      const role = runtime.role;
      events.push(`admit:${role}`);
      const run = { runId: request.runId, status: 'running', containerId: `${role}-container`,
        pair: pairRuntimeRecord(runtime), cgroup: { id: `${role}-cgroup` },
        namespaces: Object.fromEntries(['mnt', 'net', 'pid', 'cgroup'].map(name => [name, `${role}-${name}`])) };
      records.set(run.runId, run);
      if (role === failRole) throw new Error(`rejected ${role} policy`);
      return run;
    },
    async quarantineRun(run) { events.push(`contain:${run.pair.role}`); records.set(run.runId, { ...run, status: 'quarantined' }); },
  };
  const request = { mode: 'egress-enforce', name: 'fixture', workdir, servicePair: { policy } };
  return { start: () => startServicePair(service, request), service, events, records, ...fixtureData };
}

test('pair transaction initializes only after both roles are admitted and isolated', async t => {
  const { start, events, records, service } = await mockedPair(t);
  const run = await start();
  assert.deepEqual(events, ['admit:workload', 'admit:service', 'initialize']);
  assert.equal(run.pair.role, 'workload');
  assert.equal(run.pair.status, 'ready');
  assert.equal([...records.values()].every(member => member.pair.status === 'ready'), true);
  assert.equal(service.pendingRunIdentities.size, 0);
  assert.equal(fs.existsSync(path.join(path.dirname(path.dirname(run.pair.readyFile)), 'state/gateway-bootstrap.json')), false);
});

test('native paired learn and audit retain independent admissions and full enforce stays unavailable', async t => {
  const { startServicePair } = await import('../lib/guardd/service-pair-runtime.js');
  for (const mode of ['learn', 'audit']) {
    const { service, workdir, policy, events } = await mockedPair(t);
    const original = service.startRun;
    const profiles = { workload: '/reviewed/workload', service: '/reviewed/service' };
    service.startRun = async request => {
      assert.equal(request.mode, mode);
      const role = request.name.endsWith('-services') ? 'service' : 'workload';
      assert.equal(request.profileDir, mode === 'audit' ? profiles[role] : null);
      return original(request);
    };
    const result = await startServicePair(service, { mode, name: `native-${mode}`, workdir,
      servicePair: { policy, ...(mode === 'audit' ? { profiles } : {}) } });
    assert.equal(result.pair.status, 'ready');
    assert.deepEqual(events, ['admit:workload', 'admit:service', 'initialize']);
  }
  const { service, workdir, policy, events } = await mockedPair(t);
  await assert.rejects(startServicePair(service, { mode: 'audit', workdir,
    servicePair: { policy, profiles: { workload: '/one-profile' } } }), /independently compiled/);
  await assert.rejects(startServicePair(service, { mode: 'enforce', workdir,
    servicePair: { policy } }), { code: 'GUARD_STANDALONE_INGRESS_UNAVAILABLE' });
  assert.deepEqual(events, []);
});

test('native audit rejects unpaired and swapped role candidates before Docker admission', async t => {
  const { root, workdir, policy } = fixture(t);
  const { compileGuardProfile, writeCompiledProfile } = await import('../lib/guard/index.js');
  const { servicePairDigest } = await import('../lib/guard/service-pair.js');
  const { GuardService } = await import('../lib/guardd/service.js');
  const { GuardStateStore } = await import('../lib/guardd/state-store.js');
  const { GUARD_PAIR_ROLE } = await import('../lib/guardd/service-pair-runtime.js');
  let inspected = 0;
  const service = new GuardService({ store: new GuardStateStore(path.join(root, 'guard-state')),
    healthProvider: () => ({ checks: {}, gates: { audit: true } }),
    docker: { async inspectImage() { inspected += 1; throw new Error('must not inspect'); } } });
  for (const role of [null, 'service']) {
    const profileDir = path.join(root, role || 'standalone');
    await writeCompiledProfile(profileDir, compileGuardProfile([
      { schemaVersion: 1, source: { kind: 'tetragon' }, runId: 'fixture',
        event: { type: 'syscall', name: 'read' } },
    ], { imageDigest: policy.roles[role || 'workload'].imageDigest,
      ...(role ? { subject: { roleBinding: { role, pairDigest: servicePairDigest(policy) },
        servicePairPolicy: policy } } : {}) }));
    await assert.rejects(service.startRunExclusive({ runId: 'fixture-run', name: 'fixture',
      mode: 'audit', workdir, profileDir, image: policy.roles.workload.imageDigest,
      [GUARD_PAIR_ROLE]: { policy, role: 'workload', pairId: 'pair', peerRunId: 'peer', paths: {} } }),
    { code: 'GUARD_SERVICE_PAIR_POLICY_MISMATCH' });
  }
  assert.equal(inspected, 0);
});

test('pair admission blocks private state through workload and agent-resource aliases before learning', async t => {
  const { service, workdir, policy, events, uid, gid } = await mockedPair(t);
  const { startServicePair } = await import('../lib/guardd/service-pair-runtime.js');
  const privateState = path.join(service.store.root, 'service-pairs', 'prior-pair', 'state');
  fs.mkdirSync(privateState, { recursive: true, mode: 0o700 });
  fs.chownSync(privateState, uid, gid);
  const request = { mode: 'learn', name: 'alias-test', workdir, servicePair: { policy } };
  await assert.rejects(startServicePair(service, { ...request,
    workdir: privateState }), /must not overlap the workload/);
  await assert.rejects(startServicePair(service, { ...request,
    agentMounts: [{ source: privateState }] }), /must not expose private Guard service state/);
  await assert.rejects(startServicePair(service, { ...request,
    agentMounts: [{ source: workdir, policy: { resources: [{ source: privateState }] } }] }),
  /must not expose private Guard service state/);
  assert.deepEqual(events, []);
});

test('failure of the second admission contains both roles and never initializes or releases the app', async t => {
  const { start, events, records, service } = await mockedPair(t, 'service');
  await assert.rejects(start(), /rejected service policy/);
  assert.deepEqual(events, ['admit:workload', 'admit:service', 'contain:workload', 'contain:service']);
  assert.equal([...records.values()].every(member => member.status === 'quarantined'), true);
  assert.equal(service.pendingRunIdentities.size, 0);
});

test('a colliding requested run ID never contains an unrelated existing run', async t => {
  const { service, workdir, policy, records, events } = await mockedPair(t);
  const { startServicePair } = await import('../lib/guardd/service-pair-runtime.js');
  records.set('existing', { runId: 'existing', containerId: 'existing-container', status: 'running',
    pair: { pairId: 'other-pair', role: 'workload', peerRunId: 'other-service' } });
  service.startRun = async () => { throw new Error('run ID reserved'); };
  await assert.rejects(startServicePair(service, { name: 'fixture', runId: 'existing',
    mode: 'egress-enforce', workdir, servicePair: { policy } }), /run ID reserved/);
  assert.deepEqual(events, []);
  assert.equal(records.get('existing').status, 'running');
});

test('selected service-only image command becomes a broker without workload arguments', async t => {
  const { service, workdir } = await mockedPair(t);
  const { startServicePair } = await import('../lib/guardd/service-pair-runtime.js');
  service.docker.inspectImage = async reference => ({ Id: reference.startsWith('sha256:') ? reference
    : reference === 'workload-image' ? image('a') : image('b'), Config: { Entrypoint: null,
    Cmd: ['node', '/app/scripts/nosh-services.mjs', '--services', 'collab,notty-mcp', '--'],
    Labels: { 'io.notty.service-abi': '1' } } });
  const result = await startServicePair(service, { name: 'services-only', mode: 'egress-enforce',
    workdir, image: 'workload-image', applicationLaunch: { command: [], workingDirectory: workdir },
    servicePair: { selection: { image: 'service-image', services: ['notty-mcp', 'collab'] } } });
  assert.deepEqual(result.pair.policy.roles.workload.command, []);
});

test('operator detail validates both peers and filters secrets from service helper output', async t => {
  const { workdir, policy } = fixture(t);
  const { pairControl } = await import('../lib/guardd/pair-control.js');
  const events = [];
  const make = (role, peer) => ({ runId: role, name: `project-${role}`, workdir,
    status: 'running', containerId: (role === 'service' ? 'b' : 'a').repeat(64),
    cgroup: { id: role }, summary: { user: '1000:1000' },
    namespaces: Object.fromEntries(['mnt', 'net', 'pid', 'cgroup'].map(key => [key, `${role}-${key}`])),
    pair: { pairId: 'pair', role, peerRunId: peer, status: 'ready', policy } });
  const members = [make('workload', 'service'), make('service', 'workload')];
  const service = { store: { async listRuns() { return members; },
    async readRun(id) { return members.find(member => member.runId === id); } },
    async runAction(id, action) { events.push([id, action]); },
    docker: { async execJson(id, command, options) { events.push([id, command, options]);
      return { pairId: 'pair', workspace: workdir, token: 'synthetic-secret',
        services: [{ service: 'notty-mcp', pid: 7, status: 'running', password: 'synthetic-secret' }],
        auth: { initialized: true, basic: { verifier: 'synthetic-secret' }, spawnOtp: { availableCount: 1, otps: ['synthetic-secret'] } } }; } },
  };
  const result = await pairControl(service, { action: 'detail', workdir });
  assert.deepEqual(events[0], ['workload', 'attach']);
  assert.equal(events[1][0], 'b'.repeat(64));
  assert.equal(events[1][2].user, '1000:1000');
  assert.equal(JSON.stringify(result).includes('synthetic-secret'), false);
  events.length = 0;
  members[1].pair.pairId = 'other';
  await assert.rejects(pairControl(service, { action: 'detail', workdir }), /changed during operator/);
  assert.equal(events.length, 1);
});

test('Guard bridge accepts only the fixed daemon descriptor and never arbitrary exec', async () => {
  const { commandPair } = await import('../lib/guardd/cli/guard.mjs');
  let spawned = false;
  await assert.rejects(commandPair(['bridge', '--workdir', '/fixture'], {
    geteuid: () => 0,
    client: { async request() { return { containerId: 'a'.repeat(64), command: ['sh', '-c', 'false'] }; } },
    spawnSync() { spawned = true; },
  }), /invalid paired bridge descriptor/);
  assert.equal(spawned, false);
});

test('Docker helper capture sends a bounded attached exec request with no environment credentials', async () => {
  const { DockerClient } = await import('../lib/guardd/docker-client.js');
  const requests = [];
  const client = new DockerClient({ requestImpl(options, callback) {
    const request = new EventEmitter();
    let body = '';
    request.write = value => { body += value.toString(); };
    request.destroy = () => {};
    request.end = value => {
      if (value) body += value.toString();
      requests.push({ options, body: body ? JSON.parse(body) : null });
      let content, statusCode = 200;
      if (options.path.endsWith('/containers/service/exec')) { content = Buffer.from('{"Id":"helper"}'); statusCode = 201; }
      else if (options.path.endsWith('/exec/helper/start')) {
        const data = Buffer.from('{"configured":true}');
        const header = Buffer.alloc(8); header[0] = 1; header.writeUInt32BE(data.length, 4);
        content = Buffer.concat([header, data]);
      } else if (options.path.endsWith('/exec/helper/json')) content = Buffer.from('{"Running":false,"ExitCode":0}');
      else throw new Error(`Unexpected fixture endpoint ${options.path}`);
      const response = Readable.from([content]); response.statusCode = statusCode; response.headers = {};
      process.nextTick(() => callback(response));
    };
    return request;
  } });
  assert.deepEqual(await client.execJson('service', ['node', '/app/scripts/auth-state-cli.mjs', 'status', '--json'],
    { user: '1000:1000' }), { configured: true });
  assert.deepEqual(requests[0].body.Env, []);
  assert.equal(requests[0].body.User, '1000:1000');
  assert.equal(requests[0].body.AttachStderr, false);
  assert.deepEqual(requests[1].body, { Detach: false, Tty: false });
});

test('paired lifecycle attempts both roles even if the first stop fails', async () => {
  const { GuardService } = await import('../lib/guardd/service.js');
  const events = [];
  const members = ['workload', 'service'].map((role, index) => ({ runId: role, status: 'running',
    pair: { pairId: 'pair', role, peerRunId: index ? 'workload' : 'service', status: 'ready' } }));
  const owner = { pendingRunIdentities: new Set(), pendingRunActions: new Set(),
    store: { async findRun(id) { return members.find(member => member.runId === id); } },
    runAction: GuardService.prototype.runAction,
    async runActionExclusive(run) { events.push(run.runId); if (run.runId === 'workload') throw new Error('stop failed'); return run; },
  };
  await assert.rejects(owner.runAction('workload', 'stop', { pairInternal: true }), /both service-pair roles/);
  assert.deepEqual(events, ['workload', 'service']);
  assert.equal(owner.pendingRunActions.size, 0);
  assert.equal(owner.pendingRunIdentities.size, 0);
});
