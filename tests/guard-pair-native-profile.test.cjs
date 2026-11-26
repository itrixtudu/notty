const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');

async function fixture(t, workload = 'dev') {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'guard-native-pair-'));
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
  const workspace = path.join(directory, 'workspace');
  fs.mkdirSync(workspace, { mode: 0o700 });
  if (process.getuid() === 0) fs.chownSync(workspace, 1000, 1000);
  const identity = fs.statSync(workspace);
  const paths = Object.fromEntries(['state', 'broker', 'client', 'collab'].map(key => [key, path.join(directory, 'service-pairs/pair', key)]));
  for (const value of Object.values(paths)) {
    fs.mkdirSync(value, { mode: 0o700, recursive: true });
    if (process.getuid() === 0) fs.chownSync(value, identity.uid, identity.gid);
  }
  const resources = { memoryBytes: 1024 * 1024 * 1024, nanoCpus: 500000000, pids: 128, tmpBytes: 128 * 1024 * 1024 };
  const policy = { schemaVersion: 1, boundary: 'nosh-unix-pair-v1', workload,
    workspace: { key: crypto.createHash('sha256').update(workspace).digest('hex'), dev: String(identity.dev), ino: String(identity.ino) },
    roles: {
      workload: { imageDigest: `sha256:${'a'.repeat(64)}`, command: ['/bin/bash'],
        workingDirectory: workload === 'dev' ? workspace : '/opt/application', resources: { ...resources } },
      service: { imageDigest: `sha256:${'b'.repeat(64)}`, services: ['collab', 'notty-mcp'], resources: { ...resources } },
    } };
  const { servicePairDigest } = await import('../lib/guard/service-pair.js');
  const { compileDockerArtifact, validateDockerArtifact } = await import('../lib/guard/docker.js');
  const { assertDockerArtifactConformance } = await import('../lib/guardd/host-profiles.js');
  const { buildRunnerSpec } = await import('../lib/guardd/runner-spec.js');
  const { GUARD_PAIR_ROLE } = await import('../lib/guardd/service-pair-runtime.js');
  const role = (name, agentMounts = [], resolverConfigPath = null) => {
    const roleBinding = { role: name, pairDigest: servicePairDigest(policy) };
    const context = { role: name, roleBinding, pairId: 'native-pair-fixture', policy, paths, workspace, agentMounts, resolverConfigPath };
    const artifact = compileDockerArtifact([], { name: 'native-pair-fixture', roleBinding, servicePairPolicy: policy, agentMounts });
    const runner = buildRunnerSpec({ mode: 'audit', runId: `${name}-run`, name, image: policy.roles[name].imageDigest,
      workdir: workspace, workload, network: `nosh-guard-${name}-fixture`,
      apparmorProfileName: `nosh-guard-${name}-fixture`, seccompDocument: { defaultAction: 'SCMP_ACT_LOG' },
      agentMounts, resolverConfigPath,
      ...(name === 'service' ? { command: ['node', '/app/scripts/nosh-services.mjs', '--services', 'collab,notty-mcp', '--'] } : {}),
      [GUARD_PAIR_ROLE]: { role: name, pairId: context.pairId, policy, paths },
    });
    return { context, artifact, spec: runner.spec };
  };
  return { directory, workspace, identity, policy, paths, role, compileDockerArtifact, validateDockerArtifact, assertDockerArtifactConformance };
}

test('native pair profiles bind exact service/workload mounts and their resource shares', async t => {
  const f = await fixture(t);
  for (const name of ['workload', 'service']) {
    const { context, artifact, spec } = f.role(name);
    assert.equal(f.validateDockerArtifact(artifact).valid, true);
    assert.equal(artifact.spec.pidsLimit, f.policy.roles[name].resources.pids);
    assert.deepEqual(artifact.spec.resources, f.policy.roles[name].resources);
    assert.doesNotThrow(() => f.assertDockerArtifactConformance(spec, artifact, context));
    assert.equal(artifact.spec.bindMounts.some(mount => mount.source === '{workdir}'), name === 'workload');
    assert.equal(artifact.spec.bindMounts.some(mount => mount.source === '{pair_state}'), name === 'service');
    assert.equal(JSON.stringify(artifact).includes(f.paths.state), false);
  }
  const service = f.role('service');
  const workload = f.role('workload');
  assert.throws(() => f.assertDockerArtifactConformance(workload.spec, service.artifact, workload.context), /exact service-pair role/);
  assert.throws(() => f.assertDockerArtifactConformance(service.spec, f.compileDockerArtifact([]), service.context), /exact service-pair role/);
  assert.throws(() => f.assertDockerArtifactConformance(service.spec, service.artifact), /trusted daemon role context/);
  const resolver = path.join(f.directory, 'resolv.conf');
  fs.writeFileSync(resolver, 'nameserver 10.0.0.1\n', { mode: 0o644 });
  fs.chmodSync(resolver, 0o644);
  const resolved = f.role('service', [], resolver);
  assert.doesNotThrow(() => f.assertDockerArtifactConformance(resolved.spec, resolved.artifact, resolved.context));
  assert.throws(() => f.assertDockerArtifactConformance(resolved.spec, resolved.artifact,
    { ...resolved.context, resolverConfigPath: null }), /exact paired role bind mounts/);
});

test('native role conformance rejects wider mounts, namespaces, grants, images and resource limits', async t => {
  const f = await fixture(t);
  const { context, artifact, spec } = f.role('service');
  for (const mutate of [
    value => { value.HostConfig.Binds.push(`${f.workspace}:${f.workspace}:rw`); },
    value => { value.HostConfig.Binds[0] = value.HostConfig.Binds[0].replace(/:ro$/, ':rw'); },
    value => { value.HostConfig.Binds.push(`${f.paths.client}:/other:ro`); },
    value => { value.HostConfig.PidMode = 'host'; },
    value => { value.HostConfig.NetworkMode = 'container:workload'; },
    value => { value.HostConfig.CgroupnsMode = 'host'; },
    value => { value.HostConfig.CapAdd = ['SYS_ADMIN']; },
    value => { value.HostConfig.SecurityOpt[1] = 'seccomp=unconfined'; },
    value => { value.HostConfig.Memory += 1024; },
    value => { value.HostConfig.MemorySwap *= 2; },
    value => { value.HostConfig.NanoCpus *= 2; },
    value => { value.HostConfig.PidsLimit++; },
    value => { value.HostConfig.Tmpfs['/tmp'] = 'rw,size=1g'; },
    value => { value.Image = f.policy.roles.workload.imageDigest; },
    value => { value.Labels['io.notty.pair.policy'] = `sha256:${'f'.repeat(64)}`; },
  ]) {
    const candidate = structuredClone(spec);
    mutate(candidate);
    assert.throws(() => f.assertDockerArtifactConformance(candidate, artifact, context), /does not conform/);
  }
  for (const mutate of [
    value => { value.spec.bindMounts[0].mode = 'rw'; },
    value => { value.spec.optionalBindMounts.push({ source: '{extra}', target: '/extra', mode: 'rw' }); },
    value => { value.spec.pidsLimit = 512; },
    value => { value.spec.resources.memoryBytes *= 2; },
    value => { value.spec.runArgs.push('--privileged'); },
    value => { value.spec.roleBinding.pairDigest = `sha256:${'f'.repeat(64)}`; },
  ]) {
    const candidate = structuredClone(artifact);
    mutate(candidate);
    assert.equal(f.validateDockerArtifact(candidate).valid, false);
  }
});

test('RUN native pair profiles never add the host workspace or agent homes', async t => {
  const f = await fixture(t, 'run');
  for (const name of ['workload', 'service']) {
    const { context, artifact, spec } = f.role(name);
    assert.equal(artifact.spec.bindMounts.some(mount => mount.source === '{workdir}'), false);
    assert.doesNotThrow(() => f.assertDockerArtifactConformance(spec, artifact, context));
  }
});

test('native agent-state mounts require the exact compiled grant and retain directory identity', async t => {
  const f = await fixture(t);
  const home = path.join(f.directory, 'codex');
  fs.mkdirSync(home, { mode: 0o700 });
  if (process.getuid() === 0) fs.chownSync(home, f.identity.uid, f.identity.gid);
  const identity = fs.statSync(home);
  const mounts = [{ agent: 'claude', source: home, target: '/home/nosh-guard/.claude', mode: 'rw',
    kind: 'directory', uid: identity.uid, dev: String(identity.dev), ino: String(identity.ino) }];
  const { context, artifact, spec } = f.role('workload', mounts);
  assert.equal(f.validateDockerArtifact(artifact).valid, true);
  assert.doesNotThrow(() => f.assertDockerArtifactConformance(spec, artifact, context));
  assert.throws(() => f.assertDockerArtifactConformance(spec, f.role('workload').artifact, context), /compiled agent-state grant/);
  const changed = structuredClone(context);
  changed.agentMounts[0].ino = String(Number(identity.ino) + 1);
  assert.throws(() => f.assertDockerArtifactConformance(spec, artifact, changed), /compiled agent-state grant/);
  assert.throws(() => f.role('service', mounts), /agent mounts|reviewed DEV workload list/);
  const privateIdentity = fs.statSync(f.paths.state);
  const privateMount = { ...mounts[0], source: f.paths.state, uid: privateIdentity.uid,
    dev: String(privateIdentity.dev), ino: String(privateIdentity.ino) };
  const alias = f.role('workload', [privateMount]);
  assert.throws(() => f.assertDockerArtifactConformance(alias.spec, alias.artifact, alias.context), /private service storage/);
});
