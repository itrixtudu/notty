const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

test('direct Codex profile policy and best-effort BPF health', () => {
  const result = spawnSync('python3', ['-B', path.join(__dirname, 'nosh-codex-profile.test.py')], { encoding: 'utf8' });
  assert.equal(result.status, 0, result.stdout + result.stderr);
});

test('managed launch uses full writable host profile without snapshots or preparation', async (t) => {
  const { resolveAgentHomes, validateAgentMounts, resourceModes } = await import('../lib/guardd/workload.js');
  const { normalizeDockerAgentMounts } = await import('../lib/guard/docker.js');
  const { buildRunnerSpec } = await import('../lib/guardd/runner-spec.js');
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'nosh-direct-profile-'));
  t.after(() => fs.rmSync(home, { recursive: true, force: true }));
  const workspace = path.join(home, 'workspace');
  const profile = path.join(home, '.codex');
  fs.mkdirSync(workspace);
  fs.mkdirSync(profile);
  const user = { home, uid: process.getuid(), gid: process.getgid() };
  const homes = resolveAgentHomes({ user, workspace, agents: 'codex' });
  assert.equal(homes.mounts[0].source, profile);
  assert.equal(homes.mounts[0].policy.version, 3);
  assert.equal(fs.existsSync(path.join(home, '.local')), false);
  assert.deepEqual(fs.readdirSync(profile), []);
  fs.writeFileSync(path.join(profile, 'config.toml'), 'model="changed"\n');
  validateAgentMounts(homes.mounts, user, 'dev', workspace);
  assert.throws(() => resourceModes({ 'agent-settings': 'ro' }), /read\/write/);
  if (process.getuid() === 0) return t.skip('compiler requires a non-root workload owner');
  const normalized = normalizeDockerAgentMounts(homes.mounts);
  assert.equal(normalized[0].source, profile);
  const spec = buildRunnerSpec({ workdir: workspace, runId: 'direct-profile', name: 'direct-profile',
    image: 'nosh', mode: 'egress-learn', agentMounts: homes.mounts }).spec;
  assert.ok(spec.HostConfig.Binds.includes(`${profile}:/home/nosh-guard/.codex:rw`));
  assert.equal(spec.Labels['io.notty.codex.version'], '3');
  assert.equal(spec.HostConfig.Binds.filter(bind => bind.includes('/.codex')).length, 1);
  for (const mutate of [
    mount => { mount.policy.version = 2; },
    mount => { mount.policy.resources[0].mode = 'ro'; },
    mount => { mount.policy.resources = []; },
  ]) {
    const changed = structuredClone(homes.mounts);
    mutate(changed[0]);
    assert.throws(() => normalizeDockerAgentMounts(changed), /Codex/);
  }
});
