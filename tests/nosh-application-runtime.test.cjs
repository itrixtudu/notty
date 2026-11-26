'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const { pathToFileURL } = require('node:url');
const { spawnSync } = require('node:child_process');
const root = path.resolve(__dirname, '..');
const load = relative => import(pathToFileURL(path.join(root, relative)).href);

function workspace(t) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'nosh-application-'));
  if (process.getuid() === 0) fs.chownSync(directory, 1000, 1000);
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
  return directory;
}

test('RUN preserves inspected entrypoint, command and working directory without dev mounts', async t => {
  const { buildRunnerSpec } = await load('lib/guardd/runner-spec.js');
  const workdir = workspace(t);
  const request = { mode: 'egress-learn', workload: 'run', image: 'sha256:abc',
    name: 'application', workdir, applicationLaunch: { command: [], workingDirectory: '' },
    imageConfig: { Entrypoint: ['/opt/app/entry'], Cmd: ['run', 'two words'], WorkingDir: '/opt/app' } };
  const result = buildRunnerSpec(request);
  assert.deepEqual(result.command, ['/opt/app/entry', 'run', 'two words']);
  assert.equal(result.spec.WorkingDir, '/opt/app');
  assert.deepEqual(result.spec.HostConfig.Binds, []);
  assert.equal(result.spec.OpenStdin, false);
  assert.equal(result.spec.HostConfig.ReadonlyRootfs, true);
  const overridden = buildRunnerSpec({ ...request,
    applicationLaunch: { command: ['check', '$(not shell)'], workingDirectory: '/tmp' } });
  assert.deepEqual(overridden.command, ['/opt/app/entry', 'check', '$(not shell)']);
  assert.equal(overridden.spec.WorkingDir, '/tmp');
});

test('application launches reject empty images, unsafe argv and ambiguous contracts', async t => {
  const { buildRunnerSpec, normalizeApplicationLaunch } = await load('lib/guardd/runner-spec.js');
  const workdir = workspace(t);
  for (const value of [
    { command: 'sh -c unsafe', workingDirectory: '' },
    { command: ['sh\0'], workingDirectory: '' },
    { command: [], workingDirectory: 'relative' },
    { command: [], workingDirectory: '', mounts: ['/'] },
  ]) assert.throws(() => normalizeApplicationLaunch(value), /applicationLaunch/);
  assert.throws(() => buildRunnerSpec({ mode: 'egress-learn', workload: 'run',
    image: 'app', name: 'empty', workdir, imageConfig: {},
    applicationLaunch: { command: [], workingDirectory: '' } }), /no valid application command/);
});

test('DEV application gets only the workspace mount and an interactive application terminal', async t => {
  const { buildRunnerSpec } = await load('lib/guardd/runner-spec.js');
  const workdir = workspace(t);
  const result = buildRunnerSpec({ mode: 'egress-learn', workload: 'dev', image: 'app',
    name: 'dev', workdir, imageConfig: { Cmd: ['service'], WorkingDir: '/opt/app' },
    applicationLaunch: { command: ['/bin/bash'], workingDirectory: '' } });
  assert.deepEqual(result.command, ['/bin/bash']);
  assert.equal(result.spec.WorkingDir, workdir);
  assert.deepEqual(result.spec.HostConfig.Binds, [`${workdir}:${workdir}:rw`]);
  assert.equal(result.spec.OpenStdin, true);
  assert.equal(result.spec.Tty, true);
});

test('application attachment never opens a second shell and preserves process failure', async () => {
  const { execGuardedShell } = await load('scripts/nosh-guard.mjs');
  const calls = [];
  const code = execGuardedShell({ containerId: 'a'.repeat(64), workdir: '/repo',
    attachment: { dockerSocket: '/run/docker.sock' } }, {
    applicationLaunch: { command: [], workingDirectory: '' },
    spawnSyncImpl(binary, argv) {
      calls.push([binary, ...argv]);
      return argv.includes('inspect') ? { status: 0, stdout: '{"Running":false,"ExitCode":19}' }
        : { status: 0 };
    },
  });
  assert.equal(code, 19);
  assert.equal(calls[0][3], 'attach');
  assert.equal(calls.flat().includes('/bin/bash'), false);
});

test('launcher preserves application JSON and expected deployment as literal arguments', t => {
  const workdir = workspace(t);
  const launch = JSON.stringify({ command: ['printf', '$(touch INJECTED)'], workingDirectory: '/app' });
  const result = spawnSync('bash', [path.join(root, 'scripts/nosh.sh'), 'net', 'enforce',
    '--workdir', workdir, '--workload', 'run', '--agents', 'none', '--application-launch', launch,
    '--expected-deployment', `sha256:${'b'.repeat(64)}`, '--dry-run'], { encoding: 'utf8' });
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, /--application-launch/);
  assert.match(result.stdout, /--expected-deployment sha256:b{64}/);
  assert.equal(fs.existsSync(path.join(workdir, 'INJECTED')), false);
});

test('managed setup refuses to elevate an unchecked checkout Guard override', t => {
  const directory = workspace(t);
  const scripts = path.join(directory, 'scripts');
  fs.mkdirSync(scripts);
  fs.copyFileSync(path.join(root, 'scripts/nosh.sh'), path.join(scripts, 'nosh.sh'));
  fs.writeFileSync(path.join(scripts, 'install-nosh-launchers.sh'),
    '#!/bin/sh\nprintf \'%s\\n\' \'{"guardReady":false,"guardPrefix":"/opt/notty","guardDetail":"missing"}\'\nexit 1\n');
  const calls = path.join(directory, 'privileged-call');
  const helper = path.join(directory, 'untrusted-guard');
  fs.writeFileSync(helper, `#!/bin/sh\ntouch '${calls}'\n`, { mode: 0o755 });
  const result = spawnSync('bash', [path.join(scripts, 'nosh.sh'), 'net', 'learn',
    '--workdir', directory, '--agents', 'none', '--application-launch',
    JSON.stringify({ command: ['app'], workingDirectory: '' })], {
    encoding: 'utf8', env: { ...process.env, NOSH_GUARD_BIN: helper,
      HOME: directory, XDG_CONFIG_HOME: path.join(directory, '.config'), NOSH_HOME: directory },
  });
  assert.notEqual(result.status, 0);
  assert.match(result.stderr, /protected Guard/);
  assert.equal(fs.existsSync(calls), false);
});
