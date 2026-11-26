'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const test = require('node:test');

const launcher = path.resolve(__dirname, '../scripts/nosh.sh');

function run(args, options = {}) {
  return spawnSync('bash', [launcher, 'setup', ...args], {
    encoding: 'utf8',
    timeout: 5000,
    ...options,
  });
}

function forbiddenHostTools(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'nosh-setup-tools-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const calls = path.join(root, 'calls');
  fs.writeFileSync(calls, '');
  for (const command of ['docker', 'sudo', 'nosh-guard']) {
    fs.writeFileSync(path.join(root, command),
      '#!/bin/sh\nprintf "%s\\n" "$0" >> "$SETUP_TOOL_CALLS"\nexit 97\n',
      { mode: 0o755 });
  }
  return {
    calls,
    env: {
      ...process.env,
      PATH: `${root}:${process.env.PATH}`,
      SETUP_TOOL_CALLS: calls,
      XDG_STATE_HOME: path.join(root, 'state'),
      XDG_CONFIG_HOME: path.join(root, 'config'),
      XDG_DATA_HOME: path.join(root, 'data'),
    },
  };
}

test('setup help is handled before Docker and Guard launch initialization', (t) => {
  const tools = forbiddenHostTools(t);
  const result = run(['--help'], { env: tools.env });
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, /adopt-source/);
  assert.match(result.stdout, /rebuild/);
  assert.match(result.stdout, /--workdir PATH/);
  assert.equal(fs.readFileSync(tools.calls, 'utf8'), '');
});

test('setup rebuild help does not invoke Docker or require project settings', (t) => {
  const tools = forbiddenHostTools(t);
  const result = run(['rebuild', '--help'], { env: tools.env });
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, /setup rebuild/);
  assert.equal(fs.readFileSync(tools.calls, 'utf8'), '');
});

test('setup rebuild delegates to the image builder without opening or configuring a workspace', (t) => {
  const tools = forbiddenHostTools(t);
  const workspace = path.dirname(tools.calls);
  const repo = path.resolve(__dirname, '..');
  fs.writeFileSync(path.join(workspace, 'docker'), `#!/usr/bin/env python3
import json, os, sys
with open(os.environ['SETUP_TOOL_CALLS'], 'a') as output:
    output.write(json.dumps(sys.argv[1:]) + '\\n')
print('build output', flush=True)
print('build diagnostics', file=sys.stderr, flush=True)
sys.exit(int(os.environ.get('SETUP_DOCKER_EXIT', '0')))
`, { mode: 0o755 });
  const env = { ...tools.env };
  delete env.NOSH_SETUP_UI_IMAGE;
  let result = run(['rebuild'], { cwd: workspace, env });
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, /build output/);
  assert.match(result.stderr, /build diagnostics/);
  assert.equal(fs.existsSync(path.join(workspace, '.nosh')), false);

  fs.mkdirSync(path.join(workspace, '.nosh'));
  const config = path.join(workspace, '.nosh/setup.json');
  fs.writeFileSync(config, '{invalid project settings');
  result = run(['--workdir', path.join(workspace, 'missing'), 'rebuild'], {
    cwd: workspace, env: { ...env, NOSH_SETUP_UI_IMAGE: 'custom-setup:test', SETUP_DOCKER_EXIT: '19' },
  });
  assert.equal(result.status, 19, result.stderr);
  assert.match(result.stdout, /build output/);
  assert.match(result.stderr, /build diagnostics/);
  assert.equal(fs.readFileSync(config, 'utf8'), '{invalid project settings');
  assert.equal(fs.existsSync(tools.env.XDG_STATE_HOME), false);
  const calls = fs.readFileSync(tools.calls, 'utf8').trim().split('\n').map(line => JSON.parse(line));
  assert.deepEqual(calls, ['nosh-setup:latest', 'custom-setup:test'].map(tag => [
    'build', '--file', path.join(repo, 'docker/Dockerfile.nosh-setup'), '--tag', tag, repo,
  ]));
});

test('image output CLI dispatches before legacy launch parsing and rejects runtime backend selectors', (t) => {
  const tools = forbiddenHostTools(t);
  const untrusted = path.join(path.dirname(tools.calls), 'nosh');
  fs.mkdirSync(untrusted);
  fs.writeFileSync(path.join(untrusted, '__init__.py'), 'raise RuntimeError("untrusted import")\n');
  tools.env.PYTHONPATH = path.dirname(tools.calls);
  const help = spawnSync('bash', [launcher, 'image', '--help'], {
    encoding: 'utf8', env: tools.env, cwd: path.dirname(tools.calls), timeout: 5000,
  });
  assert.equal(help.status, 0, help.stderr);
  assert.match(help.stdout, /doctor/);
  assert.match(help.stdout, /import/);
  for (const backend of ['--docker', '--qemu', '--bwrap']) {
    const selected = spawnSync('bash', [launcher, backend, 'image', '--help'], {
      encoding: 'utf8', env: tools.env, timeout: 5000,
    });
    assert.equal(selected.status, 2, selected.stderr);
    assert.match(selected.stderr, /image builds select their backend in BUILD setup/);
  }
  assert.equal(fs.readFileSync(tools.calls, 'utf8'), '');
});

test('reinstall dispatch preserves argument boundaries without initializing a workload', (t) => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'nosh-reinstall-cli-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const scripts = path.join(root, 'scripts');
  fs.mkdirSync(scripts);
  fs.copyFileSync(launcher, path.join(scripts, 'nosh.sh'));
  fs.writeFileSync(path.join(scripts, 'nosh-reinstall.py'),
    'import json, os, sys\nprint(json.dumps({"args": sys.argv[1:], "cwd": os.getcwd(), "isolated": sys.flags.isolated, "noSite": sys.flags.no_site}))\n');
  const workspace = path.join(root, 'project with spaces');
  fs.mkdirSync(workspace);
  fs.mkdirSync(path.join(workspace, '.nosh'));
  fs.writeFileSync(path.join(workspace, '.nosh/setup.json'), '{invalid saved configuration');
  for (const args of [
    ['--workdir', workspace, '--dry-run', '--resume', 'fixture-run'],
    [`--workdir=${workspace}`, '--resume=fixture-run', '--dry-run'],
  ]) {
    const result = spawnSync('bash', [path.join(scripts, 'nosh.sh'), 'reinstall', ...args], {
      encoding: 'utf8', cwd: workspace, timeout: 5000,
    });
    assert.equal(result.status, 0, result.stderr);
    assert.deepEqual(JSON.parse(result.stdout), { args, cwd: workspace, isolated: 1, noSite: 1 });
  }
});

test('reinstall help is available with incompatible setup and rejects runtime backend selectors', (t) => {
  const tools = forbiddenHostTools(t);
  const workspace = path.dirname(tools.calls);
  fs.mkdirSync(path.join(workspace, '.nosh'));
  fs.writeFileSync(path.join(workspace, '.nosh/setup.json'), '{"schemaVersion":999}\n');
  fs.mkdirSync(path.join(workspace, 'nosh'));
  fs.writeFileSync(path.join(workspace, 'nosh/__init__.py'), 'raise RuntimeError("untrusted import")\n');
  tools.env.PYTHONPATH = workspace;
  const help = spawnSync('bash', [launcher, 'reinstall', '--help'], {
    encoding: 'utf8', env: tools.env, cwd: workspace, timeout: 5000,
  });
  assert.equal(help.status, 0, help.stderr);
  for (const option of ['--workdir', '--dry-run', '--resume']) {
    assert.ok(help.stdout.includes(option), help.stdout);
  }
  for (const backend of ['--docker', '--qemu', '--bwrap']) {
    const selected = spawnSync('bash', [launcher, backend, 'reinstall', '--help'], {
      encoding: 'utf8', env: tools.env, cwd: workspace, timeout: 5000,
    });
    assert.equal(selected.status, 2, selected.stderr);
    assert.match(selected.stderr, /reinstall manages the host installation and selected workspace/);
  }
  assert.equal(fs.readFileSync(tools.calls, 'utf8'), '');
});

test('refresh help dispatches before setup initialization and rejects runtime backend selectors', (t) => {
  const tools = forbiddenHostTools(t);
  const workspace = path.dirname(tools.calls);
  fs.mkdirSync(path.join(workspace, '.nosh'));
  fs.writeFileSync(path.join(workspace, '.nosh/setup.json'), '{"schemaVersion":999}\n');
  const untrusted = path.join(workspace, 'nosh');
  fs.mkdirSync(untrusted);
  fs.writeFileSync(path.join(untrusted, '__init__.py'), 'raise RuntimeError("untrusted import")\n');
  tools.env.PYTHONPATH = workspace;
  const help = spawnSync('bash', [launcher, 'refresh', '--help'], {
    encoding: 'utf8', env: tools.env, cwd: workspace, timeout: 5000,
  });
  assert.equal(help.status, 0, help.stderr);
  for (const option of ['--workdir', '--project-only', '--dry-run', '--resume', '--package']) {
    assert.ok(help.stdout.includes(option), help.stdout);
  }
  for (const backend of ['--docker', '--qemu', '--bwrap']) {
    const selected = spawnSync('bash', [launcher, backend, 'refresh', '--help'], {
      encoding: 'utf8', env: tools.env, cwd: workspace, timeout: 5000,
    });
    assert.equal(selected.status, 2, selected.stderr);
    assert.match(selected.stderr, /refresh manages the host installation and selected workspace/);
  }
  assert.equal(fs.readFileSync(tools.calls, 'utf8'), '');
});

test('setup NET library creates opt-in revisions and composes without Docker or activation', (t) => {
  const workspace = fs.mkdtempSync(path.join(os.tmpdir(), 'nosh-setup-policy-cli-'));
  t.after(() => fs.rmSync(workspace, { recursive: true, force: true }));
  const tools = forbiddenHostTools(t);
  const call = (...args) => {
    const result = run([...args, '--workdir', workspace], { env: tools.env });
    assert.equal(result.status, 0, result.stderr);
    return JSON.parse(result.stdout);
  };
  const document = call('status', '--json').document;
  fs.mkdirSync(path.join(workspace, '.nosh'));
  fs.writeFileSync(path.join(workspace, '.nosh/setup.json'), JSON.stringify(document));
  const empty = call('policies', 'mcp', '--revision', 'off');
  assert.equal(empty.name, 'NOSH-DEV-MCP-NET');
  call('policies', 'attach', 'dev', '--name', empty.name, '--revision', 'off');
  assert.deepEqual(call('policies', 'compose', 'dev').rules, []);
  const enabled = call('policies', 'mcp', '--revision', 'v1', '--collab');
  call('policies', 'attach', 'dev', '--name', enabled.name, '--revision', 'v1');
  const composition = call('policies', 'compose', 'dev');
  assert.equal(composition.authority, 'review-only');
  assert.equal(composition.rules.length, 1);
  assert.deepEqual(composition.rules[0].ports, [1337]);
  assert.equal(composition.rules[0].destination, '127.0.0.1/32');
  const saved = call('status', '--json').document.workloads.dev;
  assert.equal(saved.mode, 'unmanaged');
  assert.equal(saved.networkReview, null);
  assert.deepEqual(saved.policyInputs, [enabled]);
  assert.equal(call('policies', 'list').length, 2);
  assert.equal(fs.readFileSync(tools.calls, 'utf8'), '');
});

test('setup and install are separate public commands', (t) => {
  const tools = forbiddenHostTools(t);
  const direct = run(['--help'], { env: tools.env });
  assert.equal(direct.status, 0, direct.stderr);
  for (const prefix of [[], ['--docker']]) {
    const canonical = spawnSync('bash', [launcher, ...prefix, 'setup', '--help'], {
      encoding: 'utf8', env: tools.env, timeout: 5000,
    });
    assert.equal(canonical.status, 0, canonical.stderr);
    assert.match(canonical.stdout, /usage: nosh setup /);
    assert.equal(canonical.stdout, direct.stdout);
  }
  const install = spawnSync('bash', [launcher, 'install', '--help'], {
    encoding: 'utf8', env: tools.env, timeout: 5000,
  });
  assert.equal(install.status, 0, install.stderr);
  assert.match(install.stdout, /usage: nosh install /);
  assert.match(install.stdout, /--dry-run/);
  assert.equal(fs.readFileSync(tools.calls, 'utf8'), '');
});

test('the removed setup2 command does not invoke setup or host tools', (t) => {
  const tools = forbiddenHostTools(t);
  const result = spawnSync('bash', [launcher, 'setup2'], {
    encoding: 'utf8', env: tools.env, timeout: 5000,
  });
  assert.notEqual(result.status, 0);
  assert.match(result.stderr, /unknown argument: setup2/);
  assert.equal(fs.readFileSync(tools.calls, 'utf8'), '');
});

test('setup status is read-only when project configuration is missing', (t) => {
  const workspace = fs.mkdtempSync(path.join(os.tmpdir(), 'nosh-setup-status-'));
  t.after(() => fs.rmSync(workspace, { recursive: true, force: true }));
  const tools = forbiddenHostTools(t);

  const result = run(['status', '--json', '--workdir', workspace], { env: tools.env });

  assert.equal(result.status, 0, result.stderr);
  const status = JSON.parse(result.stdout);
  assert.equal(status.configured, false);
  assert.equal(status.document.kind, 'NoshSetupProject');
  assert.deepEqual(Object.keys(status.document.workloads), ['build', 'dev', 'run']);
  assert.equal(fs.existsSync(path.join(workspace, '.nosh')), false);
  assert.equal(fs.readFileSync(tools.calls, 'utf8'), '');
});

test('setup parses phase, mode, and profiling boundaries without host tools', (t) => {
  const workspace = fs.mkdtempSync(path.join(os.tmpdir(), 'nosh-setup-parse-'));
  t.after(() => fs.rmSync(workspace, { recursive: true, force: true }));
  const tools = forbiddenHostTools(t);

  let result = run(['start', 'build', '--workdir', workspace], { env: tools.env });
  assert.equal(result.status, 2);
  assert.match(result.stderr, /invalid choice.*build/);

  result = run(['build', 'dev', '--mode', 'unknown', '--workdir', workspace], { env: tools.env });
  assert.equal(result.status, 2);
  assert.match(result.stderr, /invalid choice.*unknown/);

  result = run(['build', 'build', '--mode', 'audit', '--workdir', workspace], { env: tools.env });
  assert.equal(result.status, 2);
  assert.match(result.stderr, /build mode must be one of: unmanaged, observe/);

  result = run(['build', 'dev', '--mode', 'audit', '--workdir', workspace], { env: tools.env });
  assert.equal(result.status, 2);
  assert.match(result.stderr, /--mode on build is available only for the build workload/);

  result = run(['profile', 'run', '--workdir', workspace], { env: tools.env });
  assert.equal(result.status, 2);
  assert.match(result.stderr, /required: --kind/);
  assert.equal(fs.readFileSync(tools.calls, 'utf8'), '');
});

function configuredProject(t) {
  const workspace = fs.mkdtempSync(path.join(os.tmpdir(), 'nosh-setup-flow-'));
  t.after(() => fs.rmSync(workspace, { recursive: true, force: true }));
  const tools = forbiddenHostTools(t);
  const initial = run(['status', '--json', '--workdir', workspace], { env: tools.env });
  assert.equal(initial.status, 0, initial.stderr);
  const document = JSON.parse(initial.stdout).document;
  const config = path.join(workspace, '.nosh/setup.json');
  fs.mkdirSync(path.dirname(config));
  for (const phase of ['dev', 'build', 'run']) {
    document.workloads[phase].image = {
      source: 'existing', reference: `ghostty-${phase}`, dockerfile: '',
      context: '.', target: '', features: [],
    };
  }
  const save = () => fs.writeFileSync(config, JSON.stringify(document));
  save();
  fs.writeFileSync(path.join(path.dirname(tools.calls), 'docker'),
    '#!/usr/bin/python3\nimport json, os, sys\n' +
    'with open(os.environ["SETUP_TOOL_CALLS"], "a") as output: output.write(json.dumps(sys.argv[1:]) + "\\n")\n' +
    'if sys.argv[1] == "container": sys.exit(0)\n' +
    'if sys.argv[1] == "run" and "--detach" in sys.argv: print("a" * 64)\n' +
    'sys.exit(int(os.environ.get("SETUP_DOCKER_EXIT", "0")))\n',
    { mode: 0o755 });
  const calls = () => fs.readFileSync(tools.calls, 'utf8').trim().split('\n').filter(Boolean).map(JSON.parse).filter(argv => argv[0] !== 'container');
  return { workspace, tools, document, config, save, calls };
}

test('plain nosh and start launch the same saved DEV workload as Setup', (t) => {
  const { workspace, tools, document, config, save, calls } = configuredProject(t);
  document.workloads.dev.command = ['printf', '%s', 'argument with spaces'];
  document.workloads.dev.workingDirectory = path.join(workspace, 'subdir');
  save();
  const before = fs.readFileSync(config, 'utf8');
  const direct = run(['start', 'dev', '--workdir', workspace], { env: tools.env });
  assert.equal(direct.status, 0, direct.stderr);
  const expected = calls()[0];
  const expectedSession = calls()[1];
  assert.deepEqual(expectedSession.slice(-3), ['printf', '%s', 'argument with spaces']);
  assert.equal(expected[expected.indexOf('--mount') + 1], `type=bind,source=${workspace},target=${workspace}`);
  assert.equal(expected[expected.indexOf('--workdir') + 1], path.join(workspace, 'subdir'));
  for (const args of [[], ['start'], ['--docker'], ['--workdir', workspace],
    ['start', `--workdir=${workspace}`], ['--docker', 'start', '--workdir', workspace]]) {
    const result = spawnSync('bash', [launcher, ...args], {
      cwd: args.includes('--workdir') ? os.tmpdir() : workspace,
      env: tools.env, encoding: 'utf8', timeout: 5000,
    });
    assert.equal(result.status, 0, result.stderr);
    assert.deepEqual(calls().at(-3), expected);
    assert.deepEqual(calls().at(-2), expectedSession);
    assert.equal(calls().at(-1)[0], 'stop');
  }
  assert.equal(calls().length, 21);
  assert.equal(fs.readFileSync(config, 'utf8'), before);
});

test('default DEV launch preserves failures and never falls back to the legacy launcher', (t) => {
  const { workspace, tools, document, config, save, calls } = configuredProject(t);
  const launch = () => spawnSync('bash', [launcher], {
    cwd: workspace, env: { ...tools.env, SETUP_DOCKER_EXIT: '23' },
    encoding: 'utf8', timeout: 5000,
  });
  assert.equal(launch().status, 23);
  assert.equal(calls().length, 1);
  document.workloads.dev.mode = 'enforce';
  save();
  const managed = launch();
  assert.equal(managed.status, 2, managed.stderr);
  assert.equal(calls().length, 1);
  fs.writeFileSync(config, '{invalid');
  assert.equal(launch().status, 2);
  assert.equal(calls().length, 1);
});

test('personal default applies to plain nosh and shell override recovers from invalid settings', (t) => {
  const { workspace, tools, calls } = configuredProject(t);
  const defaults = path.join(tools.env.XDG_CONFIG_HOME, 'nosh/defaults.json');
  fs.mkdirSync(path.dirname(defaults), { recursive: true });
  fs.writeFileSync(defaults, JSON.stringify({ devCommand: ['codex', 'resume', '--dangerously-bypass-approvals-and-sandbox'] }));
  const launch = (...args) => spawnSync('bash', [launcher, ...args], {
    cwd: workspace, env: tools.env, encoding: 'utf8', timeout: 5000,
  });
  let result = launch();
  assert.equal(result.status, 0, result.stderr);
  assert.deepEqual(calls().find(argv => argv[0] === 'exec').slice(-3),
    ['codex', 'resume', '--dangerously-bypass-approvals-and-sandbox']);
  fs.writeFileSync(defaults, '{broken');
  result = launch('--shell');
  assert.equal(result.status, 0, result.stderr);
  assert.equal(calls().filter(argv => argv[0] === 'exec').at(-1).at(-1), '/bin/bash');
  result = launch('--shell', '--resume');
  assert.notEqual(result.status, 0);
  assert.match(result.stderr, /cannot be combined/);
  result = launch('attach', '--shell');
  assert.notEqual(result.status, 0);
  assert.match(result.stderr, /No matching DEV container/);
});

test('unmanaged BUILD executes the selected image and reports output hashes', (t) => {
  const fixture = configuredProject(t);
  const { workspace, tools, document, save, calls } = fixture;
  document.workloads.build.command = ['zig', 'build', '', ' argument with spaces '];
  document.workloads.build.artifactPaths = ['zig-out/bin/ghostty'];
  fs.mkdirSync(path.join(workspace, 'zig-out/bin'), { recursive: true });
  fs.writeFileSync(path.join(workspace, 'zig-out/bin/ghostty'), 'artifact fixture');
  save();
  const result = run(['build', 'build', '--workdir', workspace], { env: tools.env });
  assert.equal(result.status, 0, result.stderr);
  const [argv] = calls();
  assert.deepEqual(argv.slice(0, 2), ['run', '--rm']);
  assert.deepEqual(argv.slice(-5), ['ghostty-build', 'zig', 'build', '', ' argument with spaces ']);
  assert.equal(argv.filter(value => value === '--mount').length, 1);
  assert.deepEqual(argv.flatMap((value, index) => value === '--env' ? [argv[index + 1]] : []),
    tools.env.TERM ? [`TERM=${tools.env.TERM}`] : []);
  assert.equal(argv.includes('-i'), false);
  assert.match(JSON.parse(result.stdout).artifacts[0].digest, /^sha256:[a-f0-9]{64}$/);
});

test('compose prepares the BUILD image without running its command or archive', (t) => {
  const { workspace, tools, document, config, save, calls } = configuredProject(t);
  const build = document.workloads.build;
  build.image = { source: 'dockerfile', reference: 'compiler:local', dockerfile: 'Dockerfile',
    context: '.', target: '', features: [] };
  build.command = ['must-not-run'];
  build.containerImage = { enabled: true, backend: 'qemu' };
  fs.writeFileSync(path.join(workspace, 'Dockerfile'), 'FROM scratch\n');
  save();
  const before = fs.readFileSync(config, 'utf8');
  const result = run(['compose', 'build', '--workdir', workspace], { env: tools.env });
  assert.equal(result.status, 0, result.stderr);
  assert.equal(calls().length, 1);
  assert.deepEqual(calls()[0].slice(0, 3), ['buildx', 'build', '--load']);
  assert.equal(calls()[0].includes('must-not-run'), false);
  assert.equal(result.stdout.includes('artifacts'), false);
  assert.equal(fs.readFileSync(config, 'utf8'), before);
});

test('profiling enforced environments fails before launch and retains the saved policy', (t) => {
  const { workspace, tools, document, config, save, calls } = configuredProject(t);
  for (const phase of ['dev', 'run']) document.workloads[phase].mode = 'enforce';
  save();
  const before = fs.readFileSync(config, 'utf8');
  for (const phase of ['dev', 'run']) {
    for (const kind of ['net', 'exec']) {
      const result = run(['profile', phase, '--kind', kind, '--workdir', workspace], { env: tools.env });
      assert.equal(result.status, 2, result.stderr);
      assert.match(result.stderr, /Profiling with enforcement is not currently implemented/);
    }
  }
  assert.deepEqual(calls(), []);
  assert.equal(fs.readFileSync(config, 'utf8'), before);
});

test('unmanaged RUN preserves image defaults and never attaches a previous container', (t) => {
  const { workspace, tools, calls } = configuredProject(t);
  for (let i = 0; i < 2; i++) {
    const result = run(['start', 'run', '--workdir', workspace], { env: tools.env });
    assert.equal(result.status, 0, result.stderr);
  }
  assert.equal(calls().length, 2);
  for (const argv of calls()) {
    assert.deepEqual(argv.slice(0, 2), ['run', '--rm']);
    assert.equal(argv.at(-1), 'ghostty-run');
    assert.equal(argv.includes('--workdir'), false);
    assert.deepEqual(argv.flatMap((value, index) => value === '--env' ? [argv[index + 1]] : []),
      tools.env.TERM ? [`TERM=${tools.env.TERM}`] : []);
    assert.equal(argv.filter(value => value === '--mount').length, 0);
  }
});

test('one-shot unmanaged override preserves saved mode and failed managed launch never retries', (t) => {
  const { workspace, tools, document, config, save, calls } = configuredProject(t);
  document.workloads.run.mode = 'enforce';
  save();
  const before = fs.readFileSync(config, 'utf8');
  let result = run(['start', 'run', '--workdir', workspace], { env: tools.env });
  assert.equal(result.status, 2);
  assert.match(result.stderr, /enforcement requires networkReview/);
  assert.deepEqual(calls(), []);
  result = run(['start', 'run', '--mode', 'unmanaged', '--workdir', workspace], {
    env: { ...tools.env, SETUP_DOCKER_EXIT: '19' },
  });
  assert.equal(result.status, 19, result.stderr);
  assert.equal(calls().length, 1);
  assert.equal(fs.readFileSync(config, 'utf8'), before);
});

test('a staged installation needs explicit source adoption before execution', (t) => {
  const { workspace, tools, calls } = configuredProject(t);
  let result = run(['adopt-source', '--workdir', workspace], { env: tools.env });
  assert.equal(result.status, 0, result.stderr);
  const staged = path.join(workspace, 'staged/usr/lib/notty/nosh');
  fs.mkdirSync(path.join(staged, 'scripts'), { recursive: true });
  fs.mkdirSync(path.join(staged, 'docker'), { recursive: true });
  fs.mkdirSync(path.join(staged, 'config'), { recursive: true });
  const source = path.resolve(__dirname, '..');
  fs.cpSync(path.join(source, 'lib/nosh'), path.join(staged, 'lib/nosh'), { recursive: true });
  for (const name of ['nosh.sh', 'nosh-source.sh', 'nosh-setup.py']) {
    fs.copyFileSync(path.join(source, 'scripts', name), path.join(staged, 'scripts', name));
  }
  fs.copyFileSync(path.join(source, 'docker/Dockerfile.nosh'), path.join(staged, 'docker/Dockerfile.nosh'));
  for (const name of ['codex-resources.json', 'nosh-capabilities.json']) {
    fs.copyFileSync(path.join(source, 'config', name), path.join(staged, 'config', name));
  }
  const env = { ...tools.env, NOSH_HOME: staged };
  result = run(['start', 'run', '--workdir', workspace], { env });
  assert.equal(result.status, 2);
  assert.match(result.stderr, /adopt-source/);
  assert.deepEqual(calls(), []);
  result = run(['status', '--json', '--workdir', workspace], { env });
  assert.equal(result.status, 0, result.stderr);
  assert.equal(JSON.parse(result.stdout).sourceBinding.status, 'mismatch');
  result = run(['adopt-source', '--workdir', workspace], { env });
  assert.equal(result.status, 0, result.stderr);
  result = run(['start', 'run', '--workdir', workspace], { env });
  assert.equal(result.status, 0, result.stderr);
  assert.equal(calls().length, 1);
});
