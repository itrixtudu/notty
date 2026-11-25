const test = require('node:test');
const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const path = require('node:path');
const fs = require('node:fs');
const os = require('node:os');
const imageInspectionPath = require('./helpers/nosh-image-inspection.cjs');

function fixture(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'nosh-resume-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const home = path.join(root, 'home');
  const workspace = path.join(root, 'workspace');
  fs.mkdirSync(path.join(home, '.codex'), { recursive: true, mode: 0o700 });
  fs.writeFileSync(path.join(home, '.codex/auth.json'), '{}\n', { mode: 0o600 });
  fs.mkdirSync(workspace, { mode: 0o700 });
  return { home, workspace, path: imageInspectionPath(root) };
}

function run(context, args) {
  return spawnSync('bash', [path.join(__dirname, '../scripts/nosh.sh'), ...args, '--dry-run'], {
    cwd: context.workspace, encoding: 'utf8', env: {
      PATH: context.path, HOME: context.home, NOTTY_COLLAB_ENABLED: 'false',
    },
  });
}
test('resume shortcut selects isolated Collab and bundled service', (t) => {
  const result = run(fixture(t), ['--resume']);
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, /isolated service pair/);
  assert.match(result.stdout, /selected services: collab,notty-mcp;/);
  assert.match(result.stdout, /profiles: agents/);
  assert.doesNotMatch(result.stdout, /Start bundled .*\[y\/N\]/);
});
test('resume shell restores caller TERM and preserves exact Codex invocation', (t) => {
  const context = fixture(t);
  const source = fs.readFileSync(path.join(__dirname, '../scripts/nosh.sh'), 'utf8');
  const definition = source.match(/^docker_exec_shell\(\) \{[\s\S]*?^\}/m)?.[0];
  assert.ok(definition, 'launcher defines its tested session boundary');
  const harness = definition + '\n'
    + 'docker_status() { printf "%s\\0" "$@"; }\n'
    + 'NAME=fixture; WORKDIR=$1; SCRIPT_DIR=$2; RESUME_CODEX=true; DRY_RUN=true; DEFAULT_DEV_COMMAND=(); '
    + 'docker_exec_shell\n';
  const result = spawnSync('bash', ['--norc', '-c', harness, 'resume-test', context.workspace,
    path.join(__dirname, '../scripts')], {
    encoding: 'utf8', env: { PATH: process.env.PATH, HOME: context.home,
      TERM: 'xterm-256color', NOSH_CALLER_TERM: 'xterm-kitty' },
  });
  assert.equal(result.status, 0, result.stderr);
  const argv = result.stdout.split('\0').slice(0, -1);
  assert.deepEqual(argv.slice(0, 9), ['exec', '-it', '-e', 'TERM=xterm-kitty',
    '-e', 'NOSH_CALLER_TERM=xterm-kitty', '-w', context.workspace, 'fixture']);
  const bin = path.join(context.home, 'bin');
  fs.mkdirSync(bin);
  fs.writeFileSync(path.join(bin, 'codex'), '#!/bin/sh\nprintf "%s\\0" "$TERM" "$@"\n', { mode: 0o700 });
  for (const guarded of [false, true]) {
    const invoked = spawnSync(argv[9], argv.slice(10), { encoding: 'utf8',
      env: { PATH: `${bin}:${process.env.PATH}`, HOME: context.home,
        TERM: 'xterm-256color', NOSH_CALLER_TERM: 'xterm-kitty',
        ...(guarded ? { NOSH_TOOL_POLICY_REVISION: 'fixture' } : {}) }, input: '' });
    assert.equal(invoked.status, 0, invoked.stderr);
    assert.deepEqual(invoked.stdout.split('\0').slice(0, -1),
      ['xterm-kitty', 'resume', ...(guarded ? [] : ['--dangerously-bypass-approvals-and-sandbox'])]);
  }
});
test('resume shortcut rejects contradictory Collab and unsupported lifecycle actions', (t) => {
  const context = fixture(t);
  for (const args of [['--resume', '--no-collab'], ['stop', '--resume']]) {
    const result = run(context, args);
    assert.notEqual(result.status, 0);
    assert.doesNotMatch(result.stdout, /docker exec/);
  }
});
