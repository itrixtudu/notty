'use strict';

const assert = require('node:assert/strict');
const childProcess = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const appRoot = path.resolve(__dirname, '..');

function fixture(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'collab-shell-forward-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const log = path.join(root, 'requests.jsonl');
  const node = path.join(root, 'fake-node');
  fs.writeFileSync(node, `#!${process.execPath}\nrequire('node:fs').appendFileSync(process.env.REQUEST_LOG, JSON.stringify(process.argv.slice(2))+'\\n');process.exit(Number(process.env.RESPONSE_STATUS || 0));\n`, { mode: 0o700 });
  const env = { PATH: process.env.PATH, HOME: root, SWARM_NODE_BIN: node, REQUEST_LOG: log, COLLAB_CHANNEL: 'lobby' };
  return {
    root, log, env,
    run: (script, args, extra = {}) => childProcess.spawnSync('bash', [path.join(appRoot, 'agents/bin', script), ...args], {
      cwd: root, env: { ...env, ...extra }, encoding: 'utf8',
    }),
    calls: () => fs.existsSync(log) ? fs.readFileSync(log, 'utf8').trim().split('\n').map(JSON.parse) : [],
  };
}

test('agent shell helpers refuse launch without operator-supplied credentials', t => {
  const harness = fixture(t);
  for (const [script, args] of [
    ['create_agent.sh', ['coder']],
    ['resume_agent.sh', ['coder', 'thread-id']],
  ]) {
    const result = harness.run(script, args);
    assert.equal(result.status, 1);
    assert.match(result.stderr, /service operator credential/);
  }
  assert.deepEqual(harness.calls(), []);
});

test('create helper forwards canonical options and a credential path to the authenticated daemon', t => {
  const harness = fixture(t);
  const file = path.join(harness.root, 'operator.json');
  const result = harness.run('create_agent.sh', ['--agent', 'coder', '--role', 'qa', '--harness', 'codex',
    '--backend', 'ollama', '--model', 'model with spaces', '--think', 'high'], { COLLAB_CREDENTIAL_FILE: file });
  assert.equal(result.status, 0, result.stderr);
  assert.deepEqual(harness.calls(), [[path.join(appRoot, 'collab.cjs'), 'create-agent',
    '--credential-file', file, '--workdir', harness.root, '--agent', 'coder', '--role', 'qa',
    '--harness', 'codex', '--backend', 'ollama', '--channel', 'lobby', '--model', 'model with spaces', '--think', 'high']]);
});

test('resume helper preserves thread and harness selection without launching a local process', t => {
  const harness = fixture(t);
  const result = harness.run('resume_agent.sh', ['reviewer', 'thread-id', 'qa', '--harness', 'claude', '--model', 'sonnet'], {
    COLLAB_CREDENTIAL_FILE: path.join(harness.root, 'operator.json'),
  });
  assert.equal(result.status, 0, result.stderr);
  const args = harness.calls()[0];
  assert.deepEqual(args.slice(0, 4), [path.join(appRoot, 'collab.cjs'), 'resume-agent', '--session-id', 'thread-id']);
  assert.equal(args[args.indexOf('--harness') + 1], 'claude');
  assert.equal(args[args.indexOf('--model') + 1], 'sonnet');
});

test('administrative denial is propagated without best-effort local launch', t => {
  const harness = fixture(t);
  const result = harness.run('create_agent.sh', ['coder'], {
    COLLAB_CREDENTIAL_FILE: path.join(harness.root, 'agent-only.json'), RESPONSE_STATUS: '7',
  });
  assert.equal(result.status, 7);
  assert.equal(harness.calls().length, 1);
  assert.doesNotMatch(result.stdout, /agent=coder/);
});

test('invalid model selection and conflicting targets fail before contacting the service', t => {
  const harness = fixture(t);
  for (const args of [
    ['coder', '--backend', 'ollama'],
    ['coder', '--runtime', 'ollama', '--harness', 'claude', '--model', 'fixture'],
    ['coder', '--harness', 'unknown'],
  ]) {
    const result = harness.run('create_agent.sh', args, { COLLAB_CREDENTIAL_FILE: '/fixture/operator.json' });
    assert.equal(result.status, 1);
  }
  assert.deepEqual(harness.calls(), []);
});

test('shell swarm generator fails before producing unauthenticated launch artifacts', t => {
  const harness = fixture(t);
  const result = harness.run('swarm-tmux.sh', ['--prepare-only', '--request', 'fixture']);
  assert.equal(result.status, 1);
  assert.match(result.stderr, /scoped Collab provisioning is unavailable/);
  assert.deepEqual(harness.calls(), []);
});
