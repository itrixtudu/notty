'use strict';

const assert = require('node:assert/strict');
const childProcess = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');

const appRoot = path.resolve(__dirname, '..');
const noshPath = path.join(appRoot, 'scripts/nosh.sh');

// Recording doubles verify dispatch and consent only, never rsync semantics.
function createFixture(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'nosh-sync-launcher-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const home = path.join(root, 'home');
  const profile = path.join(home, '.codex');
  const bin = path.join(root, 'bin');
  const calls = path.join(root, 'calls.jsonl');
  fs.mkdirSync(path.join(profile, 'sessions'), { recursive: true });
  fs.mkdirSync(bin);
  for (const name of ['ssh', 'rsync', 'docker']) {
    fs.writeFileSync(path.join(bin, name), `#!${process.execPath}
const fs = require('node:fs');
fs.appendFileSync(process.env.SYNC_TEST_CALLS, JSON.stringify({
  command: ${JSON.stringify(name)}, args: process.argv.slice(2)
}) + '\\n');
process.exit(Number(process.env[${JSON.stringify(`SYNC_TEST_${name.toUpperCase()}_STATUS`)}] || 0));
`, { mode: 0o755 });
  }
  return { root, home, profile, bin, calls };
}

function runNosh(fixture, args, input = '', env = {}) {
  return childProcess.spawnSync('bash', [noshPath, 'sync', ...args], {
    cwd: fixture.root,
    encoding: 'utf8',
    input,
    timeout: 10000,
    env: {
      PATH: `${fixture.bin}:${process.env.PATH}`,
      HOME: fixture.home,
      NOSH_HOME: appRoot,
      CODEX_HOME: fixture.profile,
      SYNC_TEST_CALLS: fixture.calls,
      ...env,
    },
  });
}

function output(result) {
  assert.ifError(result.error);
  return `${result.stdout || ''}${result.stderr || ''}`;
}

function calls(fixture) {
  return fs.existsSync(fixture.calls)
    ? fs.readFileSync(fixture.calls, 'utf8').trim().split('\n').map(line => JSON.parse(line))
    : [];
}

test('sync help delegates without confirmation, Docker, or network commands', t => {
  const fixture = createFixture(t);
  const result = runNosh(fixture, ['--help']);
  assert.equal(result.status, 0, output(result));
  assert.match(result.stdout, /--pull[^\n]*default/);
  assert.match(result.stdout, /--push/);
  assert.match(result.stdout, /confirm/i);
  assert.doesNotMatch(output(result), /\[y\/N\]/);
  assert.deepEqual(calls(fixture), []);
});

test('default pull requires affirmative confirmation before any remote access', async t => {
  for (const [name, answer] of [['empty', '\n'], ['no', 'no\n'], ['n', 'n\n'], ['EOF', ''], ['other', 'maybe\n']]) {
    await t.test(name, t => {
      const fixture = createFixture(t);
      const result = runNosh(fixture, ['user@host'], answer);
      assert.notEqual(result.status, 0, output(result));
      assert.match(output(result), /pull/i);
      assert.match(output(result), /\[y\/N\]/);
      assert.ok(output(result).includes('user@host'));
      assert.ok(output(result).includes(fixture.profile));
      assert.deepEqual(calls(fixture), []);
    });
  }
});

test('explicit push also requires confirmation', t => {
  const fixture = createFixture(t);
  const result = runNosh(fixture, ['--push', 'user@host'], 'no\n');
  assert.notEqual(result.status, 0, output(result));
  assert.match(output(result), /push/i);
  assert.match(output(result), /\[y\/N\]/);
  assert.deepEqual(calls(fixture), []);
});

test('affirmative input forwards default pull in remote-to-local order', async t => {
  for (const answer of ['y\n', 'YES\n', 'YeS\n']) {
    await t.test(answer.trim(), t => {
      const fixture = createFixture(t);
      const result = runNosh(fixture, ['user@host'], answer);
      assert.equal(result.status, 0, output(result));
      const recorded = calls(fixture);
      assert.deepEqual(recorded.map(call => call.command), ['ssh', 'rsync']);
      assert.deepEqual(recorded[1].args.slice(-2), ['user@host:./.codex/', `${fixture.profile}/`]);
      assert.match(output(result), /Resume locally/);
    });
  }
});

test('confirmed push preserves quoted paths and local-to-remote order', t => {
  const fixture = createFixture(t);
  const source = path.join(fixture.root, "source space's");
  fs.mkdirSync(path.join(source, 'sessions'), { recursive: true });
  const result = runNosh(fixture, [
    '--push', '--source', source, '--remote-dir', "remote space's", 'user@host',
  ], 'yes\n');
  assert.equal(result.status, 0, output(result));
  const recorded = calls(fixture);
  assert.deepEqual(recorded.map(call => call.command), ['ssh', 'rsync']);
  assert.deepEqual(recorded[1].args.slice(-2), [`${source}/`, "user@host:./remote space's/"]);
  assert.match(output(result), /Resume on the remote server/);
});

test('dry-run still confirms before connecting and preserves dry-run argument', t => {
  const fixture = createFixture(t);
  const declined = runNosh(fixture, ['--dry-run', 'user@host'], '\n');
  assert.notEqual(declined.status, 0, output(declined));
  assert.match(output(declined), /dry.run|preview/i);
  assert.deepEqual(calls(fixture), []);
  const accepted = runNosh(fixture, ['--dry-run', 'user@host'], 'yes\n');
  assert.equal(accepted.status, 0, output(accepted));
  const recorded = calls(fixture);
  assert.deepEqual(recorded.map(call => call.command), ['ssh', 'rsync']);
  assert.ok(recorded[1].args.includes('--dry-run'));
});

test('invalid sync arguments fail before asking or running remote commands', t => {
  const fixture = createFixture(t);
  for (const args of [
    ['--push', '--pull', 'user@host'],
    ['--source', fixture.profile, 'user@host'],
    ['--pull', '--remote-workdir', '/project', 'user@host'],
    ['--destination'],
    ['--yes', 'user@host'],
    ['user@host:.codex/sessions'],
  ]) {
    const result = runNosh(fixture, args, 'yes\n');
    assert.notEqual(result.status, 0, output(result));
    assert.doesNotMatch(output(result), /\[y\/N\]/);
  }
  assert.deepEqual(calls(fixture), []);
});

test('confirmed SSH and rsync failures propagate without claiming success', t => {
  const fixture = createFixture(t);
  const preflight = runNosh(fixture, ['user@host'], 'yes\n', { SYNC_TEST_SSH_STATUS: '23' });
  assert.notEqual(preflight.status, 0, output(preflight));
  assert.deepEqual(calls(fixture).map(call => call.command), ['ssh']);
  assert.doesNotMatch(output(preflight), /Sync complete/);
  fs.unlinkSync(fixture.calls);
  const transfer = runNosh(fixture, ['user@host'], 'yes\n', { SYNC_TEST_RSYNC_STATUS: '23' });
  assert.equal(transfer.status, 23, output(transfer));
  assert.deepEqual(calls(fixture).map(call => call.command), ['ssh', 'rsync']);
  assert.doesNotMatch(output(transfer), /Sync complete/);
});
