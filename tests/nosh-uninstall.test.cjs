const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');

const repository = path.resolve(__dirname, '..');
const uninstaller = path.join(repository, 'scripts/uninstall-nosh.sh');

test('interactive uninstall purge choices', () => {
  const result = spawnSync('python3', ['-B', path.join(repository, 'tests/nosh-uninstall.test.py')], {
    encoding: 'utf8', timeout: 30000,
  });
  assert.equal(result.status, 0, result.stdout + result.stderr);
});

test('incomplete Guard cleanup removes files without rebuilding', () => {
  const result = spawnSync('python3', ['-B', path.join(repository, 'tests/nosh-incomplete-uninstall.test.py')], {
    encoding: 'utf8', timeout: 30000,
  });
  assert.equal(result.status, 0, result.stdout + result.stderr);
});

function fixture(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'nosh-uninstall-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const home = path.join(root, 'home');
  const bin = path.join(home, '.local/bin');
  const configDir = path.join(home, '.config/nosh');
  const tui = path.join(home, '.local/share/nosh/tui/venv-v1/bin');
  fs.mkdirSync(bin, { recursive: true });
  fs.mkdirSync(configDir, { recursive: true });
  fs.mkdirSync(tui, { recursive: true });
  const nosh = path.join(repository, 'scripts/nosh.sh');
  const guard = path.join(repository, 'bin/nosh-guard');
  fs.symlinkSync(nosh, path.join(bin, 'nosh'));
  fs.symlinkSync(guard, path.join(bin, 'nosh-guard'));
  const config = [
    'SCHEMA_VERSION=1', `BIN_DIR=${bin}`, `NOSH_BIN=${nosh}`,
    `NOSH_GUARD_BIN=${guard}`, 'NOSH_GUARD_PREFIX=/opt/notty',
    'NOSH_GUARD_PRIVILEGED_BIN=/opt/notty/bin/nosh-guard', '',
  ].join('\n');
  fs.writeFileSync(path.join(configDir, 'paths.conf'), config, { mode: 0o600 });
  fs.writeFileSync(path.join(configDir, 'policy-review-images.conf'), [
    'SCHEMA_VERSION=1', `NOSH_POLICY_TOOLING_IMAGE=sha256:${'1'.repeat(64)}`, '',
  ].join('\n'), { mode: 0o600 });
  fs.writeFileSync(path.join(tui, 'python'), '', { mode: 0o700 });
  const bindings = path.join(home, '.local/state/nosh/setup/source-bindings');
  fs.mkdirSync(bindings, { recursive: true, mode: 0o700 });
  fs.writeFileSync(path.join(bindings, 'workspace.json'), '{"schemaVersion":1}');
  return { root, home, bin, configDir, bindings };
}

function run(home, args) {
  return spawnSync('bash', [uninstaller, ...args], {
    encoding: 'utf8', env: { ...process.env, HOME: home, XDG_CONFIG_HOME: path.join(home, '.config'),
      XDG_DATA_HOME: path.join(home, '.local/share'),
      XDG_STATE_HOME: path.join(home, '.local/state') },
  });
}

test('user-only uninstall clears source identities and preserves evidence', (t) => {
  const item = fixture(t);
  const state = path.join(item.home, '.local/state/nosh/evidence');
  fs.mkdirSync(state, { recursive: true });
  fs.writeFileSync(path.join(state, 'keep'), 'evidence');
  const result = run(item.home, ['--user-only', '--yes']);
  assert.equal(result.status, 0, result.stdout + result.stderr);
  assert.equal(fs.existsSync(path.join(item.bin, 'nosh')), false);
  assert.equal(fs.existsSync(path.join(item.configDir, 'paths.conf')), false);
  assert.equal(fs.existsSync(path.join(item.home, '.local/share/nosh/tui')), true);
  assert.equal(fs.existsSync(item.bindings), false);
  assert.equal(fs.readFileSync(path.join(state, 'keep'), 'utf8'), 'evidence');
});

test('uninstall refuses a foreign launcher before removing anything', (t) => {
  const item = fixture(t);
  fs.unlinkSync(path.join(item.bin, 'nosh'));
  fs.writeFileSync(path.join(item.bin, 'nosh'), 'foreign');
  const result = run(item.home, ['--user-only', '--yes']);
  assert.notEqual(result.status, 0);
  assert.match(result.stderr, /foreign launcher/);
  assert.equal(fs.existsSync(path.join(item.configDir, 'paths.conf')), true);
  assert.equal(fs.readFileSync(path.join(item.bin, 'nosh'), 'utf8'), 'foreign');
});

test('prepared refresh uninstall can preserve existing source bindings', (t) => {
  const item = fixture(t);
  const result = run(item.home, ['--user-only', '--yes', '--preserve-source-bindings']);
  assert.equal(result.status, 0, result.stdout + result.stderr);
  assert.equal(fs.readFileSync(path.join(item.bindings, 'workspace.json'), 'utf8'), '{"schemaVersion":1}');
  assert.equal(fs.existsSync(path.join(item.bin, 'nosh')), false);
});

test('dry-run reports but does not remove user setup', (t) => {
  const item = fixture(t);
  const result = run(item.home, ['--user-only', '--dry-run']);
  assert.equal(result.status, 0, result.stdout + result.stderr);
  assert.match(result.stdout, /User removal plan/);
  assert.match(result.stdout, /source bindings:/);
  assert.equal(fs.existsSync(path.join(item.bindings, 'workspace.json')), true);
  assert.equal(fs.lstatSync(path.join(item.bin, 'nosh')).isSymbolicLink(), true);
  assert.equal(fs.existsSync(path.join(item.configDir, 'paths.conf')), true);
});

test('uninstall refuses redirected source bindings before removing setup', (t) => {
  const item = fixture(t);
  const elsewhere = path.join(item.root, 'keep');
  fs.renameSync(item.bindings, elsewhere);
  fs.symlinkSync(elsewhere, item.bindings);
  const result = run(item.home, ['--user-only', '--yes']);
  assert.notEqual(result.status, 0);
  assert.match(result.stderr, /unsafe source binding directory/);
  assert.equal(fs.existsSync(path.join(elsewhere, 'workspace.json')), true);
  assert.equal(fs.existsSync(path.join(item.configDir, 'paths.conf')), true);
});

test('checkout launcher exposes uninstall before host installation is ready', (t) => {
  const item = fixture(t);
  const result = spawnSync('bash', [path.join(repository, 'scripts/nosh.sh'),
    'uninstall', '--user-only', '--dry-run'], {
    encoding: 'utf8',
    env: { ...process.env, HOME: item.home, NOSH_HOME: repository,
      XDG_CONFIG_HOME: path.join(item.home, '.config'),
      XDG_STATE_HOME: path.join(item.home, '.local/state'),
      XDG_DATA_HOME: path.join(item.home, '.local/share') },
  });
  assert.equal(result.status, 0, result.stdout + result.stderr);
  assert.match(result.stdout, /User removal plan/);
  assert.equal(fs.lstatSync(path.join(item.bin, 'nosh')).isSymbolicLink(), true);
});

test('purge dry-run does not ask for destructive confirmation or remove user setup', (t) => {
  const item = fixture(t);
  const result = run(item.home, ['--guard', '--purge-config', '--purge-state', '--dry-run']);
  // A host without a Guard receipt may refuse the privileged plan, but must not
  // attempt to read PURGE from stdin or remove the already verified user setup.
  assert.match(result.stdout, /User removal plan/);
  assert.doesNotMatch(result.stdout + result.stderr, /PURGE REQUESTED|Type PURGE/);
  assert.match(result.stdout + result.stderr, /Guard removal command|Guard installation receipt|Incomplete Guard cleanup command/);
  assert.equal(fs.lstatSync(path.join(item.bin, 'nosh')).isSymbolicLink(), true);
  assert.equal(fs.existsSync(path.join(item.configDir, 'paths.conf')), true);
});

test('force-full dry-run preserves user setup', (t) => {
  const item = fixture(t);
  const result = run(item.home, ['--force-full', '--dry-run']);
  assert.match(result.stdout, /User removal plan/);
  assert.doesNotMatch(result.stdout + result.stderr, /PURGE REQUESTED|Type PURGE/);
  assert.equal(fs.lstatSync(path.join(item.bin, 'nosh')).isSymbolicLink(), true);
  assert.equal(fs.existsSync(path.join(item.configDir, 'paths.conf')), true);
  assert.equal(fs.existsSync(path.join(item.bindings, 'workspace.json')), true);
});

test('force-full conflicts with user-only in either order before removing setup', (t) => {
  const item = fixture(t);
  for (const args of [['--force-full', '--user-only'], ['--user-only', '--force-full']]) {
    const result = run(item.home, args);
    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /--user-only conflicts/);
    assert.equal(fs.lstatSync(path.join(item.bin, 'nosh')).isSymbolicLink(), true);
    assert.equal(fs.existsSync(path.join(item.configDir, 'paths.conf')), true);
  }
});
