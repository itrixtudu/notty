const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');

const root = path.resolve(__dirname, '..');

function invoke(command, file, args = ['--help']) {
  const result = spawnSync(command, [path.join(root, file), ...args], {
    cwd: '/tmp', encoding: 'utf8', timeout: 10000, env: process.env
  });
  assert.equal(result.error, undefined);
  return { status: result.status, stdout: result.stdout, stderr: result.stderr };
}

test('retired launcher paths forward arguments to their maintained implementations', t => {
  const nosh = invoke('bash', 'scripts/nosh.sh');
  assert.equal(nosh.status, 0, nosh.stderr);
  assert.deepEqual(invoke('bash', 'scripts/nosh.orig.sh'), nosh);
  const shortcutDirectory = fs.mkdtempSync(path.join(os.tmpdir(), 'nosh-alias-'));
  t.after(() => fs.rmSync(shortcutDirectory, { recursive: true, force: true }));
  const shortcut = path.join(shortcutDirectory, 'nosh');
  fs.symlinkSync(path.join(root, 'scripts/nosh.orig.sh'), shortcut);
  const shortcutResult = spawnSync('bash', [shortcut, '--help'], { cwd: '/tmp', encoding: 'utf8', timeout: 10000 });
  assert.equal(shortcutResult.status, nosh.status, shortcutResult.stderr);
  assert.equal(shortcutResult.stdout, nosh.stdout);
  const multi = invoke(process.execPath, 'scripts/dev/start-multi.mjs');
  assert.equal(multi.status, 0, multi.stderr);
  assert.deepEqual(invoke(process.execPath, 'scripts/start-multi.mjs'), multi);
  assert.deepEqual(invoke('bash', 'scripts/multipass.sh'), multi);
});

test('moved smoke entrypoints work from another working directory', () => {
  for (const name of ['mcp-sse-smoke.js', 'durdraw-agent-art-smoke.mjs']) {
    const canonical = invoke(process.execPath, `scripts/smoke/${name}`);
    assert.equal(canonical.status, 0, canonical.stderr);
    assert.deepEqual(invoke(process.execPath, `scripts/${name}`), canonical);
  }
  const python = invoke('python3', 'scripts/smoke/tool-policy-docker-smoke.py');
  assert.equal(python.status, 0, python.stderr);
  assert.deepEqual(invoke('python3', 'scripts/tool-policy-docker-smoke.py'), python);
});

test('Guard and Durdraw compatibility modules preserve exports without running commands on import', async () => {
  const modules = [
    ['scripts/nosh-guard.mjs', 'lib/guardd/cli/guard.mjs'],
    ['scripts/nosh-gateway.mjs', 'lib/guardd/cli/gateway.mjs'],
    ['scripts/nosh-guard-fail-closed.mjs', 'lib/guardd/cli/fail-closed.mjs'],
    ['scripts/nosh-guard-tetragon-verify.mjs', 'lib/guardd/cli/tetragon-verify.mjs'],
    ['scripts/nosh-guard-egress-gateway.mjs', 'lib/guardd/cli/egress-gateway.mjs'],
    ['scripts/nosh-audit-broker.mjs', 'lib/guardd/cli/audit-broker.mjs'],
    ['scripts/nosh-audit-codex.mjs', 'lib/guardd/cli/audit-codex.mjs'],
    ['scripts/nosh-qemu-audit.mjs', 'lib/guardd/cli/qemu-audit.mjs'],
    ['scripts/durdraw-agent-art-smoke.mjs', 'scripts/smoke/durdraw-agent-art-smoke.mjs']
  ];
  for (const [legacy, canonical] of modules) {
    const wrapper = await import(path.join(root, legacy));
    const implementation = await import(path.join(root, canonical));
    assert.deepEqual(Object.keys(wrapper), Object.keys(implementation));
    for (const name of Object.keys(implementation)) assert.equal(wrapper[name], implementation[name]);
  }
});
