'use strict';

const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const { pathToFileURL } = require('node:url');

const root = path.resolve(__dirname, '..');
const load = (name) => import(pathToFileURL(path.join(root, 'lib/guardd', name)).href);

test('Guard renders retained runtime evidence and next checks without leaking secrets or controls', async () => {
  const { renderGuardDiagnostic } = await load('diagnostics.js');
  const error = Object.assign(new Error('runner stopped'), {
    code: 'GUARD_RUNTIME_IDENTITY_MISMATCH',
    containerId: 'a'.repeat(64),
    runtimeState: { ExitCode: 126, OOMKilled: false, Error: 'permission denied' },
    runtimeLogTail: { text: 'failed\nsecret=never-print-this\n\x1b[2Jinjected', truncated: true },
    containerRemoved: true,
  });
  const text = renderGuardDiagnostic(error);
  for (const label of ['Stopped:', 'Found:', 'Why:', 'Next:', 'Expected:']) assert.ok(text.includes(label));
  assert.match(text, /ExitCode: 126/);
  assert.match(text, /Container removed: true/);
  assert.match(text, /nosh-guard runs/);
  assert.doesNotMatch(text, /never-print-this|\x1b/);
  assert.doesNotMatch(text, /docker logs/); // Container was removed; do not suggest an impossible check.
});

test('Guard host checks explain the selected mode and failed prerequisite', async () => {
  const { assertHealthForMode } = await load('health.js');
  const { renderGuardDiagnostic } = await load('diagnostics.js');
  assert.throws(() => assertHealthForMode({ gates: { learn: false },
    checks: { btf: { ok: false, path: '/sys/kernel/btf/vmlinux' } } }, 'learn'), (error) => {
    const text = renderGuardDiagnostic(error);
    assert.match(text, /Host prerequisites for learn/);
    assert.match(text, /btf: \/sys\/kernel\/btf\/vmlinux/);
    assert.match(text, /nosh-guard doctor/);
    return true;
  });
});

test('Guard diagnostic schema drops unknown fields and sanitizes caller-supplied text', async () => {
  const { sanitizeLaunchDiagnostic } = await load('diagnostics.js');
  const diagnostic = sanitizeLaunchDiagnostic({ summary: 'failed', found: ['token=hidden', 4],
    why: 'why', next_steps: ['inspect'], expected: 'known state', secret: 'omit' });
  assert.deepEqual(diagnostic, { summary: 'failed', found: ['token=[redacted]'], why: 'why',
    next_steps: ['inspect'], expected: 'known state' });
  assert.equal(sanitizeLaunchDiagnostic({ found: ['incomplete'] }), undefined);
});

test('Guard image ABI refusal reports actual and required contracts', async () => {
  const { assertRunnerImageAbi } = await load('runner-spec.js');
  const { renderGuardDiagnostic } = await load('diagnostics.js');
  assert.throws(() => assertRunnerImageAbi({ Id: 'sha256:' + 'a'.repeat(64), Config: { Labels: {} } }),
    (error) => {
      const text = renderGuardDiagnostic(error);
      assert.match(text, /Required: io\.notty\.guard\.runner-abi=1/);
      assert.match(text, /Actual: \(label missing\)/);
      assert.match(text, /Select that image in the project configuration/);
      return true;
    });
});

test('Guard never forwards the host diagnostic sink into a runner', async (t) => {
  const { buildRunnerSpec } = await load('runner-spec.js');
  const workdir = fs.mkdtempSync(path.join(os.tmpdir(), 'nosh-diagnostic-work-'));
  t.after(() => fs.rmSync(workdir, { recursive: true, force: true }));
  const runner = buildRunnerSpec({ runId: 'diagnostic-test', mode: 'learn', image: 'nosh:test',
    name: 'diagnostic-test', workdir, environment: { NOSH_DIAGNOSTIC_FILE: '/host/private-file' } });
  assert.equal(runner.spec.Env.some((value) => value.startsWith('NOSH_DIAGNOSTIC_FILE=')), false);
});

test('Guard diagnostic sink only appends to an existing private regular file and stays bounded', async (t) => {
  const { appendDiagnostic } = await load('diagnostics.js');
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'nosh-diagnostic-'));
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
  const filename = path.join(directory, 'diagnostics');
  assert.equal(appendDiagnostic('no creation', filename), false);
  assert.equal(fs.existsSync(filename), false);
  fs.writeFileSync(filename, 'first\n', { mode: 0o600 });
  assert.equal(appendDiagnostic('second\n', filename), true);
  assert.equal(fs.readFileSync(filename, 'utf8'), 'first\nsecond\n');
  const link = path.join(directory, 'link');
  fs.symlinkSync(filename, link);
  assert.equal(appendDiagnostic('bad', link), false);
  fs.chmodSync(filename, 0o644);
  assert.equal(appendDiagnostic('bad', filename), false);
  fs.chmodSync(filename, 0o600);
  fs.writeFileSync(filename, 'x'.repeat(64 * 1024 - 1));
  assert.equal(appendDiagnostic('too big', filename), false);
  assert.equal(fs.statSync(filename).size, 64 * 1024 - 1);
  assert.equal(appendDiagnostic('x', filename), true);
  assert.equal(appendDiagnostic('overflow', filename), false);
});

test('Guard CLI puts launch failure diagnostics on stderr and leaves stdout untouched', () => {
  const result = spawnSync(process.execPath, ['scripts/nosh-guard.mjs', 'invalid-command'], {
    cwd: root, encoding: 'utf8', env: { ...process.env, NOSH_DIAGNOSTIC_FILE: '', NOSH_GUARD_DEBUG: '' },
  });
  assert.equal(result.status, 1);
  assert.equal(result.stdout, '');
  assert.match(result.stderr, /Stopped: unknown command: invalid-command/);
  assert.match(result.stderr, /Why:/);
  assert.match(result.stderr, /Expected:/);
});
