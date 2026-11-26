const assert = require('node:assert/strict');
const { EventEmitter } = require('node:events');
const { PassThrough } = require('node:stream');
const { setTimeout: delay } = require('node:timers/promises');
const test = require('node:test');

const status = (extra = {}) => ({
  schemaVersion: 1, mode: 'bpf', fallbackReason: '', ok: true, rootReplaced: false, lastSuccessfulScan: 123,
  protectedFiles: 3, skippedHardlinks: 0, scanFailures: 0, attributeFailures: 0,
  watchFailures: 0, eventErrors: 0, eventLosses: 0, rootErrno: 0, ...extra,
});

function fakeChild() {
  const child = new EventEmitter();
  child.stdout = new PassThrough();
  child.stderr = new PassThrough();
  child.signals = [];
  child.kill = (signal) => { child.signals.push(signal); return true; };
  return child;
}

test('monitor only accepts explicit normalized host session paths', async () => {
  const { validateSessionRoot } = await import('../lib/guardd/session-monitor.js');
  assert.equal(validateSessionRoot('/home/alice/.codex/sessions'), '/home/alice/.codex/sessions');
  for (const root of ['/', '~/.codex/sessions', '/home/alice/../bob/.codex/sessions',
    '/home/alice/.codex/sessions/', '/home/alice', '/home/a\n/.codex/sessions']) {
    assert.throws(() => validateSessionRoot(root));
  }
});

test('status protocol rejects malformed counters and strips untrusted properties', async () => {
  const { parseSessionMonitorStatus } = await import('../lib/guardd/session-monitor.js');
  assert.deepEqual(parseSessionMonitorStatus(JSON.stringify(status({ extra: 'discard' }))), status());
  for (const extra of [{ protectedFiles: -1 }, { eventErrors: null },
    { mode: 'unknown' }, { mode: 'periodic', fallbackReason: '' }, { fallbackReason: null },
    { lastSuccessfulScan: 1.5 }, { schemaVersion: 2 }, { ok: 'true' }]) {
    assert.throws(() => parseSessionMonitorStatus(JSON.stringify(status(extra))));
  }
});

test('disabled monitor never spawns; configured monitor reports split records and stops', async () => {
  const { SessionMonitor } = await import('../lib/guardd/session-monitor.js');
  const disabled = new SessionMonitor({ spawnProcess() { throw new Error('must not spawn'); } });
  disabled.start();
  assert.equal(disabled.health().status, 'disabled');
  const child = fakeChild();
  const monitor = new SessionMonitor({ root: '/home/alice/.codex/sessions',
    spawnProcess(command, args, options) {
      assert.ok(command.endsWith('/libexec/nosh-guard/nosh-sessions-monitor'));
      assert.deepEqual(args, ['--root', '/home/alice/.codex/sessions']);
      assert.equal(options.shell, false);
      return child;
    } });
  try {
    monitor.start();
    assert.equal(monitor.health().status, 'degraded');
    const line = JSON.stringify(status());
    child.stdout.write(line.slice(0, 20));
    assert.equal(monitor.health().ok, false);
    child.stdout.write(line.slice(20) + '\n');
    assert.equal(monitor.health().status, 'healthy');
    child.stdout.write(JSON.stringify(status({ ok: false, attributeFailures: 1 })) + '\n');
    assert.equal(monitor.health().ok, false);
    assert.equal(monitor.health().attributeFailures, 1);
    monitor.receivedAt = 0;
    assert.equal(monitor.health().status, 'degraded');
  } finally {
    monitor.stop();
    assert.deepEqual(child.signals, ['SIGTERM']);
    child.emit('close', 0, null);
  }
});

test('helper death restarts monitoring; shutdown cancels retries', async () => {
  const { SessionMonitor } = await import('../lib/guardd/session-monitor.js');
  const children = [];
  const monitor = new SessionMonitor({ root: '/home/alice/.codex/sessions', retryMs: 5,
    spawnProcess() { const child = fakeChild(); children.push(child); return child; } });
  try {
    monitor.start();
    children[0].stderr.write('permission denied\n');
    children[0].emit('close', 1, null);
    assert.equal(monitor.health().ok, false);
    assert.match(monitor.health().error, /permission denied/);
    await delay(25);
    assert.equal(children.length, 2);
    children[1].stdout.write(JSON.stringify(status()) + '\n');
    assert.equal(monitor.health().ok, true);
    monitor.stop();
    children[1].emit('close', 0, null);
    await delay(25);
    assert.equal(children.length, 2);
  } finally { monitor.stop(); }
});

test('invalid and oversized helper output terminates the helper', async () => {
  const { SessionMonitor } = await import('../lib/guardd/session-monitor.js');
  for (const output of ['{}\n', 'x'.repeat(8193)]) {
    const child = fakeChild();
    const monitor = new SessionMonitor({ root: '/home/alice/.codex/sessions',
      spawnProcess: () => child });
    try {
      monitor.start();
      child.stdout.write(output);
      assert.deepEqual(child.signals, ['SIGKILL']);
      assert.equal(monitor.health().ok, false);
    } finally {
      monitor.stop();
      child.emit('close', null, 'SIGKILL');
    }
  }
});

test('missing helper is degraded and shutdown cancels the pending retry', async () => {
  const { SessionMonitor } = await import('../lib/guardd/session-monitor.js');
  const child = fakeChild();
  const monitor = new SessionMonitor({ root: '/home/alice/.codex/sessions',
    spawnProcess: () => child });
  monitor.start();
  child.emit('error', new Error('ENOENT: required helper is missing'));
  child.emit('close', -2, null);
  assert.match(monitor.health().error, /required helper is missing/);
  monitor.stop();
  assert.equal(monitor.retry, null);
});

test('a helper that stops reporting is killed and cannot remain healthy', async () => {
  const { SessionMonitor } = await import('../lib/guardd/session-monitor.js');
  const child = fakeChild();
  const monitor = new SessionMonitor({ root: '/home/alice/.codex/sessions', staleMs: 10,
    spawnProcess: () => child });
  try {
    monitor.start();
    child.stdout.write(JSON.stringify(status()) + '\n');
    await delay(40);
    assert.ok(child.signals.includes('SIGKILL'));
    assert.equal(monitor.health().ok, false);
    assert.match(monitor.health().error, /stopped reporting/);
  } finally {
    monitor.stop();
    child.emit('close', null, 'SIGKILL');
  }
});

test('periodic fallback remains healthy across its interval and recovers from scan failure', async () => {
  const { SessionMonitor } = await import('../lib/guardd/session-monitor.js');
  const child = fakeChild();
  const monitor = new SessionMonitor({ root: '/home/alice/.codex/sessions', spawnProcess: () => child });
  const periodic = { mode: 'periodic', fallbackReason: 'BPF attachment failed' };
  try {
    monitor.start();
    child.stdout.write(JSON.stringify(status(periodic)) + '\n');
    monitor.receivedAt = Date.now() - 70000;
    assert.equal(monitor.health().status, 'healthy');
    assert.equal(monitor.health().mode, 'periodic');
    assert.equal(monitor.health().fallbackReason, periodic.fallbackReason);
    child.stdout.write(JSON.stringify(status({ ...periodic, ok: false, rootErrno: 2 })) + '\n');
    assert.equal(monitor.health().status, 'degraded');
    child.stdout.write(JSON.stringify(status(periodic)) + '\n');
    assert.equal(monitor.health().status, 'healthy');
    monitor.receivedAt = Date.now() - 121000;
    assert.equal(monitor.health().status, 'degraded');
  } finally { monitor.stop(); child.emit('close', 0, null); }
});

test('status publication is atomic, readable, minimal, and removed on shutdown', async (t) => {
  const fs = require('node:fs');
  const os = require('node:os');
  const path = require('node:path');
  const { SessionMonitor } = await import('../lib/guardd/session-monitor.js');
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'nosh-session-status-'));
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
  const filename = path.join(directory, 'status.json');
  const child = fakeChild();
  const monitor = new SessionMonitor({ root: '/home/alice/.codex/sessions', statusPath: filename,
    spawnProcess: () => child });
  const read = () => JSON.parse(fs.readFileSync(filename, 'utf8'));
  try {
    monitor.start();
    assert.equal(read().sessionMonitor.status, 'degraded');
    const initial = fs.openSync(filename, 'r');
    child.stdout.write(JSON.stringify(status({ secret: 'must-not-publish' })) + '\n');
    assert.equal(read().sessionMonitor.status, 'healthy');
    assert.equal(JSON.parse(fs.readFileSync(initial, 'utf8')).sessionMonitor.status, 'degraded');
    fs.closeSync(initial);
    assert.equal(fs.statSync(filename).mode & 0o777, 0o644);
    assert.deepEqual(Object.keys(read()).sort(), ['publishedAt', 'schemaVersion', 'sessionMonitor']);
    assert.equal(read().sessionMonitor.secret, undefined);
    child.emit('error', new Error('helper unavailable'));
    assert.equal(read().sessionMonitor.status, 'degraded');
    assert.equal(fs.readdirSync(directory).length, 1);
  } finally {
    monitor.stop();
    child.emit('close', 0, null);
  }
  assert.equal(fs.existsSync(filename), false);
});
