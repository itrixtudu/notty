const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const crypto = require('node:crypto');
const { spawn } = require('node:child_process');
const id = 'a'.repeat(64);

test('archive viewer is authenticated, ephemeral-loopback, and ownership recorded before readiness', async () => {
  const { startBurpArchiveViewer, stopBurpArchiveViewer } = await import('../lib/guardd/burp-archive-viewer.js');
  let labels, allocated, removed = false;
  const deps = {
    managedHttpViewerOptions: async () => ({ args: ['run', '--rm', '--publish', '127.0.0.1:8081:8081', 'fixture'] }),
    onViewerAllocated: async value => { allocated = value; },
    spawnSyncImpl(command, args) {
      assert.equal(command, 'docker');
      if (args[0] === 'run') {
        assert.equal(args[args.indexOf('--publish') + 1], '127.0.0.1::8081');
        assert.ok(args.includes('--detach'));
        labels = Object.fromEntries(args.flatMap((arg, index) => arg === '--label' ? [args[index + 1].split('=')] : []));
        return { status: 0, stdout: id };
      }
      if (args[0] === 'inspect') return removed ? { status: 1, stderr: 'No such container' }
        : { status: 0, stdout: JSON.stringify([{ Id: id, Config: { Labels: labels }, State: { Running: true },
          NetworkSettings: { Ports: { '8081/tcp': [{ HostIp: '127.0.0.1', HostPort: '32123' }] } } }]) };
      if (args[0] === 'logs') { assert.ok(allocated); return { status: 0, stdout: 'viewer ?token=' + 'b'.repeat(32) }; }
      if (args[0] === 'rm') { removed = true; return { status: 0 }; }
      throw new Error('unexpected command');
    },
  };
  const result = await startBurpArchiveViewer({ captureId: 'burp-one', flowPath: '/fixture' }, deps);
  assert.equal(result.url, 'http://127.0.0.1:32123/?token=' + 'b'.repeat(32));
  assert.equal(result.viewer.url, undefined);
  await stopBurpArchiveViewer({ viewer: result.viewer }, deps);
  assert.equal(removed, true);
});

test('archive viewer refuses ownership drift before removal', async () => {
  const { stopBurpArchiveViewer } = await import('../lib/guardd/burp-archive-viewer.js');
  await assert.rejects(stopBurpArchiveViewer({ viewer: { containerId: id, captureId: 'burp-one', attemptId: 'expected' } }, {
    spawnSyncImpl(command, args) {
      assert.equal(args[0], 'inspect');
      return { status: 0, stdout: JSON.stringify([{ Id: id, Config: { Labels: {} } }]) };
    },
  }), /ownership changed/);
});

test('interrupted ordinary viewer creation resolves only its capture, viewer and archive attempt labels', async () => {
  const { stopBurpArchiveViewer } = await import('../lib/guardd/burp-archive-viewer.js');
  const viewer = { containerId: null, captureId: 'inspection-owned', attemptId: crypto.randomUUID(), archiveAttemptId: crypto.randomUUID() };
  let removed = false;
  const labels = { 'io.notty.burp.viewer': viewer.captureId, 'io.notty.burp.attempt': viewer.attemptId,
    'io.notty.guard.archive-attempt': 'unrelated' };
  const deps = { spawnSyncImpl(command, args) {
    if (args[0] === 'ps') {
      assert.ok(args.includes('label=io.notty.guard.archive-attempt=' + viewer.archiveAttemptId));
      return { status: 0, stdout: id };
    }
    if (args[0] === 'inspect') return removed ? { status: 1, stderr: 'No such container' }
      : { status: 0, stdout: JSON.stringify([{ Id: id, Config: { Labels: labels } }]) };
    assert.deepEqual(args, ['rm', '--force', id]);
    removed = true;
    return { status: 0 };
  } };
  await assert.rejects(stopBurpArchiveViewer({ viewer }, deps), /ownership changed/);
  assert.equal(removed, false);
  labels['io.notty.guard.archive-attempt'] = viewer.archiveAttemptId;
  await stopBurpArchiveViewer({ viewer }, deps);
  assert.equal(removed, true);
});

test('attached build cancellation uses exact process receipt and a pidfd', async t => {
  const { stopAttachedBurpBuild } = await import('../lib/guardd/burp-build-owner.js');
  const child = spawn('python3', ['-I', '-S', '-c', 'import time; time.sleep(60)']);
  t.after(() => child.kill());
  await new Promise(resolve => child.once('spawn', resolve));
  const stat = fs.readFileSync(`/proc/${child.pid}/stat`, 'utf8');
  const receipt = { pid: child.pid, uid: process.getuid(), startTime: stat.slice(stat.lastIndexOf(')') + 2).split(' ')[19],
    cmdlineDigest: crypto.createHash('sha256').update(fs.readFileSync(`/proc/${child.pid}/cmdline`)).digest('hex') };
  await assert.rejects(stopAttachedBurpBuild({ phase: 'build', ownerUid: process.getuid(), profileProcess: { ...receipt, startTime: '0' } }), /identity changed/);
  await stopAttachedBurpBuild({ phase: 'build', ownerUid: process.getuid(), profileProcess: receipt });
});
