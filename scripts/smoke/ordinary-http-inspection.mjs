// Run in the local HTTP smoke driver with its Docker socket and the checkout
// and scratch directory mounted at identical paths on the host and container.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs/promises';
import path from 'node:path';
import { GuardService } from '../../lib/guardd/service.js';

const directory = process.env.NOSH_INSPECTION_SMOKE_DIRECTORY;
const image = process.env.NOSH_CAPTURE_SMOKE_IMAGE;
if (!directory || !image || !await fs.stat('/.dockerenv').catch(() => null)) {
  throw new Error('Provide NOSH_CAPTURE_SMOKE_IMAGE and a short shared NOSH_INSPECTION_SMOKE_DIRECTORY in the test container');
}
const docker = (...args) => execFileSync('docker', args, { encoding: 'utf8', timeout: 30000 }).trim();
docker('image', 'inspect', '--format', '{{.Id}}', image);
const root = await fs.mkdtemp(path.join(directory, 's-'));
const workspace = path.join(root, 'workspace');
await fs.mkdir(workspace);
const service = new GuardService({ stateDir: path.join(root, 'guard'), auditSocketDir: path.join(root, 'a') });
const ids = new Set();
const captures = [];
try {
  await service.initialize();
  for (const [phase, failureMode] of [['dev', 'best-effort'], ['run', 'required']]) {
    const ownerUid = process.getuid();
    const receipt = await service.inspectionAction('prepare', { workdir: workspace, phase, image, ownerUid,
      provider: 'mitmproxy', failureMode, scanRules: [{ id: 'smoke', keyword: 'ordinary-response' }] });
    const capture = { ownerUid, captureId: receipt.captureId };
    captures.push(capture);
    assert.ok(receipt.networkName, 'collector must be ready at admission: ' + JSON.stringify(receipt.gaps));
    const args = ['create', '--pull=never'];
    if (phase === 'dev') args.push('--mount', 'type=bind,src=' + workspace + ',dst=' + workspace);
    for (const mount of receipt.mounts) args.push('--mount', 'type=bind,src=' + mount.source + ',dst=' + mount.target + ',readonly');
    for (const [key, value] of Object.entries(receipt.environment)) args.push('--env', key + '=' + value);
    for (const [key, value] of Object.entries(receipt.labels)) args.push('--label', key + '=' + value);
    const workload = docker(...args, '--entrypoint', 'sleep', image, '300');
    ids.add(workload);
    const admission = await service.inspectionAction('bind', { ...capture, containerId: workload });
    assert.ok(!admission.recreate, (await service.store.readRun(receipt.captureId)).inspectionError);
    docker('start', workload);
    const origin = docker('run', '--detach', '--pull=never', '--network', receipt.networkName, '--network-alias',
      'inspection-origin', '--entrypoint', 'node', image, '-e',
      'require("node:http").createServer((_,r)=>{r.setHeader("Content-Type","text/plain");r.end("ordinary-response")}).listen(8181)');
    ids.add(origin);
    const url = 'http://inspection-origin:8181/check';
    await service.appendAuditEvent(receipt.captureId, { source: 'smoke.tool', eventType: 'tool.request',
      traceId: 'check-before-crash', observedAt: new Date().toISOString(), payload: { arguments: { method: 'GET', url } } });
    const request = () => docker('exec', workload, 'curl', '-fsS', '--retry', '5', '--retry-connrefused', url);
    assert.equal(request(), 'ordinary-response');
    if (failureMode === 'required') {
      docker('rm', '--force', origin);
      ids.delete(origin);
    }
    const before = await service.store.readRun(receipt.captureId);
    docker('kill', before.inspectionSession.containerId);
    await service.ordinaryInspection.tick();
    let run = await service.store.readRun(receipt.captureId);
    if (failureMode === 'best-effort') {
      assert.equal(docker('inspect', '--format', '{{.State.Running}}', workload), 'true');
      assert.equal(run.inspectionSession.proxyIpv4, before.inspectionSession.proxyIpv4);
      assert.ok(run.httpCapture.intervals.at(-1)?.endedAt);
      assert.notEqual(run.inspectionSession.containerId, before.inspectionSession.containerId);
      assert.equal(request(), 'ordinary-response');
      docker('rm', '--force', origin);
      ids.delete(origin);
      docker('stop', '--time', '1', workload);
      await service.ordinaryInspection.tick();
      run = await service.store.readRun(receipt.captureId);
      assert.equal(run.status, 'stopped');
    } else {
      assert.equal(docker('inspect', '--format', '{{.State.Running}}', workload), 'false');
      assert.equal(run.status, 'failed');
    }
    const report = await service.captureAction('reconcile', capture);
    assert.ok(report.rows.some(row => row.disposition === 'matched' && row.responseBody?.scan.matches[0]?.id === 'smoke'));
    assert.ok(report.intervals.length);
    console.log(phase.toUpperCase() + ' ' + failureMode + ' passed, including signed reconciliation after crash');
    docker('rm', '--force', workload);
    ids.delete(workload);
  }
} finally {
  for (const id of ids) docker('rm', '--force', id);
  for (const capture of captures) await service.inspectionAction('stop', capture);
  await fs.rm(root, { recursive: true, force: true });
}
