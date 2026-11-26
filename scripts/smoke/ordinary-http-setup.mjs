// Run as root inside the dedicated local driver with a private /opt/notty
// tmpfs, a Docker socket, and checkout/scratch bound at their host paths.
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { promisify } from 'node:util';
import { setTimeout as delay } from 'node:timers/promises';
import { createGuardServer } from '../../lib/guardd/server.js';
import { GuardService } from '../../lib/guardd/service.js';

const exec = promisify(execFile);
const repo = fileURLToPath(new URL('../..', import.meta.url));
const image = process.env.NOSH_CAPTURE_SMOKE_IMAGE;
const scratch = process.env.NOSH_INSPECTION_SMOKE_DIRECTORY;
if (!image || !scratch || process.getuid() !== 0 || !await fs.stat('/.dockerenv').catch(() => null)) {
  throw new Error('Provide a disposable root test container, shared scratch directory and local workload image');
}
const root = await fs.mkdtemp(path.join(scratch, 'cli-'));
const workspace = path.join(root, path.basename(root) + '-workload');
const socket = path.join(root, 'management.sock');
const environment = { ...process.env, NOSH_GUARD_SOCKET: socket, XDG_STATE_HOME: path.join(root, 'user') };
const guard = '/opt/notty/bin/nosh-guard';
const docker = async (...args) => (await exec('docker', args, { timeout: 30_000 })).stdout.trim();
const service = new GuardService({ stateDir: path.join(root, 'guard'), auditSocketDir: path.join(root, 'a') });
let injectedFailure = false;
const startRecorder = service.httpCaptureManager.start;
service.httpCaptureManager.start = options => {
  if (injectedFailure) throw new Error('smoke fixture collector outage');
  return startRecorder(options);
};
const config = phase => ({
  mode: 'unmanaged', image: { source: 'existing', reference: phase === 'build' ? '' : image,
    dockerfile: '', context: '.', target: '', features: [] }, command: [], policyInputs: [],
});
const document = { kind: 'NoshSetupProject', schemaVersion: 1, revision: 1,
  workloads: Object.fromEntries(['dev', 'build', 'run'].map(phase => [phase, config(phase)])) };
const save = () => fs.writeFile(path.join(workspace, '.nosh/setup.json'), JSON.stringify(document), { mode: 0o600 });
const cli = async (...args) => {
  try {
    const result = await exec('bash', [path.join(repo, 'scripts/nosh.sh'), 'setup', ...args, '--workdir', workspace],
      { env: environment, cwd: workspace, timeout: 90_000 });
    return { ...result, code: 0 };
  } catch (error) {
    if (!Number.isInteger(error.code)) throw error;
    return error;
  }
};
const json = result => JSON.parse(result.stdout.trim());
const check = (result, expected) => assert.equal(result.code, expected, result.stderr + result.stdout);
let server;
let ready;
try {
  await docker('image', 'inspect', '--format', '{{.Id}}', image);
  await fs.mkdir(path.join(workspace, '.nosh'), { recursive: true, mode: 0o700 });
  await fs.mkdir(path.dirname(guard), { recursive: true, mode: 0o755 });
  // Disposable root-owned management launcher exercising the normal Guard CLI.
  await fs.writeFile(guard, '#!/usr/bin/env node\nimport(' + JSON.stringify(pathToFileURL(path.join(repo, 'bin/nosh-guard')).href) + ');\n',
    { flag: 'wx', mode: 0o755 });
  ({ server } = await createGuardServer({ service, stateDir: service.store.root, watchdogIntervalMs: 0 }));
  await new Promise((resolve, reject) => server.once('error', reject).listen(socket, resolve));
  await fs.chmod(socket, 0o600);
  document.workloads.run.command = ['node', '-e', `console.log(JSON.stringify({
    audit: Boolean(process.env.NOSH_AUDIT_RUN_ID), proxy: Boolean(process.env.NOSH_HTTP_CAPTURE_CA_FILE || process.env.NODE_EXTRA_CA_CERTS)
  }));process.exitCode=17`];
  await save();
  let result = await cli('start', 'run');
  check(result, 17);
  assert.deepEqual(json(result), { audit: false, proxy: false });
  assert.equal((await service.store.listRuns()).length, 0);

  result = await cli('start', 'run', '--http-inspection', 'mitmproxy', '--inspection-failure-mode', 'required');
  check(result, 17);
  assert.deepEqual(json(result), { audit: true, proxy: true });
  await service.ordinaryInspection.tick();
  console.log('RUN starts with and without inspection; both preserve workload exit 17');

  injectedFailure = true;
  result = await cli('start', 'run', '--http-inspection', 'mitmproxy', '--inspection-failure-mode', 'best-effort');
  check(result, 17);
  assert.deepEqual(json(result), { audit: true, proxy: false });
  assert.match(result.stderr, /Guard recorded the gap/);
  result = await cli('start', 'run', '--http-inspection', 'mitmproxy', '--inspection-failure-mode', 'required');
  assert.notEqual(result.code, 17);
  assert.notEqual(result.code, 0);
  assert.ok(!result.stdout.includes('"audit"'));
  await service.ordinaryInspection.tick();
  console.log('Injected recorder startup failure allows best-effort RUN and withholds required RUN');

  injectedFailure = false;
  document.workloads.dev.runtimeHttpInspection = { provider: 'mitmproxy', failureMode: 'required' };
  document.workloads.dev.command = ['/bin/sh', '-c',
    'if mkdir /tmp/nosh-setup-cli-keeper; then echo "$NOSH_AUDIT_RUN_ID"; for i in $(seq 1 150); do test ! -e /tmp/nosh-setup-cli-keeper/release || exit 0; sleep .2; done; exit 11; else echo "$NOSH_AUDIT_RUN_ID"; touch /tmp/nosh-setup-cli-keeper/release; fi'];
  await save();
  ready = cli('start', 'dev');
  let live;
  for (let attempt = 0; attempt < 150; attempt++) {
    live = await docker('ps', '--no-trunc', '--format', '{{.ID}}', '--filter', 'label=io.notty.setup.workspace=' + workspace);
    if (live && await docker('exec', live, 'test', '-d', '/tmp/nosh-setup-cli-keeper').then(() => true, () => false)) break;
    if (await Promise.race([ready.then(() => true), delay(200, false)])) {
      throw new Error('DEV session exited before attach: ' + (await ready).stderr);
    }
  }
  assert.match(live, /^[a-f0-9]{64}$/);
  const before = (await service.store.listRuns()).length;
  const attached = await cli('start', 'dev', '--attach-only');
  check(attached, 0);
  const owner = await ready;
  check(owner, 0);
  const id = attached.stdout.match(/inspection-[0-9a-f-]{36}/)?.[0];
  assert.ok(id && owner.stdout.includes(id), 'both terminal sessions must see the same run-bound audit ID');
  assert.equal((await service.store.listRuns()).length, before);
  await service.ordinaryInspection.tick();
  console.log('DEV creator and second terminal share one inspected workload and capture');
} finally {
  const pending = await docker('ps', '-aq', '--no-trunc', '--filter', 'label=io.notty.setup.workspace=' + workspace);
  for (const id of pending.split(/\s+/).filter(Boolean)) await docker('rm', '--force', id);
  if (ready) await ready.catch(() => {});
  if (server) {
    for (const run of await service.store.listRuns()) {
      if (run.ordinaryInspection) await service.inspectionAction('stop', { captureId: run.runId, ownerUid: process.getuid() });
    }
    await new Promise(resolve => server.close(resolve));
  }
  await fs.rm(root, { recursive: true, force: true });
}
