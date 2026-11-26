'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawn } = require('node:child_process');
const { once } = require('node:events');
const test = require('node:test');
const client = require('../lib/workloadBrokerClient.cjs');

async function fixture(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'nosh-broker-'));
  const socket = path.join(root, 'broker.sock');
  const modulePath = require.resolve('../lib/workloadBroker.cjs');
  const child = spawn(process.execPath, ['-e', `
    const { createWorkloadBroker } = require(process.argv[1]);
    createWorkloadBroker({socketPath: process.argv[2]}).then(broker => {
      process.stdout.write('ready\\n');
      process.on('SIGTERM', () => broker.close().then(() => process.exit(0)));
    }).catch(error => { console.error(error); process.exit(1); });
  `, modulePath, socket], { stdio: ['ignore', 'pipe', 'pipe'], env: {
    ...process.env, NOTTY_BASIC_AUTH_PASSWORD: 'synthetic-service-secret',
    NOTTY_COLLAB_CREDENTIAL_FD: '999',
    HOME: path.join(root, 'workload-home'), OPENAI_API_KEY: 'synthetic-workload-provider',
  } });
  let stderr = '';
  child.stderr.on('data', value => { stderr += value; });
  const oldSocket = process.env.NOTTY_WORKLOAD_BROKER_SOCKET;
  t.after(async () => {
    if (oldSocket === undefined) delete process.env.NOTTY_WORKLOAD_BROKER_SOCKET;
    else process.env.NOTTY_WORKLOAD_BROKER_SOCKET = oldSocket;
    if (child.exitCode === null) {
      const exited = once(child, 'exit');
      child.kill('SIGTERM');
      await exited;
    }
    fs.rmSync(root, { recursive: true, force: true });
  });
  await Promise.race([
    once(child.stdout, 'data'),
    once(child, 'exit').then(() => { throw new Error('broker failed: ' + stderr); }),
    new Promise((_, reject) => { const timer = setTimeout(() => reject(new Error('broker startup timeout')), 5000); timer.unref(); }),
  ]);
  process.env.NOTTY_WORKLOAD_BROKER_SOCKET = socket;
  return { root, socket };
}

test('broker executes in the workload and strips inherited service authority', async t => {
  const { root } = await fixture(t);
  assert.equal(client.requestSync('health').protocol, 1);
  const result = client.spawnSync(process.execPath, ['-e',
    'console.log(JSON.stringify({basic:process.env.NOTTY_BASIC_AUTH_PASSWORD,fd:process.env.NOTTY_COLLAB_CREDENTIAL_FD,value:process.env.EXPLICIT_WORKLOAD_VALUE,cwd:process.cwd(),home:process.env.HOME,provider:process.env.OPENAI_API_KEY}))'],
  { cwd: root, env: { HOME: '/service-home', PATH: '/service-bin', NOTTY_BASIC_AUTH_PASSWORD: 'cannot-reintroduce', EXPLICIT_WORKLOAD_VALUE: 'ok' }, encoding: 'utf8' });
  assert.equal(result.status, 0, String(result.stderr));
  assert.deepEqual(JSON.parse(result.stdout), { value: 'ok', cwd: root, home: path.join(root, 'workload-home'), provider: 'synthetic-workload-provider' });
  assert.throws(() => client.requestSync('service.exec', {}), /unsupported broker operation/);
  const missing = client.spawnSync('/missing-workload-program', [], { encoding: 'utf8' });
  assert.equal(missing.error.code, 'ENOENT');
});

test('broker streams process input and output with lifecycle events', async t => {
  await fixture(t);
  const child = client.spawn(process.execPath, ['-e',
    'process.stdin.on("data", data => {process.stdout.write(data);process.stderr.write("diagnostic");process.exit(7)})']);
  let output = '', diagnostics = '';
  child.stdout.on('data', data => { output += data; });
  child.stderr.on('data', data => { diagnostics += data; });
  const closed = once(child, 'close');
  child.stdin.write('fixture input');
  const [code] = await closed;
  assert.equal(code, 7);
  assert.equal(output, 'fixture input');
  assert.equal(diagnostics, 'diagnostic');
});

test('an early workload stdin close cannot crash the broker', async t => {
  await fixture(t);
  const child = client.spawn(process.execPath, ['-e',
    'require("node:fs").closeSync(0);process.stdout.write("ready");setInterval(()=>{},1000)']);
  child.on('error', () => {});
  child.stdin.on('error', () => {});
  const ready = once(child.stdout, 'data');
  await ready;
  const closed = new Promise(resolve => child.once('close', resolve));
  child.stdin.write('closed input');
  await closed;
  assert.equal(client.requestSync('health').ready, true);
});

test('unconsumed output stays bounded in the service client', async t => {
  await fixture(t);
  const child = client.spawn(process.execPath, ['-e',
    'setInterval(()=>process.stdout.write(Buffer.alloc(65536)),1)']);
  const error = once(child, 'error');
  const closed = new Promise(resolve => child.once('close', resolve));
  assert.equal((await error)[0].code, 'ENOBUFS');
  await closed;
  assert.ok(child.stdout.readableLength + child.stdout.writableLength < 9 * 1024 * 1024);
  assert.equal(client.requestSync('health').ready, true);
});

test('a disconnected subscriber escalates termination of a stubborn process', async t => {
  const { socket } = await fixture(t);
  const info = await client.request('spawn', { command: process.execPath, args: ['-e',
    'process.on("SIGTERM",()=>{});process.stdout.write("ready");setInterval(()=>{},1000)'] });
  const http = require('node:http');
  await new Promise((resolve, reject) => {
    const req = http.get({ socketPath: socket, path: `/events/${info.id}` }, res => {
      res.once('data', () => { req.destroy(); resolve(); });
      res.on('error', () => {});
    });
    req.on('error', reject);
  });
  const deadline = Date.now() + 4000;
  let alive = true;
  while (Date.now() < deadline) {
    try { process.kill(info.pid, 0); } catch (error) { if (error.code === 'ESRCH') { alive = false; break; } throw error; }
    await new Promise(resolve => setTimeout(resolve, 30));
  }
  assert.equal(alive, false);
  assert.equal(client.requestSync('health').ready, true);
});

test('broker PTY forwards terminal data, dimensions and exit', async t => {
  await fixture(t);
  const proc = client.spawnPty('/bin/sh', ['-c', 'read word; printf "seen:%s" "$word"'],
    { name: 'xterm', cols: 80, rows: 24 });
  let output = '';
  proc.onData(data => { output += data; });
  const exited = new Promise(resolve => proc.onExit(resolve));
  proc.resize(90, 30);
  proc.write('fixture\n');
  const result = await exited;
  assert.equal(result.exitCode, 0);
  assert.match(output, /seen:fixture/);
});

test('workload filesystem requests never run locally on missing broker', async t => {
  const { root } = await fixture(t);
  const file = path.join(root, 'fixture.json');
  client.workloadFs.writeFileSync(file, 'safe');
  assert.equal(client.workloadFs.readFileSync(file, 'utf8'), 'safe');
  assert.ok(client.workloadFs.statSync(file).isFile());
  assert.throws(() => client.workloadFs.writeFileSync(file, 'replace', { flag: 'wx' }), /exist/);
  process.env.NOTTY_WORKLOAD_BROKER_SOCKET = path.join(root, 'missing.sock');
  const blocked = client.spawnSync('/bin/sh', ['-c', 'touch "$1"', 'sh', path.join(root, 'must-not-exist')]);
  assert.ok(blocked.error);
  assert.equal(fs.existsSync(path.join(root, 'must-not-exist')), false);
});
