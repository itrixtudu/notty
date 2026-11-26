'use strict';

const assert = require('node:assert/strict');
const childProcess = require('node:child_process');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const { promisify } = require('node:util');
const test = require('node:test');

const execFile = promisify(childProcess.execFile);
const appRoot = path.resolve(__dirname, '..');
const { provision } = require('./helpers/collab-auth.cjs');
const net = require('node:net');

async function broker(socketPath, options = {}) {
  const events = [];
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (chunk) => chunks.push(chunk));
    req.on('end', () => {
      const event = JSON.parse(Buffer.concat(chunks).toString('utf8'));
      const messageEvent = event.eventType.startsWith('collab.message');
      if (messageEvent) events.push(event);
      if (messageEvent) options.onEvent?.(event);
      res.setHeader('content-type', 'application/json');
      if (options.reject && event.eventType === 'collab.message') {
        res.statusCode = 503;
        res.end(JSON.stringify({ error: { message: 'forced broker failure' } }));
        return;
      }
      res.statusCode = 201;
      res.end(JSON.stringify({
        accepted: true,
        durable: true,
        eventId: `event-${events.length}`,
        sequence: String(events.length),
        recordHash: `sha256:${String(events.length).padStart(64, '0')}`,
        ...(event.eventType === 'collab.message' ? options.receipt : {}),
      }));
    });
  });
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(socketPath, resolve);
  });
  return { server, events };
}

async function closeServer(server) {
  await new Promise((resolve, reject) => server.close((error) => error ? reject(error) : resolve()));
}

function collabEnv(socketPath) {
  return {
    ...process.env,
    NOSH_AUDIT_SOCKET: socketPath,
    NOSH_AUDIT_RUN_ID: 'test-run',
    NOSH_AUDIT_REQUIRED: 'true',
  };
}

async function daemonFixture(t, options = {}) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'notty-collab-audit-'));
  const workspace = path.join(root, 'workspace');
  fs.mkdirSync(workspace);
  const listener = net.createServer();
  await new Promise(resolve => listener.listen(0, '127.0.0.1', resolve));
  const baseUrl = `http://127.0.0.1:${listener.address().port}`;
  await new Promise(resolve => listener.close(resolve));
  const auth = provision(root, workspace, baseUrl, { role: 'agent', channels: ['audit-test'] });
  const projection = path.join(auth.stateDir, 'collab/channels/audit-test.jsonl');
  const socketPath = path.join(root, 'audit.sock');
  const audit = await broker(socketPath, { ...options, onEvent: () => options.onProjection?.(fs.existsSync(projection)) });
  const daemon = childProcess.spawn(process.execPath, [path.join(appRoot, 'collab.cjs'),
    'daemon', '--workdir', workspace, '--port', new URL(baseUrl).port], {
    env: { ...collabEnv(socketPath), ...auth.env }, stdio: ['ignore', 'ignore', 'pipe'],
  });
  let errors = '';
  daemon.stderr.on('data', chunk => { errors += chunk; });
  t.after(async () => {
    if (daemon.exitCode === null) {
      daemon.kill('SIGTERM');
      await new Promise(resolve => daemon.once('exit', resolve));
    }
    await closeServer(audit.server);
    auth.store.close();
    fs.rmSync(root, { recursive: true, force: true });
  });
  let ready = false;
  for (let attempt = 0; attempt < 100; attempt++) {
    if (daemon.exitCode !== null) throw new Error(errors);
    try { ready = (await auth.fetch(baseUrl)).ok; } catch {}
    if (ready) break;
    await new Promise(resolve => setTimeout(resolve, 25));
  }
  assert.ok(ready, errors);
  return {
    ...audit, projection,
    messagesDir: path.join(auth.stateDir, 'collab/agents/msgs'),
    send: () => execFile(process.execPath, [path.join(appRoot, 'collab.cjs'), 'send',
      '--channel', 'audit-test', '--body', 'durable first'], { cwd: appRoot, env: { ...process.env, ...auth.env } }),
  };
}

test('Collab records a durable message before updating its service-owned projection', async t => {
  const projectionStates = [];
  const fixture = await daemonFixture(t, { onProjection: state => projectionStates.push(state) });
  await fixture.send();
  assert.deepEqual(fixture.events.map(event => event.eventType), ['collab.message', 'collab.message.persisted']);
  assert.equal(fixture.events[0].payload.claimedAgentId, 'operator');
  assert.deepEqual(projectionStates, [false, true]);
  const record = JSON.parse(fs.readFileSync(fixture.projection, 'utf8'));
  assert.equal(record.body, 'durable first');
  assert.equal(record.credential_authenticated, true);
});

for (const [name, options, error] of [
  ['broker rejection', { reject: true }, /forced broker failure/],
  ['malformed hash', { receipt: { recordHash: 'hash-1' } }, /invalid durable receipt/],
  ['malformed sequence', { receipt: { sequence: '01' } }, /invalid durable receipt/],
  ['missing durable acknowledgement', { receipt: { durable: undefined } }, /durable acceptance receipt/],
  ['non-durable acknowledgement', { receipt: { durable: false } }, /durable acceptance receipt/],
  ['unaccepted event', { receipt: { accepted: false } }, /durable acceptance receipt/],
]) {
  test(`required Collab auditing refuses a message with ${name}`, async t => {
    const fixture = await daemonFixture(t, options);
    await assert.rejects(fixture.send(), error);
    assert.deepEqual(fixture.events.map(event => event.eventType), ['collab.message']);
    assert.equal(fs.existsSync(fixture.projection), false);
    assert.deepEqual(fs.readdirSync(fixture.messagesDir), []);
  });
}
