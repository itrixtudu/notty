'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const net = require('node:net');
const { spawn } = require('node:child_process');
const test = require('node:test');
const { createCapabilityStore, validateHttpBoundary, requireChannel, requirePane } = require('../lib/collab/capabilities.cjs');
const { createCredentialFetch, readCredentialFile } = require('../lib/collab/credentials.cjs');

function fixture(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'collab-capabilities-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const workspace = path.join(root, 'workload-only-project');
  const stateDir = path.join(root, 'state');
  fs.mkdirSync(workspace);
  const store = createCapabilityStore({ stateDir: path.join(stateDir, 'collab'), workspaceRoot: workspace });
  t.after(() => store.close());
  return { root, workspace, stateDir, store };
}

test('capabilities persist only token digests, reserve identity and revoke without plaintext recovery', t => {
  const { stateDir, store, workspace } = fixture(t);
  const issued = store.issue({ label: 'reviewer', channels: ['lobby'] });
  assert.equal(store.authenticate(issued.token).id, issued.principal.id);
  assert.equal(store.authenticate(issued.token).trustDomain, 'shared-workload');
  assert.throws(() => store.issue({ label: 'reviewer' }), /active principal/);
  assert.ok(!fs.readFileSync(path.join(stateDir, 'collab/capabilities.sqlite3')).includes(issued.token));
  assert.ok(!JSON.stringify(store.list()).includes(issued.token));
  const other = createCapabilityStore({ stateDir: path.join(stateDir, 'collab'), workspaceRoot: workspace + '-other' });
  assert.throws(() => other.authenticate(issued.token), /capability/);
  other.close();
  store.revoke(issued.principal.id);
  assert.throws(() => store.authenticate(issued.token), /revoked/);
  assert.notEqual(store.issue({ label: 'reviewer' }).principal.id, issued.principal.id);
});

test('grants restrict channels and panes; expiration and session revocation remove authority', t => {
  const { store } = fixture(t);
  const issued = store.issue({ label: 'one', channels: ['review'], tmuxRead: ['one'], sessionId: 'session-1' });
  requireChannel(issued.principal, 'review');
  assert.throws(() => requireChannel(issued.principal, 'private'), /outside/);
  requirePane(issued.principal, 'one');
  assert.throws(() => requirePane(issued.principal, 'one', true), /outside/);
  assert.throws(() => requirePane(issued.principal, 'other'), /outside/);
  assert.throws(() => store.issue({ label: 'old', expiresAt: Date.now() - 1 }), /future/);
  assert.equal(store.revokeSession('session-1'), 1);
  assert.throws(() => store.authenticate(issued.token), /revoked/);
});

test('all HTTP routes require exact authority and origin, including a Unix transport', () => {
  const options = { host: '127.0.0.1', port: 1337 };
  const req = { headers: { host: '127.0.0.1:1337' }, socket: { remoteAddress: '127.0.0.1' } };
  validateHttpBoundary(req, options);
  for (const headers of [
    { host: 'attacker.example:1337' }, { host: '127.0.0.1:1444' },
    { ...req.headers, origin: 'http://attacker.example' },
    { ...req.headers, origin: 'null' }, { ...req.headers, 'sec-fetch-site': 'cross-site' },
  ]) assert.throws(() => validateHttpBoundary({ ...req, headers }, { ...options, unix: true }), /Invalid|Cross-site/);
  assert.throws(() => validateHttpBoundary({ ...req, socket: { remoteAddress: '172.17.0.2' } }, options), /loopback/);
});

test('credential files refuse redirection, insecure permissions and non-loopback destinations', t => {
  const { root, store } = fixture(t);
  const issued = store.issue({ label: 'test' });
  const file = path.join(root, 'credential.json');
  fs.writeFileSync(file, JSON.stringify({ token: issued.token }), { mode: 0o600 });
  assert.equal(readCredentialFile(file).token, issued.token);
  const link = path.join(root, 'link');
  fs.symlinkSync(file, link);
  assert.throws(() => readCredentialFile(link));
  fs.chmodSync(file, 0o644);
  assert.throws(() => readCredentialFile(file), /private/);
  assert.throws(() => createCredentialFetch({ token: issued.token, url: 'http://remote.invalid/mcp' }), /loopback/);
});

async function freePort() {
  const server = net.createServer();
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const port = server.address().port;
  await new Promise(resolve => server.close(resolve));
  return port;
}

test('real fixture daemon enforces capabilities on HTTP, SSE, Unix and stdio without model calls', { timeout: 20000 }, async t => {
  const { root, workspace, stateDir, store } = fixture(t);
  const port = await freePort();
  const base = `http://127.0.0.1:${port}`;
  const socketPath = path.join(root, 'sockets/mcp.sock');
  const one = store.issue({ label: 'one', channels: ['lobby'] });
  const two = store.issue({ label: 'two', channels: ['lobby'] });
  const credential = { token: one.token, principalId: one.principal.id, url: base + '/mcp', socketPath };
  const child = spawn(process.execPath, [path.resolve(__dirname, '../collab.cjs'), 'daemon',
    '--workdir', workspace, '--ip', '127.0.0.1', '--port', String(port)], {
    env: { PATH: process.env.PATH, HOME: root, NOTTY_SERVICE_STATE_DIR: stateDir,
      NOTTY_COLLAB_SOCKET: socketPath, NOTTY_COLLAB_UNSANDBOXED: 'false' },
    stdio: ['ignore', 'ignore', 'pipe'],
  });
  let errors = '';
  child.stderr.on('data', data => { errors += data; });
  t.after(async () => {
    if (child.exitCode === null) {
      child.kill('SIGTERM');
      await new Promise(resolve => child.once('exit', resolve));
    }
  });
  const deadline = Date.now() + 5000;
  let ready = false;
  while (Date.now() < deadline) {
    if (child.exitCode !== null) break;
    try { ready = (await fetch(base + '/')).status === 401; } catch {}
    if (ready) break;
    await new Promise(resolve => setTimeout(resolve, 25));
  }
  assert.ok(ready, errors || 'fixture daemon did not start');
  for (const route of ['/mcp', '/sse', '/messages', '/admin/v1/bootstrap', '/admin/v1/events']) {
    assert.equal((await fetch(base + route)).status, 401, route);
  }
  assert.equal((await fetch(base + '/mcp', { headers: { Authorization: `Bearer ${one.token}`, Origin: 'https://hostile.invalid' } })).status, 403);
  const authenticatedFetch = createCredentialFetch(credential);
  assert.equal((await authenticatedFetch(base + '/admin/v1/bootstrap')).status, 403);
  const { Client } = await import('@modelcontextprotocol/sdk/client/index.js');
  const { StreamableHTTPClientTransport } = await import('@modelcontextprotocol/sdk/client/streamableHttp.js');
  const client = new Client({ name: 'fixture', version: '1' });
  const transport = new StreamableHTTPClientTransport(new URL(credential.url), { fetch: authenticatedFetch });
  await client.connect(transport);
  t.after(() => client.close());
  const tools = await client.listTools();
  assert.ok(!tools.tools.some(tool => tool.name === 'set_nickname'));
  await client.callTool({ name: 'send_message', arguments: { channel: 'lobby', body: 'fixture message' } });
  const history = await client.callTool({ name: 'read_messages', arguments: { channel: 'lobby' } });
  assert.match(history.content[0].text, /one/);
  await assert.rejects(client.callTool({ name: 'send_message', arguments: { agent: 'two', body: 'spoof' } }), /fixed/);
  await assert.rejects(client.callTool({ name: 'read_messages', arguments: { channel: 'private' } }), /outside/);
  await assert.rejects(client.callTool({ name: 'tmux_read', arguments: { target: 'two' } }), /outside/);
  const wrongPrincipal = await fetch(base + '/mcp', { method: 'POST', headers: {
    Authorization: `Bearer ${two.token}`, 'Mcp-Session-Id': transport.sessionId,
    Accept: 'application/json, text/event-stream', 'Content-Type': 'application/json',
  }, body: JSON.stringify({ jsonrpc: '2.0', id: 55, method: 'tools/list', params: {} }) });
  assert.equal(wrongPrincipal.status, 403);
  const raw = fs.readFileSync(path.join(stateDir, 'collab/channels/lobby.jsonl'), 'utf8');
  const record = JSON.parse(raw.trim());
  assert.equal(record.principal_id, one.principal.id);
  assert.equal(record.trust_domain, 'shared-workload');
  assert.ok(!fs.existsSync(path.join(workspace, 'collab')));
  const previousSessionId = transport.sessionId;
  const reconnected = new Client({ name: 'reconnect-fixture', version: '1' });
  t.after(() => reconnected.close());
  await reconnected.connect(new StreamableHTTPClientTransport(new URL(credential.url), { fetch: authenticatedFetch }));
  const oldSession = await authenticatedFetch(base + '/mcp', { method: 'POST', headers: {
    'Mcp-Session-Id': previousSessionId, Accept: 'application/json, text/event-stream', 'Content-Type': 'application/json',
  }, body: JSON.stringify({ jsonrpc: '2.0', id: 99, method: 'tools/list', params: {} }) });
  assert.equal(oldSession.status, 400);
  const sse = await fetch(base + '/sse', { headers: { Authorization: `Bearer ${two.token}` } });
  assert.equal(sse.status, 200);
  const reader = sse.body.getReader();
  await reader.read();
  store.revoke(two.principal.id);
  const ended = await Promise.race([
    reader.read(),
    new Promise(resolve => setTimeout(() => resolve({ done: false }), 2500)),
  ]);
  assert.equal(ended.done, true, 'revocation closes an established SSE stream');
  store.revoke(one.principal.id);
  assert.equal((await authenticatedFetch(base + '/mcp')).status, 401);
  const three = store.issue({ label: 'three', channels: ['lobby'] });
  const file = path.join(root, 'client.json');
  fs.writeFileSync(file, JSON.stringify({ ...credential, token: three.token, principalId: three.principal.id }), { mode: 0o600 });
  const { StdioClientTransport } = await import('@modelcontextprotocol/sdk/client/stdio.js');
  const bridge = new StdioClientTransport({ command: process.execPath,
    args: [path.resolve(__dirname, '../collab.cjs'), 'mcp', '--credential-file', file],
    env: { PATH: process.env.PATH, HOME: root }, stderr: 'pipe' });
  const bridgedClient = new Client({ name: 'bridge-fixture', version: '1' });
  t.after(() => bridgedClient.close());
  await bridgedClient.connect(bridge);
  assert.ok((await bridgedClient.listTools()).tools.some(tool => tool.name === 'send_message'));
  await bridgedClient.close();
  const irc = spawn(process.execPath, [path.resolve(__dirname, '../collab.cjs'), 'irc', '--credential-file', file], {
    env: { PATH: process.env.PATH, HOME: root }, stdio: ['pipe', 'pipe', 'pipe'],
  });
  let ircOutput = '';
  let ircErrors = '';
  irc.stdout.on('data', chunk => { ircOutput += chunk; });
  irc.stderr.on('data', chunk => { ircErrors += chunk; });
  t.after(() => { if (irc.exitCode === null) irc.kill(); });
  const ircDeadline = Date.now() + 4000;
  while (!ircOutput.includes('type /help') && Date.now() < ircDeadline && irc.exitCode === null) {
    await new Promise(resolve => setTimeout(resolve, 25));
  }
  assert.match(ircOutput, /agent=three/, ircErrors);
  irc.stdin.write('scoped IRC message\n/quit\n');
  await new Promise(resolve => irc.once('exit', resolve));
  assert.equal(irc.exitCode, 0, ircErrors);
  const ircRecord = JSON.parse(fs.readFileSync(path.join(stateDir, 'collab/channels/lobby.jsonl'), 'utf8').trim().split('\n').at(-1));
  assert.equal(ircRecord.agent_id, 'three');
  assert.equal(ircRecord.body, 'scoped IRC message');
});
