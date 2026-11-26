const assert = require('node:assert/strict');
const { spawn } = require('node:child_process');
const http = require('node:http');
const path = require('node:path');
const test = require('node:test');

const root = path.resolve(__dirname, '..');
const callerNames = ['call-tool.js', 'call-tool-sse-only.js'];

function run(script, args, extraEnv = {}) {
  const env = { ...process.env };
  for (const key of ['MCP_TOKEN', 'MCP_BEARER_TOKEN', 'COLLAB_MCP_URL', 'COLLAB_AGENT_ID', 'DEBUG']) delete env[key];
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [path.join(root, 'scripts', script), ...args], {
      cwd: root, env: { ...env, ...extraEnv }, stdio: ['ignore', 'pipe', 'pipe']
    });
    let stdout = '';
    let stderr = '';
    const timer = setTimeout(() => { child.kill('SIGKILL'); reject(new Error(`CLI timed out: ${script}\n${stderr}`)); }, 10000);
    child.stdout.on('data', chunk => { stdout += chunk; });
    child.stderr.on('data', chunk => { stderr += chunk; });
    child.on('error', error => { clearTimeout(timer); reject(error); });
    child.on('close', code => { clearTimeout(timer); resolve({ code, stdout, stderr }); });
  });
}

async function fixture(t, { mode = 'http', token, collab = false, registrationError = false } = {}) {
  const { Server } = await import('@modelcontextprotocol/sdk/server/index.js');
  const { StreamableHTTPServerTransport } = await import('@modelcontextprotocol/sdk/server/streamableHttp.js');
  const { SSEServerTransport } = await import('@modelcontextprotocol/sdk/server/sse.js');
  const { CallToolRequestSchema, ListToolsRequestSchema } = await import('@modelcontextprotocol/sdk/types.js');
  const calls = [];
  const requests = [];
  const transports = [];
  const catalog = ['echo', 'fail', ...(collab ? ['claim_pending', 'set_nickname'] : [])];
  async function connect(transport) {
    const server = new Server({ name: 'cli-fixture', version: '1.0.0' }, { capabilities: { tools: {} } });
    server.setRequestHandler(ListToolsRequestSchema, async () => ({
      tools: catalog.map(name => ({ name, description: `${name} tool`, inputSchema: { type: 'object' } }))
    }));
    server.setRequestHandler(CallToolRequestSchema, async request => {
      calls.push(request.params);
      return {
        isError: request.params.name === 'fail' || (registrationError && request.params.name === 'set_nickname'),
        content: [{ type: 'text', text: request.params.name === 'fail' ? 'tool failed' : JSON.stringify(request.params.arguments || {}) }]
      };
    });
    transports.push(transport);
    await server.connect(transport);
    return transport;
  }
  const eventStreams = new Map();
  const server = http.createServer(async (req, res) => {
    requests.push({ method: req.method, url: req.url, authorization: req.headers.authorization });
    if (token && req.headers.authorization !== `Bearer ${token}`) {
      res.writeHead(403).end('forbidden');
      return;
    }
    try {
      let body;
      if (req.method === 'POST') {
        const chunks = [];
        for await (const chunk of req) chunks.push(chunk);
        body = JSON.parse(Buffer.concat(chunks).toString());
      }
      if (mode === 'http') {
        const streamable = await connect(new StreamableHTTPServerTransport({ sessionIdGenerator: undefined, enableJsonResponse: true }));
        await streamable.handleRequest(req, res, body);
      } else if (req.method === 'GET' && ['/sse', '/'].includes(req.url)) {
        const transport = new SSEServerTransport('/messages', res);
        eventStreams.set(transport.sessionId, transport);
        await connect(transport);
      } else if (req.method === 'POST' && req.url.startsWith('/messages?')) {
        const sessionId = new URL(req.url, 'http://localhost').searchParams.get('sessionId');
        await eventStreams.get(sessionId).handlePostMessage(req, res, body);
      } else {
        res.writeHead(404).end('no streamable endpoint');
      }
    } catch (error) {
      if (!res.headersSent) res.writeHead(500).end(error.message);
      else res.end();
    }
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  t.after(async () => {
    await Promise.allSettled(transports.map(transport => transport.close()));
    server.closeAllConnections();
    await new Promise(resolve => server.close(resolve));
  });
  return { url: `http://127.0.0.1:${server.address().port}/${mode === 'http' ? 'mcp' : 'sse'}`, calls, requests };
}

test('MCP call and list use Streamable HTTP with connection-local bearer auth', async t => {
  const service = await fixture(t, { token: 'explicit' });
  const called = await run('call-tool.js', [service.url, 'echo', '{"value":42}', '--json', '--token', 'explicit'], {
    MCP_BEARER_TOKEN: 'wrong', MCP_TOKEN: 'also-wrong'
  });
  assert.equal(called.code, 0, called.stderr);
  assert.deepEqual(JSON.parse(JSON.parse(called.stdout).content[0].text), { value: 42 });
  const listed = await run('list-tools.js', [service.url, '--json', '--token=explicit']);
  assert.equal(listed.code, 0, listed.stderr);
  assert.deepEqual(JSON.parse(listed.stdout).map(tool => tool.name), ['echo', 'fail']);
  assert.ok(service.requests.every(request => request.authorization === 'Bearer explicit'));
  assert.ok(service.requests.every(request => request.url === '/mcp'));
});

test('MCP SSE fallback and forced SSE authenticate both GET and POST', async t => {
  for (const script of [...callerNames, 'list-tools.js']) {
    const service = await fixture(t, { mode: 'sse', token: 'primary' });
    const args = script === 'list-tools.js' ? [service.url, '--json'] : [service.url, 'echo', '{}', '--json'];
    const result = await run(script, args, { MCP_BEARER_TOKEN: 'primary', MCP_TOKEN: 'secondary' });
    assert.equal(result.code, 0, `${script}: ${result.stderr}`);
    assert.ok(service.requests.some(request => request.method === 'GET'));
    assert.ok(service.requests.some(request => request.method === 'POST' && request.url.startsWith('/messages?')));
    assert.ok(service.requests.every(request => request.authorization === 'Bearer primary'));
    assert.equal(service.requests[0].method, script === 'call-tool-sse-only.js' ? 'GET' : 'POST');
  }
});

test('MCP root SSE endpoints and MCP_TOKEN remain supported', async t => {
  const service = await fixture(t, { mode: 'sse', token: 'secondary' });
  const result = await run('call-tool-sse-only.js', [new URL('/', service.url).href, 'echo'], { MCP_TOKEN: 'secondary' });
  assert.equal(result.code, 0, result.stderr);
  assert.equal(service.requests[0].url, '/sse');
});

test('MCP callers reject query bearer tokens before making requests', async t => {
  const service = await fixture(t);
  for (const script of [...callerNames, 'list-tools.js']) {
    const result = await run(script, [`${service.url}?access_token=forbidden`, ...(script === 'list-tools.js' ? [] : ['echo'])]);
    assert.equal(result.code, 1);
    assert.match(result.stderr, /Authorization header/);
  }
  assert.equal(service.requests.length, 0);
});

test('MCP callers register Collab identity and reject missing or conflicting agents', async t => {
  for (const script of callerNames) {
    const service = await fixture(t, { mode: script === 'call-tool.js' ? 'http' : 'sse', collab: true });
    for (const args of [[], ['--agent', 'different']]) {
      const rejected = await run(script, [service.url, 'echo', '{"agent":"alice"}', ...args]);
      assert.equal(rejected.code, 1);
      assert.match(rejected.stderr, /Collab calls require|conflicts with connection identity/);
      assert.equal(service.calls.length, 0);
    }
    const result = await run(script, [service.url, 'echo', '{"agent":"alice"}', '--agent', 'alice', '--json']);
    assert.equal(result.code, 0, result.stderr);
    assert.deepEqual(service.calls.map(call => call.name), ['set_nickname', 'echo']);
    assert.deepEqual(service.calls[0].arguments, { nickname: 'alice' });
  }
});

test('MCP Collab environment identity must match endpoint and failed registration blocks calls', async t => {
  const service = await fixture(t, { collab: true });
  const env = { COLLAB_AGENT_ID: 'alice', COLLAB_MCP_URL: `${service.url}/` };
  const accepted = await run('call-tool.js', [service.url, 'echo'], env);
  assert.equal(accepted.code, 0, accepted.stderr);
  const rejected = await run('call-tool.js', [service.url, 'echo'], { ...env, COLLAB_MCP_URL: 'http://different.invalid/mcp' });
  assert.equal(rejected.code, 1);
  assert.equal(service.calls.length, 2);
  const failing = await fixture(t, { mode: 'sse', collab: true, registrationError: true });
  const failed = await run('call-tool-sse-only.js', [failing.url, 'echo', '--agent', 'alice']);
  assert.equal(failed.code, 1);
  assert.match(failed.stderr, /registration failed/);
  assert.deepEqual(failing.calls.map(call => call.name), ['set_nickname']);
});

test('MCP tool output retains JSON and text error exit behavior', async t => {
  for (const script of callerNames) {
    const service = await fixture(t, { mode: script === 'call-tool.js' ? 'http' : 'sse' });
    const text = await run(script, [service.url, 'fail']);
    assert.equal(text.code, 1);
    assert.match(text.stderr, /Tool error: tool failed/);
    const json = await run(script, [service.url, 'fail', '--json']);
    assert.equal(json.code, 0, json.stderr);
    assert.equal(JSON.parse(json.stdout).isError, true);
  }
});

test('MCP stdio wrappers preserve target argv after separator and debug stderr', async () => {
  const fixturePath = path.join(__dirname, 'fixtures/mcp-cli-stdio.mjs');
  const call = await run('call-tool-sse-only.js', [process.execPath, 'echo', '{"value":7}', '--json', '--debug', '--', fixturePath, '--json', '--token=child', '--debug']);
  assert.equal(call.code, 0, call.stderr);
  assert.deepEqual(JSON.parse(JSON.parse(call.stdout).content[0].text), {
    arguments: { value: 7 }, argv: ['--json', '--token=child', '--debug']
  });
  assert.match(call.stderr, /\[server stderr\] fixture stderr/);
  const list = await run('list-tools.js', [process.execPath, '--json', '--', fixturePath]);
  assert.equal(list.code, 0, list.stderr);
  assert.equal(JSON.parse(list.stdout)[0].name, 'echo');
  const failed = await run('call-tool-sse-only.js', ['/nonexistent/mcp-cli-fixture', 'echo']);
  assert.equal(failed.code, 1);
  assert.match(failed.stderr, /ENOENT/);
});

test('MCP connection authentication does not replace global fetch', async t => {
  const { connectMcp, closeMcp } = await import('../lib/mcp/connection.js');
  const service = await fixture(t, { token: 'local' });
  const originalFetch = globalThis.fetch;
  const connection = await connectMcp({ target: service.url, token: 'local' });
  try {
    assert.equal(globalThis.fetch, originalFetch);
    await connection.client.listTools();
  } finally {
    await closeMcp(connection);
  }
});
