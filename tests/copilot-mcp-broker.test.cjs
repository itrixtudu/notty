const assert = require('node:assert/strict');
const test = require('node:test');

async function createClient(url, token) {
  const [clientModule, transportModule] = await Promise.all([
    import('@modelcontextprotocol/sdk/client/index.js'),
    import('@modelcontextprotocol/sdk/client/streamableHttp.js')
  ]);
  const client = new clientModule.Client({
    name: 'notty-copilot-broker-test',
    version: '1.0.0'
  });
  const transport = new transportModule.StreamableHTTPClientTransport(new URL(url), {
    requestInit: {
      headers: { Authorization: `Bearer ${token}` }
    }
  });
  await client.connect(transport);
  return { client, transport };
}

test('copilot MCP broker isolates binding roles and command authority', async (t) => {
  const { startCopilotMcpBroker } = await import('../lib/copilotMcpBroker.js');
  const tokens = {
    visible: 'visible-secret-token',
    analyzer: 'analyzer-secret-token'
  };
  const calls = [];
  const binding = {
    id: 'binding-one',
    sourceTerminalUuid: 'source-one',
    leases: {
      visible: { id: 'visible-lease', status: 'active' },
      analyzer: { id: 'analyzer-lease', status: 'active' }
    }
  };
  const operations = {
    get(id) {
      if (id !== binding.id) {
        const error = new Error('not found');
        error.statusCode = 404;
        throw error;
      }
      return structuredClone(binding);
    },
    authorizeBroker(id, { role, token }) {
      this.get(id);
      if (tokens[role] !== token) {
        const error = new Error('invalid broker token');
        error.statusCode = 403;
        throw error;
      }
    },
    getEventSnapshot({ bindingId, limit }) {
      calls.push({ operation: 'events', bindingId, limit });
      return [{ type: 'terminal.command', bindingId }];
    },
    postFeedback(id, input) {
      calls.push({ operation: 'feedback', id, input });
      return { feedback: input };
    },
    async submitCommand(id, input) {
      calls.push({ operation: 'command', id, input });
      return { proposal: { command: input.command, status: 'pending' } };
    }
  };

  const broker = await startCopilotMcpBroker({ operations });
  t.after(async () => broker.close());

  await assert.rejects(
    createClient(broker.urlFor(binding.id, 'visible', 'codex'), 'wrong-token'),
    /403|invalid broker token/i
  );
  await assert.rejects(
    createClient(broker.urlFor(binding.id, 'analyzer', 'ollama'), tokens.visible),
    /403|invalid broker token/i
  );

  const visible = await createClient(
    broker.urlFor(binding.id, 'visible', 'codex'),
    tokens.visible
  );
  t.after(async () => visible.client.close());
  const visibleTools = await visible.client.listTools();
  assert.ok(visibleTools.tools.some((tool) => tool.name === 'submit_command'));
  const commandResult = await visible.client.callTool({
    name: 'submit_command',
    arguments: { command: 'kubectl get pods' }
  });
  assert.equal(commandResult.isError, undefined);
  assert.deepEqual(calls.at(-1), {
    operation: 'command',
    id: binding.id,
    input: {
      command: 'kubectl get pods',
      sourceTerminalUuid: 'source-one',
      source: 'agent-mcp'
    }
  });

  const analyzer = await createClient(
    broker.urlFor(binding.id, 'analyzer', 'ollama'),
    tokens.analyzer
  );
  t.after(async () => analyzer.client.close());
  const analyzerTools = await analyzer.client.listTools();
  assert.equal(analyzerTools.tools.some((tool) => tool.name === 'submit_command'), false);
  const feedbackResult = await analyzer.client.callTool({
    name: 'post_feedback',
    arguments: { body: 'The current kubectl context may be wrong.', kind: 'tip' }
  });
  assert.equal(feedbackResult.isError, undefined);
  assert.deepEqual(calls.at(-1), {
    operation: 'feedback',
    id: binding.id,
    input: {
      body: 'The current kubectl context may be wrong.',
      kind: 'tip',
      source: 'analyzer'
    }
  });

  const agyUrl = broker.urlFor(binding.id, 'visible', 'agy', tokens.visible);
  assert.match(agyUrl, /\/visible\/sse\?access_token=/);
  assert.equal(broker.sessionCount, 2);
  const replacement = await createClient(broker.urlFor(binding.id, 'visible', 'codex'), tokens.visible);
  t.after(() => replacement.client.close());
  assert.equal(broker.sessionCount, 2, 'reconnect replaces the prior role transport');
  await assert.rejects(visible.client.listTools(), /400|no longer active/);
  const crossed = await fetch(broker.urlFor(binding.id, 'analyzer', 'ollama'), {
    method: 'POST', headers: { Authorization: `Bearer ${tokens.analyzer}`, 'Content-Type': 'application/json',
      Accept: 'application/json, text/event-stream', 'Mcp-Session-Id': replacement.transport.sessionId },
    body: JSON.stringify({ jsonrpc: '2.0', id: 5, method: 'tools/list', params: {} }),
  });
  assert.equal(crossed.status, 403);
  const stream = await fetch(broker.urlFor(binding.id, 'visible', 'agy'), {
    headers: { Authorization: `Bearer ${tokens.visible}` },
  });
  const reader = stream.body.getReader();
  await reader.read();
  tokens.visible = 'revoked';
  const ended = await Promise.race([reader.read(), new Promise(resolve => setTimeout(() => resolve({ done: false }), 2500))]);
  assert.equal(ended.done, true, 'revocation closes existing SSE transports');
  assert.equal(broker.sessionCount, 1);
});

test('copilot Unix socket bridge authenticates without a TCP listener and rejects revoked access', async t => {
  const fs = require('node:fs');
  const os = require('node:os');
  const path = require('node:path');
  const { randomBytes } = require('node:crypto');
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'copilot-bridge-'));
  const token = randomBytes(32).toString('base64url');
  let revoked = false;
  const { startCopilotMcpBroker } = await import('../lib/copilotMcpBroker.js');
  const broker = await startCopilotMcpBroker({ socketPath: path.join(root, 'mcp.sock'), operations: {
    get: () => ({ sourceTerminalUuid: 'synthetic-terminal', leases: { visible: { status: 'active' } } }),
    authorizeBroker(id, input) {
      if (input.token !== token || revoked) throw Object.assign(new Error('unauthorized'), { statusCode: 403 });
    },
    getEventSnapshot: () => [{ type: 'synthetic-event' }],
  } });
  const credentialFile = path.join(root, 'client.json');
  fs.writeFileSync(credentialFile, JSON.stringify({ token, socketPath: broker.socketPath,
    url: broker.urlFor('fixture', 'visible', 'codex') }), { mode: 0o600 });
  const { Client } = await import('@modelcontextprotocol/sdk/client/index.js');
  const { StdioClientTransport } = await import('@modelcontextprotocol/sdk/client/stdio.js');
  const client = new Client({ name: 'fixture', version: '1' });
  const transport = new StdioClientTransport({ command: process.execPath,
    args: [path.resolve(__dirname, '../scripts/mcp-credential-bridge.mjs'), '--credential-file', credentialFile],
    stderr: 'pipe' });
  t.after(async () => { await client.close(); await broker.close(); fs.rmSync(root, { recursive: true, force: true }); });
  assert.equal(broker.port, 0);
  await client.connect(transport);
  assert.ok((await client.listTools()).tools.some(tool => tool.name === 'read_copilot_events'));
  const response = await client.callTool({ name: 'read_copilot_events', arguments: {} });
  assert.equal(JSON.parse(response.content[0].text).events[0].type, 'synthetic-event');
  const { createCredentialFetch } = require('../lib/collab/credentials.cjs');
  const fetch = createCredentialFetch(JSON.parse(fs.readFileSync(credentialFile)));
  assert.equal((await fetch(broker.urlFor('fixture', 'visible', 'codex'),
    { headers: { Host: 'attacker.invalid' } })).status, 403);
  revoked = true;
  await assert.rejects(client.listTools(), /403|unauthorized/);
});
