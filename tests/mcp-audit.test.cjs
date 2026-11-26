'use strict';

const assert = require('node:assert/strict');
const test = require('node:test');

test('MCP audit wrapper pairs request and result with one stable call ID', async () => {
  const { createAuditedCallTool } = await import('../lib/mcpToolset.js');
  const events = [];
  const callTool = createAuditedCallTool(
    async (name, args) => ({ content: [{ type: 'text', text: `${name}:${args.value}` }] }),
    {
      recordAuditEvent: async (event) => events.push(event),
      getLogContext: () => ({ transport: 'http', sessionId: 'session-one' }),
      source: 'test.mcp',
    },
  );

  const result = await callTool('example', { value: 'ok' });
  assert.equal(result.content[0].text, 'example:ok');
  assert.deepEqual(events.map((event) => event.eventType), ['tool.request', 'tool.result']);
  assert.equal(events[0].traceId, events[1].traceId);
  assert.equal(events[0].payload.callId, events[1].payload.callId);
  assert.equal(events[0].sessionId, 'session-one');
  assert.equal(events[1].payload.tool, 'example');
});

test('MCP audit wrapper records thrown failures and rethrows them', async () => {
  const { createAuditedCallTool } = await import('../lib/mcpToolset.js');
  const events = [];
  const callTool = createAuditedCallTool(
    async () => {
      const error = new Error('tool exploded');
      error.code = 'TOOL_EXPLODED';
      throw error;
    },
    {
      recordAuditEvent: async (event) => events.push(event),
      getLogContext: () => ({}),
    },
  );

  await assert.rejects(callTool('explode', {}), /tool exploded/);
  assert.deepEqual(events.map((event) => event.eventType), ['tool.request', 'tool.error']);
  assert.equal(events[0].traceId, events[1].traceId);
  assert.equal(events[1].payload.error.code, 'TOOL_EXPLODED');
});

test('required MCP audit blocks the tool before invocation when request capture fails', async () => {
  const { createAuditedCallTool } = await import('../lib/mcpToolset.js');
  let invoked = false;
  const callTool = createAuditedCallTool(
    async () => {
      invoked = true;
      return {};
    },
    {
      recordAuditEvent: async () => {
        throw new Error('audit unavailable');
      },
      getLogContext: () => ({}),
    },
  );

  await assert.rejects(callTool('blocked', {}), /audit unavailable/);
  assert.equal(invoked, false);
});
