'use strict';

const assert = require('node:assert/strict');
const test = require('node:test');

const {
  AuditUnavailableError,
  createAuditClient,
  redactAuditValue,
} = require('../lib/auditClient.cjs');

test('audit payload redaction removes keyed and inline credentials', () => {
  const redacted = redactAuditValue({
    authorization: 'Bearer abc123',
    nested: {
      apiKey: 'secret-value',
      command: 'curl -H "Authorization: Bearer top-secret" token=second-secret',
    },
  });

  assert.equal(redacted.authorization, '[redacted]');
  assert.equal(redacted.nested.apiKey, '[redacted]');
  assert.doesNotMatch(redacted.nested.command, /top-secret|second-secret/);
  assert.match(redacted.nested.command, /\[redacted\]/);
});

test('audit client requires configuration before a required side effect', async () => {
  const client = createAuditClient({
    env: { NOSH_AUDIT_REQUIRED: 'true' },
    warn: () => {},
  });

  await assert.rejects(
    client.emit({ source: 'test', eventType: 'test.event', payload: {} }),
    (error) => error instanceof AuditUnavailableError && error.code === 'AUDIT_UNAVAILABLE',
  );
});

test('audit client sends project-bound events and requires a durable receipt', async () => {
  const requests = [];
  const client = createAuditClient({
    env: {
      NOSH_AUDIT_SOCKET: '/run/nosh/audit.sock',
      NOSH_AUDIT_RUN_ID: 'run-123',
      NOSH_AUDIT_WORKSPACE_KEY: 'workspace-abc',
      NOSH_AUDIT_REQUIRED: 'true',
    },
    request: async (config, pathname, options) => {
      requests.push({ config, pathname, options });
      return {
        status: 201,
        body: {
          accepted: true,
          durable: true,
          eventId: 'event-one',
          sequence: '1',
          recordHash: `sha256:${'a'.repeat(64)}`,
        },
      };
    },
  });

  const receipt = await client.emit({
    source: 'notty.test',
    eventType: 'tool.request',
    traceId: 'call-one',
    payload: { password: 'do-not-store', body: 'visible' },
  });

  assert.equal(receipt.durable, true);
  assert.equal(requests.length, 1);
  assert.equal(requests[0].pathname, '/v1/audit/events');
  assert.deepEqual(requests[0].options.body, {
    runId: 'run-123',
    workspaceKey: 'workspace-abc',
    source: 'notty.test',
    eventType: 'tool.request',
    traceId: 'call-one',
    payloadState: 'redacted',
    payload: { password: '[redacted]', body: 'visible' },
  });
});

test('best-effort audit reports broker failure without authorizing required mode', async () => {
  const warnings = [];
  const client = createAuditClient({
    env: {
      NOSH_AUDIT_SOCKET: '/run/nosh/audit.sock',
      NOSH_AUDIT_RUN_ID: 'run-123',
    },
    request: async () => {
      throw new Error('offline');
    },
    warn: (message) => warnings.push(message),
  });

  const receipt = await client.emit({ source: 'test', eventType: 'test.event' });
  assert.equal(receipt.accepted, false);
  assert.match(receipt.error, /offline/);
  assert.equal(warnings.length, 1);
});

test('oversized redacted payloads are durably split into reconstructable chunks', async () => {
  const bodies = [];
  const client = createAuditClient({
    env: {
      NOSH_AUDIT_SOCKET: '/run/nosh/audit.sock',
      NOSH_AUDIT_RUN_ID: 'run-123',
      NOSH_AUDIT_REQUIRED: 'true',
    },
    request: async (_config, _pathname, options) => {
      bodies.push(options.body);
      return {
        status: 201,
        body: {
          accepted: true,
          durable: true,
          eventId: `event-${bodies.length}`,
          sequence: String(bodies.length),
          recordHash: `sha256:${String(bodies.length).padStart(64, '0')}`,
        },
      };
    },
  });
  const content = 'x'.repeat(700 * 1024);

  const receipt = await client.emit({
    source: 'notty.terminal',
    eventType: 'terminal.output',
    traceId: 'terminal-chunk',
    payload: { content },
  });

  assert.ok(receipt.chunks >= 2);
  assert.equal(bodies.at(-1).payload.chunked, true);
  assert.equal(bodies.at(-1).payload.committed, true);
  assert.equal(bodies.at(-1).payload.protocol, 'nosh-audit-payload-v1');
  assert.ok(bodies.slice(0, -1).every((body) => body.eventType === 'audit.payload.chunk'));
  assert.ok(bodies.slice(0, -1).every(
    (body) => body.payload.protocol === 'nosh-audit-payload-v1',
  ));
  assert.ok(bodies.every((body) => body.traceId === 'terminal-chunk'));
  const restored = Buffer.concat(
    bodies.slice(0, -1).map((body) => Buffer.from(body.payload.data, 'base64')),
  );
  assert.deepEqual(JSON.parse(restored.toString('utf8')), { content });
  assert.equal(
    bodies.at(-1).payload.payloadDigest,
    bodies[0].payload.payloadDigest,
  );
  assert.deepEqual(
    bodies.at(-1).payload.chunkRecords,
    bodies.slice(0, -1).map((_body, index) => ({
      sequence: String(index + 1),
      recordHash: `sha256:${String(index + 1).padStart(64, '0')}`,
    })),
  );
});
