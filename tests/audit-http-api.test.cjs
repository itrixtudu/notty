'use strict';

const assert = require('node:assert/strict');
const { EventEmitter } = require('node:events');
const test = require('node:test');

function listen(app) {
  return new Promise((resolve) => {
    const server = app.listen(0, '127.0.0.1', () => resolve(server));
  });
}

test('audit SSE writes wait for drain and stop waiting when the response closes', async () => {
  const { writeAuditSseChunk } = await import('../lib/auditHttpApi.js');
  const response = new EventEmitter();
  response.destroyed = false;
  response.writableEnded = false;
  response.write = () => false;

  let settled = false;
  const drained = writeAuditSseChunk(response, 'event').then((value) => {
    settled = true;
    return value;
  });
  await Promise.resolve();
  assert.equal(settled, false);
  response.emit('drain');
  assert.equal(await drained, true);
  assert.equal(response.listenerCount('close'), 0);
  assert.equal(response.listenerCount('error'), 0);

  const closed = writeAuditSseChunk(response, 'event');
  response.destroyed = true;
  response.emit('close');
  assert.equal(await closed, false);
  assert.equal(response.listenerCount('drain'), 0);
  assert.equal(response.listenerCount('error'), 0);
});

test('audit HTTP API is Basic-protected and binds reads to the configured client', async (t) => {
  const express = (await import('express')).default;
  const { createAuditHttpRouter } = await import('../lib/auditHttpApi.js');
  const { getHttpBasicAuthMiddleware } = await import('../lib/httpBasicAuth.js');
  const calls = [];
  const client = {
    async query(pathname, query, options) {
      calls.push({ pathname, query, options });
      if (pathname === '/v1/audit/export') {
        return {
          status: 200,
          headers: { 'content-type': 'application/x-ndjson' },
          raw: Buffer.from('{"sequence":"1"}\n'),
        };
      }
      return { status: 200, body: pathname.endsWith('/events') ? { events: [] } : { healthy: true } };
    },
  };
  const app = express();
  app.use(getHttpBasicAuthMiddleware({ enabled: true, username: 'auditor', password: 'secret' }));
  app.use('/api/audit/v1', createAuditHttpRouter({ client, pollIntervalMs: 10 }));
  const server = await listen(app);
  t.after(() => new Promise((resolve) => server.close(resolve)));
  const base = `http://127.0.0.1:${server.address().port}/api/audit/v1`;

  const denied = await fetch(`${base}/status`);
  assert.equal(denied.status, 401);

  const authorization = `Basic ${Buffer.from('auditor:secret').toString('base64')}`;
  const status = await fetch(`${base}/status`, { headers: { authorization } });
  assert.equal(status.status, 200);
  assert.deepEqual(await status.json(), { healthy: true });

  const events = await fetch(`${base}/events?limit=9999&source=notty.collab&runId=attacker`, {
    headers: { authorization },
  });
  assert.equal(events.status, 200);
  assert.deepEqual(calls.at(-1).query, { limit: 500, source: 'notty.collab' });

  const exported = await fetch(`${base}/export`, { headers: { authorization } });
  assert.equal(exported.status, 200);
  assert.equal(exported.headers.get('content-type'), 'application/x-ndjson');
  assert.equal(await exported.text(), '{"sequence":"1"}\n');
});

test('audit HTTP API accepts only the matching authenticated Guard run boundary', async (t) => {
  const express = (await import('express')).default;
  const { createAuditHttpRouter } = await import('../lib/auditHttpApi.js');
  const env = {
    NOTTY_GUARD_MTLS: 'true',
    NOSH_AUDIT_REQUIRED: 'true',
    NOSH_AUDIT_RUN_ID: 'run-guarded',
    NOSH_AUDIT_SOCKET: '/run/nosh-audit.sock',
    NOSH_AUDIT_WORKSPACE_KEY: 'a'.repeat(64),
  };
  const app = express();
  app.use((req, _res, next) => {
    const runId = req.headers['x-test-run'];
    if (runId) req.nottyAuthPrincipal = { kind: 'guard-mtls', runId };
    next();
  });
  app.use('/api/audit/v1', createAuditHttpRouter({
    env,
    client: {
      async query() {
        return { status: 200, body: { healthy: true } };
      },
    },
  }));
  const server = await listen(app);
  t.after(() => new Promise((resolve) => server.close(resolve)));
  const url = `http://127.0.0.1:${server.address().port}/api/audit/v1/status`;

  assert.equal((await fetch(url)).status, 503);
  assert.equal((await fetch(url, { headers: { 'x-test-run': 'other-run' } })).status, 503);
  const allowed = await fetch(url, { headers: { 'x-test-run': 'run-guarded' } });
  assert.equal(allowed.status, 200);
  assert.deepEqual(await allowed.json(), { healthy: true });
});
