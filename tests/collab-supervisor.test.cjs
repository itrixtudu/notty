'use strict';

const assert = require('node:assert/strict');
const path = require('node:path');
const test = require('node:test');
const appRoot = path.resolve(__dirname, '..');
const credential = { token: 'a'.repeat(43), url: 'http://127.0.0.1:1337/mcp' };
const bootstrap = { apiVersion: 'v1', daemon: { marker: 'notty-collab-daemon', version: 1, pid: 42 }, workspaceRoot: appRoot };
const response = (value, status = 200) => ({ ok: status < 400, status, json: async () => value });

test('supervisor requires service credentials and authenticates probes and forwarded requests', async () => {
  const { CollabSupervisor } = await import('../lib/collabSupervisor.js');
  assert.throws(() => new CollabSupervisor({ appRoot }), /credential/);
  const calls = [];
  const supervisor = new CollabSupervisor({ appRoot, credential, fetchImpl: async (url, options) => {
    calls.push({ url: String(url), options });
    return response(String(url).endsWith('/bootstrap') ? bootstrap : { config: true });
  } });
  const value = await supervisor.requestJson('/admin/v1/config', { headers: { Authorization: 'attacker-value' } });
  assert.deepEqual(value, { config: true });
  assert.equal(calls.length, 2);
  for (const call of calls) assert.equal(call.options.headers.authorization, `Bearer ${credential.token}`);
  assert.equal(supervisor.getState().owned, false);
  assert.equal(supervisor.getState().pid, 42);
  supervisor.stop();
  await assert.rejects(supervisor.ensureReady(), /stopped/);
});

test('supervisor never starts an uncredentialed fallback on refusal or authentication failure', async () => {
  const { CollabSupervisor } = await import('../lib/collabSupervisor.js');
  let spawns = 0;
  const supervisor = new CollabSupervisor({ appRoot, credential, startupTimeoutMs: 1,
    spawnImpl: () => { spawns += 1; }, fetchImpl: async () => { throw new Error('ECONNREFUSED'); } });
  await assert.rejects(supervisor.ensureReady(), /unavailable/);
  assert.equal(spawns, 0);
  supervisor.stop();
  const unauthorized = new CollabSupervisor({ appRoot, credential, fetchImpl: async () => response({}, 401) });
  await assert.rejects(unauthorized.ensureReady(), error => error.code === 'COLLAB_UNAUTHORIZED');
  unauthorized.stop();
});

test('supervisor rejects another workspace or credential authority', async () => {
  const { CollabSupervisor } = await import('../lib/collabSupervisor.js');
  assert.throws(() => new CollabSupervisor({ appRoot, credential, baseUrl: 'http://127.0.0.1:1444' }), /authority/);
  const supervisor = new CollabSupervisor({ appRoot, credential,
    fetchImpl: async () => response({ ...bootstrap, workspaceRoot: '/different-project' }) });
  await assert.rejects(supervisor.ensureReady(), /workspace/);
  assert.throws(() => supervisor.resolveUrl('http://attacker.invalid/admin/v1/bootstrap'), /authority/);
  supervisor.stop();
});
