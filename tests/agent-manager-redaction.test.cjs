'use strict';

const assert = require('node:assert/strict');
const test = require('node:test');

test('terminal context redaction covers compound environment keys and auth headers', async () => {
  const { redactTerminalSecrets } = await import('../lib/agentManager.js');
  const redacted = redactTerminalSecrets([
    'OPENAI_API_KEY=provider-secret',
    'export KUBERNETES_AUTH_TOKEN = cluster-secret',
    'Authorization: Bearer header-secret',
    'kubectl get pods --token cluster-token',
    'ordinary output remains visible',
  ].join('\n'));

  assert.doesNotMatch(redacted, /provider-secret|cluster-secret|header-secret|cluster-token/);
  assert.match(redacted, /OPENAI_API_KEY=\[redacted\]/);
  assert.match(redacted, /KUBERNETES_AUTH_TOKEN = \[redacted\]/);
  assert.match(redacted, /Authorization: Bearer \[redacted\]/);
  assert.match(redacted, /--token \[redacted\]/);
  assert.match(redacted, /ordinary output remains visible/);
});

test('command agents resolve default and relative cwd in the workload runtime', async t => {
  const broker = require('../lib/workloadBrokerClient.cjs');
  const { resolveAgentWorkingDirectory } = await import('../lib/agentManager.js');
  const requests = [];
  t.mock.method(broker, 'enabled', () => true);
  t.mock.method(broker, 'requestSync', operation => {
    requests.push(operation);
    return { cwd: '/image/application' };
  });
  assert.equal(resolveAgentWorkingDirectory(), '/image/application');
  assert.equal(resolveAgentWorkingDirectory('packages/worker'), '/image/application/packages/worker');
  assert.equal(resolveAgentWorkingDirectory('/custom/jobs'), '/custom/jobs');
  assert.deepEqual(requests, ['health', 'health']);
  t.mock.method(broker, 'requestSync', () => ({ cwd: 'relative-invalid' }));
  assert.throws(() => resolveAgentWorkingDirectory(), /absolute working directory/);
});
