const test = require('node:test');
const assert = require('node:assert/strict');
const user = { uid: 1000, gid: 1000, home: '/home/fixture' };
const load = () => import('../lib/guardd/cli/guard.mjs');

test('capture listing delegates only the current owner and emits structured results', async () => {
  const { commandCapture } = await load();
  let scope;
  assert.equal(await commandCapture(['list', '--json'], { getuid: () => 1000, invokingUser: user,
    burpCaptureManager: { listManagedBurpCaptures: async input => { scope = input; return []; } } }), 0);
  assert.equal(scope.ownerUid, 1000);
  assert.equal(scope.allOwners, undefined);
});

test('root capture listing scopes ordinary inspection to its owner unless all owners are requested', async () => {
  const { commandCapture } = await load();
  let scope;
  await commandCapture(['list', '--json'], { getuid: () => 0, invokingUser: user,
    client: { listCaptures: async input => { scope = input; return { captures: [] }; } } });
  assert.deepEqual(scope, { ownerUid: user.uid, allOwners: false });
});

test('runtime capture stop delegates to Guard so an attached profile is stopped first', async () => {
  const { commandCapture } = await load();
  let stopped;
  await commandCapture(['stop', 'burp-one', '--json'], { getuid: () => 0, invokingUser: user,
    burpCaptureManager: {}, client: { stopCapture: async (id, scope) => { stopped = [id, scope.ownerUid]; return { state: 'complete' }; } } });
  assert.deepEqual(stopped, ['burp-one', 1000]);
});

test('unsafe Burp records never fall through to the archive viewer', async () => {
  const { commandCapture } = await load();
  await assert.rejects(commandCapture(['open', 'burp-one'], { getuid: () => 1000, invokingUser: user,
    burpCaptureManager: { openManagedBurpCapture: async () => { throw new Error('owner mismatch'); } } }), /owner mismatch/);
});

test('opening a finalized capture as JSON does not launch a viewer subprocess', async () => {
  const { commandCapture } = await load();
  assert.equal(await commandCapture(['open', 'burp-one', '--json'], { getuid: () => 1000, invokingUser: user,
    burpCaptureManager: { openManagedBurpCapture: async () => ({ viewer: 'mitmproxy', flowPath: '/private/flows.mitm' }) },
    spawnSyncImpl: () => { throw new Error('must not launch viewer'); } }), 0);
});
test('ordinary archive open forwards only the selected attempt ID', async () => {
  const { commandCapture } = await import('../lib/guardd/cli/guard.mjs');
  const id = 'inspection-11111111-1111-4111-a111-111111111111';
  const attempt = '22222222-2222-4222-a222-222222222222';
  const calls = [];
  const deps = { getuid: () => 0, invokingUser: { uid: 1234 }, client: {
    async openCapture(...args) { calls.push(args); return { viewer: 'mitmproxy' }; },
  } };
  await commandCapture(['open', id, '--attempt', attempt, '--json'], deps);
  assert.deepEqual(calls, [[id, { ownerUid: 1234, attemptId: attempt }]]);
  await assert.rejects(commandCapture(['open', id, '--attempt', 'invalid'], deps), /usage:/);
  await assert.rejects(commandCapture(['stop', id, '--attempt', attempt], deps), /usage:/);
});
