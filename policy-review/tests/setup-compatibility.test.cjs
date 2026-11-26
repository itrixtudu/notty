const test = require('node:test');
const assert = require('node:assert/strict');

test('companion service host access is blocked for recipes and inherited images', async () => {
  const { environmentAvailability, companionServices, hostAccessUnavailable } = await import('../modules/setup/environment.js');
  const graph = { version: 1, nodes: [
    { id: 'base', kind: 'recipe', target: 'feature-base' },
    { id: 'service', kind: 'feature', parentId: 'base', feature: 'collab' },
  ] };
  for (const image of [{ source: 'recipe', features: ['collab'] }, { source: 'managed', nodeId: 'service' }]) {
    const workload = { mode: 'unmanaged', image, command: [] };
    assert.deepEqual(companionServices(workload, graph), ['collab']);
    assert.match(hostAccessUnavailable(workload, graph), /cannot use X11/);
    assert.equal(environmentAvailability('dev', workload, 'net', graph).run, '');
    for (const key of ['x11', 'hostIpc', 'dri']) {
      assert.match(environmentAvailability('dev', { ...workload, [key]: true }, 'net', graph).run, /Companion services/);
    }
  }
  assert.equal(hostAccessUnavailable({ image: { source: 'recipe', features: ['node'] } }), '');
});
