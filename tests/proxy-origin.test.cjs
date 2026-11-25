'use strict';

const assert = require('node:assert/strict');
const test = require('node:test');

test('container address discovery feeds a valid local OAuth origin without launcher overrides', async (t) => {
  const os = require('node:os');
  t.mock.method(os, 'networkInterfaces', () => ({
    eth0: [{ family: 'IPv4', internal: false, address: '172.17.0.2' }],
  }));
  const { resolveServerAddress } = await import('../lib/serverAddress.js');
  const { resolvePublicOrigin } = await import('../lib/publicOrigin.js');
  const address = resolveServerAddress({});
  assert.equal(address.publicHost, '172.17.0.2');
  assert.equal(resolvePublicOrigin({ ...address, env: {} }), 'http://127.0.0.1:3000');
});

test('unset public origin defaults to loopback even when a network host is discovered', async () => {
  const { resolvePublicOrigin } = await import('../lib/publicOrigin.js');

  for (const publicHost of ['172.17.0.2', '192.168.1.10', '::', 'notty.example']) {
    assert.equal(
      resolvePublicOrigin({ env: {}, port: 1337, publicHost }),
      'http://127.0.0.1:1337'
    );
  }
  assert.equal(
    resolvePublicOrigin({ env: {}, port: 1337, publicHost: '::1' }),
    'http://[::1]:1337'
  );
  assert.equal(
    resolvePublicOrigin({ env: { NOTTY_PUBLIC_ORIGIN: 'https://notty.example' }, port: 1337 }),
    'https://notty.example'
  );
  assert.throws(
    () => resolvePublicOrigin({ env: { NOTTY_PUBLIC_ORIGIN: 'http://notty.example' } }),
    /HTTP only/
  );
});

test('public origin configuration rejects surrounding whitespace', async () => {
  const { resolvePublicOrigin } = await import('../lib/publicOrigin.js');

  assert.throws(
    () => resolvePublicOrigin({
      env: { NOTTY_PUBLIC_ORIGIN: ' https://notty.example' }
    }),
    /surrounding whitespace/
  );
  assert.throws(
    () => resolvePublicOrigin({
      env: { NOTTY_PUBLIC_ORIGIN: 'https://notty.example ' }
    }),
    /surrounding whitespace/
  );
});

test('Next proxy honors canonical HTTPS origin behind an inner HTTP listener', async (t) => {
  const saved = {
    NOTTY_INTEGRATED_SERVER: process.env.NOTTY_INTEGRATED_SERVER,
    NOTTY_PUBLIC_ORIGIN: process.env.NOTTY_PUBLIC_ORIGIN,
    NOTTY_PUBLIC_HOST: process.env.NOTTY_PUBLIC_HOST,
  };
  process.env.NOTTY_INTEGRATED_SERVER = 'true';
  process.env.NOTTY_PUBLIC_ORIGIN = 'https://notty.example';
  process.env.NOTTY_PUBLIC_HOST = 'notty.example';
  t.after(() => {
    for (const [name, value] of Object.entries(saved)) {
      if (value === undefined) delete process.env[name];
      else process.env[name] = value;
    }
  });

  const { proxy } = await import('../proxy.js');
  const response = proxy({
    method: 'POST',
    nextUrl: {
      pathname: '/api/spawn-otps',
      protocol: 'http:',
    },
    headers: new Headers({
      Host: 'notty.example',
      Origin: 'https://notty.example',
    }),
  });

  assert.notEqual(response.status, 403);
  assert.equal(
    response.headers.get('access-control-allow-origin'),
    'https://notty.example',
  );
});
