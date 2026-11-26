const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { pathToFileURL } = require('node:url');
const { spawnSync } = require('node:child_process');

function launch(t, services, { guard = false } = {}) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'nosh-services-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const moduleUrl = pathToFileURL(path.resolve(__dirname, '../scripts/nosh-services.mjs')).href;
  for (const [file, name] of [['server.js', 'notty-mcp'], ['collab.cjs', 'collab']]) {
    fs.writeFileSync(path.join(root, file), `
      const fs = require('node:fs');
      const path = require('node:path');
      const environment = {...process.env};
      if (environment.NOTTY_COLLAB_CREDENTIAL_FD) {
        const credential = JSON.parse(fs.readFileSync(Number(environment.NOTTY_COLLAB_CREDENTIAL_FD),'utf8'));
        environment.TEST_CREDENTIAL_RECEIVED = String(Boolean(credential.token && credential.principalId));
        fs.closeSync(Number(environment.NOTTY_COLLAB_CREDENTIAL_FD));
      }
      if (environment.NOTTY_GUARD_GATEWAY_TOKEN_FD) {
        const credential = JSON.parse(fs.readFileSync(4, 'utf8'));
        environment.TEST_GATEWAY_RECEIVED = String(Boolean(credential.token));
        fs.closeSync(4);
      }
      fs.writeFileSync(path.join(__dirname, '${name}.json'), JSON.stringify(environment));
      process.on('SIGTERM', () => process.exit(0));
      setTimeout(() => process.exit(9), 250);
    `);
  }
  const runner = path.join(root, 'runner.mjs');
  if (guard) {
    fs.mkdirSync(path.join(root, 'state'), { mode: 0o700 });
    fs.writeFileSync(path.join(root, 'state/gateway-bootstrap.json'),
      JSON.stringify({ token: 'g'.repeat(43) }), { mode: 0o600 });
  }
  fs.writeFileSync(runner, `
    import { runServices } from ${JSON.stringify(moduleUrl)};
    process.exitCode = await runServices(${JSON.stringify(services)}, [], {
      appRoot: ${JSON.stringify(root)}, env: {
        NOTTY_GUARD_MTLS: '${guard}', NOTTY_ISOLATED_SERVICE:'true', NOSH_PAIR_ID:'test-pair',
        NOTTY_SERVICE_STATE_DIR:${JSON.stringify(path.join(root,'state'))},
        NOTTY_WORKDIR:${JSON.stringify(root)},
        NOTTY_CLIENT_RUNTIME_DIR:${JSON.stringify(path.join(root,'client'))},
        NOTTY_BASIC_AUTH_PASSWORD:'synthetic-password-must-not-inherit',
        NOTTY_MCP_SPAWN_OTP:'synthetic-otp-must-not-inherit'
      }
    });
  `);
  const result = spawnSync(process.execPath, [runner], { encoding: 'utf8', timeout: 10000 });
  assert.ifError(result.error);
  return { root, result };
}

test('isolated services never receive or log plaintext startup passwords or OTPs', t => {
  const { root, result } = launch(t, ['collab', 'notty-mcp']);
  assert.equal(result.status, 9, result.stderr);
  for (const name of ['notty-mcp','collab']) {
    const environment = JSON.parse(fs.readFileSync(path.join(root, `${name}.json`)));
    assert.equal(environment.NOTTY_BASIC_AUTH_PASSWORD, undefined);
    assert.equal(environment.NOTTY_MCP_SPAWN_OTP, undefined);
    assert.equal(environment.NOTTY_BASIC_AUTH_VERIFIER, undefined);
  }
  const server = JSON.parse(fs.readFileSync(path.join(root, 'notty-mcp.json')));
  assert.equal(server.NOTTY_BASIC_AUTH_ENABLED, 'true');
  assert.equal(server.TEST_CREDENTIAL_RECEIVED, 'true');
  assert.equal(server.NOTTY_MCP_SPAWN_OTP_TTL_SECONDS, '3600');
  assert.doesNotMatch(result.stdout + result.stderr, /synthetic-password|synthetic-otp|Basic password|Spawn OTP/);
  const workloadCredential = JSON.parse(fs.readFileSync(path.join(root, 'client/credential.json')));
  assert.match(workloadCredential.token, /^[A-Za-z0-9_-]{43}$/);
  assert.equal(workloadCredential.socketPath, '/run/notty-collab/mcp.sock');
  assert.equal(fs.statSync(path.join(root, 'client/credential.json')).mode & 0o777, 0o600);
  assert.equal((result.stdout + result.stderr).includes(workloadCredential.token), false);
  assert.equal(fs.readFileSync(path.join(root, 'state/collab/capabilities.sqlite3'))
    .includes(Buffer.from(workloadCredential.token)), false);
  const registry = JSON.parse(fs.readFileSync(path.join(root, 'state/runtime.json')));
  assert.equal(registry.pairId, 'test-pair');
  assert.equal(registry.services.length, 2);
  assert.ok(registry.services.every(service => /^\d+$/.test(service.startTime)));
  assert.equal(fs.existsSync(path.join(root, 'client/ready.json')), false);
});

test('Guard services keep Basic disabled and do not issue local credentials', t => {
  const { root, result } = launch(t, ['notty-mcp'], { guard: true });
  assert.equal(result.status, 9, result.stderr);
  const server = JSON.parse(fs.readFileSync(path.join(root, 'notty-mcp.json')));
  assert.equal(server.NOTTY_BASIC_AUTH_ENABLED, 'false');
  assert.equal(server.NOTTY_MCP_SPAWN_OTP, undefined);
  assert.equal(server.NOTTY_GUARD_GATEWAY_TOKEN, undefined);
  assert.equal(server.TEST_GATEWAY_RECEIVED, 'true');
  assert.equal(fs.existsSync(path.join(root, 'state/gateway-bootstrap.json')), false);
  assert.equal(fs.existsSync(path.join(root, 'state/basic.json')), false);
});

test('services refuse mixed workload execution and unpaired launch', async () => {
  const { runServices } = await import('../scripts/nosh-services.mjs');
  await assert.rejects(runServices(['notty-mcp'], ['false']), /workload container/);
  await assert.rejects(runServices(['notty-mcp'], [], {
    env: { NOTTY_ISOLATED_SERVICE: '', NOSH_PAIR_ID: '' }
  }), /isolated runtime pair/);
});
