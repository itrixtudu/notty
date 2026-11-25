'use strict';

const assert = require('node:assert/strict');
const childProcess = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const { buildLaunchCommand } = require('../lib/collab/launch.cjs');

const collabPath = path.resolve(__dirname, '../collab.cjs');

test('removed standalone clients fail before creating workspace authority', t => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'collab-no-standalone-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  for (const command of ['irc', 'send', 'mcp']) {
    const result = childProcess.spawnSync(process.execPath, [collabPath, command, '--standalone', '--workdir', root], { encoding: 'utf8' });
    assert.equal(result.status, 1);
    assert.match(result.stderr, /Standalone workspace state was removed/);
    assert.deepEqual(fs.readdirSync(root), []);
  }
});

test('remote IRC requires a credential before connecting or reading history', () => {
  const env = { ...process.env };
  delete env.COLLAB_CREDENTIAL_FILE;
  const result = childProcess.spawnSync(process.execPath, [collabPath, 'irc'], { env, encoding: 'utf8', input: '/quit\n' });
  assert.equal(result.status, 1);
  assert.match(result.stderr, /credential-file/);
});

const options = { credentialFile: '/run/notty-client/agents/test.json', collabSocket: '/run/notty-collab/mcp.sock', mcpServerName: 'collab' };

test('Codex launches use the scoped stdio bridge without a bearer token argument', () => {
  const args = buildLaunchCommand({ harness: 'codex', identity: 'reviewer' }, options);
  const config = args.find(arg => arg.startsWith('mcp_servers.'));
  assert.match(config, /command="node"/);
  assert.match(config, /--credential-file/);
  assert.ok(config.includes(options.credentialFile));
  assert.ok(config.includes(options.collabSocket));
  assert.doesNotMatch(config, /http:|Bearer|token/);
});

test('Claude launches use the same scoped stdio bridge', () => {
  const args = buildLaunchCommand({ harness: 'claude', identity: 'reviewer' }, options);
  const config = JSON.parse(args[args.indexOf('--mcp-config') + 1]);
  assert.deepEqual(config.mcpServers.collab, { type: 'stdio', command: 'node', args: [
    '/app/collab.cjs', 'mcp', '--credential-file', options.credentialFile, '--socket', options.collabSocket,
  ] });
});

test('launches reject missing credentials and unsupported authenticated Agy configuration', () => {
  assert.throws(() => buildLaunchCommand({ harness: 'codex' }, {}), /scoped credential file/);
  assert.throws(() => buildLaunchCommand({ harness: 'agy' }, options), /Agy authenticated MCP configuration is unavailable/);
});
