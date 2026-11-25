'use strict';

const assert = require('node:assert/strict');
const childProcess = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const imageInspectionPath = require('./helpers/nosh-image-inspection.cjs');

const appRoot = path.resolve(__dirname, '..');
const noshPath = path.join(appRoot, 'scripts/nosh.sh');

function createFixture(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'notty-nosh-durdraw-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const home = path.join(root, 'home');
  const workspace = path.join(root, 'workspace');
  fs.mkdirSync(home, { recursive: true });
  fs.mkdirSync(workspace, { recursive: true });
  return { home, workspace, path: imageInspectionPath(root) };
}

function runNosh(fixture, profiles = []) {
  const result = childProcess.spawnSync('bash', [
    noshPath,
    'start',
    '--dry-run',
    '--noauth',
    '--otp',
    'fixed-test-otp',
    '--no-start-app',
    '--workdir',
    fixture.workspace,
    ...profiles.flatMap((profile) => ['-p', profile]),
  ], {
    cwd: fixture.workspace,
    encoding: 'utf8',
    env: {
      PATH: fixture.path,
      HOME: fixture.home,
      XDG_CONFIG_HOME: path.join(fixture.home, '.config'),
    },
  });
  const output = `${result.stdout || ''}${result.stderr || ''}`;
  const dockerRun = String(result.stdout || '')
    .split(/\r?\n/)
    .find((line) => line.startsWith('docker run ')) || '';
  return { ...result, output, dockerRun };
}

function runNoshWithArgs(fixture, args = []) {
  return childProcess.spawnSync('bash', [
    noshPath,
    'start',
    '--dry-run',
    '--noauth',
    '--otp',
    'fixed-test-otp',
    '--no-start-app',
    '--workdir',
    fixture.workspace,
    ...args,
  ], {
    cwd: fixture.workspace,
    encoding: 'utf8',
    env: {
      PATH: fixture.path,
      HOME: fixture.home,
      XDG_CONFIG_HOME: path.join(fixture.home, '.config'),
    },
  });
}

test('Nosh durdraw profile enables the toolset and persists user configuration', (t) => {
  const fixture = createFixture(t);
  const result = runNosh(fixture, ['durdraw']);
  const configPath = path.join(fixture.home, '.durdraw');

  assert.equal(result.status, 0, result.output);
  assert.deepEqual(
    result.dockerRun.match(/NOTTY_NOSH_PROFILES=[^ ]+/g),
    ['NOTTY_NOSH_PROFILES=durdraw'],
  );
  assert.deepEqual(
    result.dockerRun.match(/NOTTY_MCP_TOOLSET=[^ ]+/g),
    ['NOTTY_MCP_TOOLSET=durdraw'],
  );
  assert.ok(result.dockerRun.includes(`${configPath}:/home/notty/.durdraw:rw`), result.dockerRun);
});

test('Nosh keeps the full MCP toolset when the durdraw profile is not selected', (t) => {
  const fixture = createFixture(t);
  const result = runNosh(fixture);

  assert.equal(result.status, 0, result.output);
  assert.doesNotMatch(result.dockerRun, /NOTTY_MCP_TOOLSET=/);
  assert.doesNotMatch(result.dockerRun, /NOTTY_NOSH_PROFILES=durdraw/);
});

test('Nosh MCP enforcement is opt-in and forwards a repeated allowlist', (t) => {
  const fixture = createFixture(t);
  const unfiltered = runNoshWithArgs(fixture);
  assert.equal(unfiltered.status, 0, unfiltered.stderr);
  assert.doesNotMatch(unfiltered.stdout, /NOTTY_MCP_ALLOWED_TOOLS=/);

  const filtered = runNoshWithArgs(fixture, [
    '--allow-mcp-tool', 'read_terminal',
    '--allow-mcp-tool=list_terminals',
  ]);
  assert.equal(filtered.status, 0, filtered.stderr);
  assert.match(filtered.stdout, /NOTTY_MCP_ALLOWED_TOOLS=read_terminal,list_terminals/);
  assert.match(filtered.stderr, /MCP tool filter active: read_terminal,list_terminals/);
});

test('Nosh help advertises the durdraw profile', () => {
  const result = childProcess.spawnSync('bash', [noshPath, '--help'], {
    encoding: 'utf8',
    env: { PATH: process.env.PATH, HOME: process.env.HOME },
  });

  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, /codex,durdraw,zig,arduino/);
});

test('Durdraw is an optional venv capability rather than vendored into the base', () => {
  const dockerfile = fs.readFileSync(path.join(appRoot, 'docker/Dockerfile.nosh'), 'utf8');

  assert.doesNotMatch(dockerfile, /ansi\/dd|\/opt\/durdraw/);
  const profile = fs.readFileSync(path.join(appRoot, 'docker/Dockerfile.nosh-durdraw'), 'utf8');
  assert.match(profile, /python3 -m venv \/opt\/durdraw\/venv/);
  assert.match(profile, /--require-hashes/);
  assert.match(fs.readFileSync(path.join(appRoot, 'config/nosh-durdraw-requirements.txt'), 'utf8'), /durdraw==0\.30\.1 --hash=sha256:[a-f0-9]{64}/);
  assert.match(profile, /for command in durdraw durview durfetch/);
  assert.match(profile, /USER \$\{USERNAME\}/);
});

test('Durdraw MCP launches the image command instead of a workspace-relative script', async () => {
  const { buildDurdrawCommand } = await import('../lib/mcpDurdraw.js');

  assert.deepEqual(buildDurdrawCommand({}), { command: 'durdraw' });
  assert.deepEqual(
    buildDurdrawCommand({
      filename: 'art packs/demo.ans',
      colorMode: '256',
      noMouse: true,
    }),
    {
      command: "durdraw --256color --nomouse 'art packs/demo.ans'",
    },
  );
});
