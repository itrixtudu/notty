'use strict';

const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const test = require('node:test');
const { pathToFileURL } = require('node:url');

const root = path.resolve(__dirname, '..');
const load = () => import(pathToFileURL(path.join(root, 'lib/guardd/network-inputs.js')).href);
const hash = (value) => `sha256:${crypto.createHash('sha256').update(value).digest('hex')}`;

function temp(t) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'nosh-network-input-'));
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
  return directory;
}

function ref(record) {
  const { type, name, revision, digest } = record;
  return { type, name, revision, digest };
}

function record(canonical, overrides = {}) {
  const content = {
    kind: 'NoshPolicyInput', schemaVersion: 1, type: 'net', name: 'AGENTS-NET', revision: '1',
    rules: [{ destination: 'api.example.test', protocol: 'tcp', ports: [443],
      action: 'allow', direction: 'egress', topology: 'external' }],
    includes: [], provenance: [{ kind: 'agent-runtime', imageDigest: `sha256:${'a'.repeat(64)}` }],
    ...overrides,
  };
  return { ...content, digest: hash(canonical(content)) };
}

function payload(records, roots = records.map(ref)) {
  return { kind: 'NoshNetworkReviewInput', schemaVersion: 1, inputs: roots,
    library: { kind: 'NoshPolicyLibraryExport', schemaVersion: 1, authority: 'review-only', inputs: records } };
}

function save(directory, canonical, value) {
  const file = path.join(directory, 'input.json');
  const bytes = Buffer.from(`${canonical(value)}\n`);
  fs.writeFileSync(file, bytes, { mode: 0o600 });
  return `${file}@${hash(bytes)}`;
}

test('pinned library rules compose with observations and preserve provenance without authority', async (t) => {
  const lib = await load();
  const base = record(lib.canonicalNetworkInput);
  const child = record(lib.canonicalNetworkInput, { name: 'GHOSTTY-DEV-NET', includes: [ref(base)] });
  const selection = save(temp(t), lib.canonicalNetworkInput, payload([base, child], [ref(child)]));
  const input = await lib.readNetworkInput(selection, { uid: process.getuid() });
  assert.deepEqual(input.inputs, [ref(child)]);
  const rules = lib.composeNetworkInput([{ destination: 'api.example.test', protocol: 'tcp', ports: [443],
    observations: [{ source: 'nosh-egress', count: 2 }] }], input);
  assert.equal(rules.length, 1);
  assert.equal(rules[0].observations.length, 3);
  const imported = rules[0].observations.filter((item) => item.source === 'nosh-policy-library');
  assert.equal(imported.length, 2);
  assert.ok(imported.every((item) => item.authority === 'review-only' && item.topologyVerified === false));
  assert.deepEqual(lib.composeNetworkInput([], null), []);
  assert.equal(await lib.readNetworkInput(null), null);
});

test('Python snapshots and Unicode record hashes verify in Guard', async (t) => {
  const lib = await load();
  const directory = temp(t);
  const script = [
    'import sys',
    'sys.path.insert(0, sys.argv[1])',
    'from nosh.setup import policy_library as lib',
    "record={'type':'net','name':'é🚀-NET','revision':'1','rules':[{'destination':'api.example.test','protocol':'tcp','ports':[443]}],'includes':[],'provenance':[{'kind':'agent-runtime','agentVersions':{'10':'a','2':'b','\\ue000':'v1','\\U0001f680':'v2'}}]}",
    'ref=lib.put(record,sys.argv[2])',
    'print(lib.snapshot([ref],sys.argv[2]))',
  ].join('\n');
  const result = spawnSync('python3', ['-B', '-c', script, path.join(root, 'lib'), path.join(directory, 'library')], { encoding: 'utf8' });
  assert.equal(result.status, 0, result.stderr);
  const input = await lib.readNetworkInput(result.stdout.trim(), { uid: process.getuid() });
  assert.equal(input.inputs[0].name, 'é🚀-NET');
  assert.equal(input.rules[0].destination, 'api.example.test');
});

test('snapshot hash, record hash, missing include, and unselected inputs fail closed', async (t) => {
  const lib = await load();
  const directory = temp(t);
  const base = record(lib.canonicalNetworkInput);
  const selection = save(directory, lib.canonicalNetworkInput, payload([base]));
  await assert.rejects(lib.readNetworkInput(selection.replace(/.$/, selection.endsWith('0') ? '1' : '0')), /snapshot digest/);
  const tampered = structuredClone(base);
  tampered.rules[0].ports = [80];
  await assert.rejects(lib.readNetworkInput(save(directory, lib.canonicalNetworkInput, payload([tampered]))), /content digest/);
  const child = record(lib.canonicalNetworkInput, { name: 'child', includes: [ref(base)] });
  await assert.rejects(lib.readNetworkInput(save(directory, lib.canonicalNetworkInput, payload([child]))), /missing an exact/);
  await assert.rejects(lib.readNetworkInput(save(directory, lib.canonicalNetworkInput, payload([base, child], [ref(base)]))), /unselected/);
});

test('deny, ingress, unsupported metadata, and arbitrary credentials are rejected', async (t) => {
  const lib = await load();
  const directory = temp(t);
  const base = record(lib.canonicalNetworkInput);
  for (const modification of [{ action: 'deny' }, { direction: 'ingress' }, { topology: 'any' }, { token: 'secret' }]) {
    const input = record(lib.canonicalNetworkInput, { rules: [{ ...base.rules[0], ...modification }] });
    await assert.rejects(lib.readNetworkInput(save(directory, lib.canonicalNetworkInput, payload([input]))), /unsupported|invalid/);
  }
  const secret = record(lib.canonicalNetworkInput, { provenance: [{ kind: 'manual', credentials: 'secret' }] });
  await assert.rejects(lib.readNetworkInput(save(directory, lib.canonicalNetworkInput, payload([secret]))), /provenance/);
});

test('unsafe file ownership, permissions, symlinks, and noncanonical bytes are rejected', async (t) => {
  const lib = await load();
  const directory = temp(t);
  const base = record(lib.canonicalNetworkInput);
  const selection = save(directory, lib.canonicalNetworkInput, payload([base]));
  const [file, digest] = selection.split('@');
  await assert.rejects(lib.readNetworkInput(selection, { uid: process.getuid() + 1 }), /owned by/);
  fs.chmodSync(file, 0o644);
  await assert.rejects(lib.readNetworkInput(selection), /0600/);
  fs.chmodSync(file, 0o600);
  const symlink = path.join(directory, 'link.json');
  fs.symlinkSync(file, symlink);
  await assert.rejects(lib.readNetworkInput(`${symlink}@${digest}`), /symlinks/);
  const linkDirectory = path.join(directory, 'linked');
  fs.symlinkSync(directory, linkDirectory);
  await assert.rejects(lib.readNetworkInput(`${path.join(linkDirectory, 'input.json')}@${digest}`), /symlinks/);
  const pretty = Buffer.from(JSON.stringify(payload([base]), null, 2));
  fs.writeFileSync(file, pretty);
  await assert.rejects(lib.readNetworkInput(`${file}@${hash(pretty)}`), /canonical JSON/);
});
