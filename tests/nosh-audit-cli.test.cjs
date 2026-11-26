'use strict';

const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const { pathToFileURL } = require('node:url');

const appRoot = path.resolve(__dirname, '..');

async function cliModule() {
  return import(pathToFileURL(path.join(appRoot, 'scripts', 'nosh-guard.mjs')).href);
}

async function auditExportFixture(options = {}) {
  const {
    AUDIT_CHECKPOINT_PAYLOAD_TYPE,
    AUDIT_SEGMENT_SEAL_PAYLOAD_TYPE,
    auditCheckpointStatement,
    auditSegmentSealStatement,
    auditCanonicalize,
    canonicalJsonLine,
    createAuditRecord,
  } = await import(pathToFileURL(path.join(appRoot, 'lib', 'audit', 'record.js')).href);
  const { sha256Digest } = await import(pathToFileURL(
    path.join(appRoot, 'lib', 'guard', 'review', 'jcs.js'),
  ).href);
  const {
    createDsseEnvelope,
    generateEd25519KeyPair,
  } = await import(pathToFileURL(
    path.join(appRoot, 'lib', 'guard', 'review', 'signing.js'),
  ).href);
  const runId = 'run-1';
  const workspaceKey = 'a'.repeat(64);
  const keys = generateEd25519KeyPair();
  let event = createAuditRecord({
    eventId: '00000000-0000-4000-8000-000000000001',
    sequence: '1',
    receivedAt: '2026-10-12T00:00:01.000Z',
    observedAt: '2026-10-12T00:00:00.000Z',
    workspace: { workspaceKey, dev: '1', ino: '2' },
    runId,
    source: 'collab',
    eventType: 'collab.message',
    sessionId: 'session-1',
    turnId: 'turn-1',
    agentId: 'agent-1',
    traceId: 'trace-1',
    producerTrust: 'host-authenticated',
    payloadState: 'redacted',
    payload: { text: 'hello' },
    previousHash: null,
  });
  if (options.legacy === true) {
    const { producerTrust: ignoredProducerTrust, recordHash: ignoredRecordHash, ...unsigned } = event;
    event = {
      ...unsigned,
      recordHash: `sha256:${crypto.createHash('sha256')
        .update('notty-audit-event-v1', 'utf8')
        .update('\0', 'utf8')
        .update(auditCanonicalize(unsigned), 'utf8')
        .digest('hex')}`,
    };
  }
  const eventLine = canonicalJsonLine(event);
  const checkpointStatement = auditCheckpointStatement({
    issuedAt: '2026-10-12T00:00:02.000Z',
    workspaceKey,
    runId,
    sequence: event.sequence,
    recordHash: event.recordHash,
    segment: '000001.events.jsonl',
    segmentBytes: Buffer.byteLength(eventLine),
  });
  const checkpoint = {
    schemaVersion: 1,
    kind: 'NoshAuditCheckpointEnvelope',
    envelope: createDsseEnvelope(
      AUDIT_CHECKPOINT_PAYLOAD_TYPE,
      checkpointStatement,
      keys.privateKeyPem,
    ),
  };
  const seal = {
    schemaVersion: 1,
    kind: 'NoshAuditSegmentSealEnvelope',
    envelope: createDsseEnvelope(
      AUDIT_SEGMENT_SEAL_PAYLOAD_TYPE,
      auditSegmentSealStatement({
        issuedAt: '2026-10-12T00:00:02.500Z',
        workspaceKey,
        runId,
        segment: '000001.events.jsonl',
        firstSequence: event.sequence,
        lastSequence: event.sequence,
        recordCount: 1,
        lastRecordHash: event.recordHash,
        segmentDigest: sha256Digest(Buffer.from(eventLine, 'utf8')),
        segmentBytes: Buffer.byteLength(eventLine),
      }),
      keys.privateKeyPem,
    ),
  };
  const manifest = {
    schemaVersion: 1,
    kind: 'NoshAuditExportManifest',
    exportedAt: '2026-10-12T00:00:03.000Z',
    runId,
    workspaceKey,
    keyId: keys.keyId,
    publicKeyPem: keys.publicKeyPem,
    eventCount: 1,
    checkpointCount: 1,
    segmentCount: 1,
    lastSequence: event.sequence,
    lastRecordHash: event.recordHash,
    payloadChunks: {
      schemaVersion: 1,
      protocol: 'nosh-audit-payload-v1',
      complete: true,
      committedGroupCount: 0,
      pendingGroupCount: 0,
      pendingChunkCount: 0,
    },
  };
  return {
    manifest,
    event,
    eventLine,
    checkpoint,
    seal,
    raw: [manifest, event, checkpoint, seal].map(canonicalJsonLine).join(''),
    verification: {
      ok: true,
      schemaVersion: 1,
      runId,
      workspaceKey,
      keyId: keys.keyId,
      eventCount: 1,
      checkpointCount: 1,
      segmentCount: 1,
      lastSequence: event.sequence,
      lastRecordHash: event.recordHash,
      payloadChunks: manifest.payloadChunks,
    },
    canonicalJsonLine,
  };
}

function runs() {
  return {
    runs: [
      { runId: 'run-old', workdir: '/workspace', updatedAt: '2026-10-11T00:00:00Z' },
      { runId: 'run-new', workdir: '/workspace', updatedAt: '2026-10-12T00:00:00Z' },
      { runId: 'other', workdir: '/other', updatedAt: '2026-10-13T00:00:00Z' },
    ],
  };
}

test('audit status selects the newest exact-workspace run', async () => {
  const { commandAudit } = await cliModule();
  const selected = [];
  const output = [];
  const status = await commandAudit(['status', '--workdir', '/workspace'], {
    geteuid: () => 0,
    realpath: async (value) => value,
    workspaceKey: async () => 'a'.repeat(64),
    write: (value) => output.push(value),
    client: {
      async listRuns() { return runs(); },
      async auditStatus(runId) {
        selected.push(runId);
        return { runId, available: true, healthy: true, eventCount: 3,
          sessionCount: 1, checkpointCount: 3, durableHeadSequence: '3' };
      },
    },
  });
  assert.equal(status, 0);
  assert.deepEqual(selected, ['run-new']);
  assert.match(output.join(''), /Ledger: healthy/);
  assert.match(output.join(''), /Durable sequence: 3/);
});

test('audit view forwards bounded filters and emits one canonical JSON object per line', async () => {
  const { commandAudit } = await cliModule();
  const output = [];
  let received;
  const status = await commandAudit([
    'view', '--run', 'run-1', '--after', '9', '--limit', '20',
    '--session', 'session-1', '--source', 'collab', '--event-type', 'collab.message',
  ], {
    geteuid: () => 0,
    write: (value) => output.push(value),
    client: {
      async auditEvents(runId, filters) {
        received = { runId, filters };
        return { runId, events: [{ z: 2, a: 1 }], nextAfter: '10', hasMore: false };
      },
    },
  });
  assert.equal(status, 0);
  assert.deepEqual(received, { runId: 'run-1', filters: {
    after: '9', limit: 20, sessionId: 'session-1', source: 'collab',
    eventType: 'collab.message',
  } });
  assert.equal(output.join(''), '{"a":1,"z":2}\n');
});

test('audit follow advances its cursor without duplicating records', async () => {
  const { commandAudit } = await cliModule();
  const cursors = [];
  const output = [];
  let waits = 0;
  await commandAudit(['follow', '--run', 'run-1', '--interval', '100'], {
    geteuid: () => 0,
    maximumPolls: 2,
    wait: async () => { waits += 1; },
    write: (value) => output.push(value),
    client: {
      async auditEvents(runId, filters) {
        cursors.push(filters.after);
        const sequence = String(cursors.length);
        return { runId, events: [{ sequence }], nextAfter: sequence, hasMore: false };
      },
    },
  });
  assert.deepEqual(cursors, ['0', '1']);
  assert.equal(waits, 2);
  assert.equal(output.length, 2);
});

test('audit follow can drain a retained ledger and stop only after it catches up', async () => {
  const { commandAudit } = await cliModule();
  const cursors = [];
  let waits = 0;
  await commandAudit(['follow', '--run', 'run-1', '--limit', '2'], {
    geteuid: () => 0,
    stopWhenCaughtUp: true,
    wait: async () => { waits += 1; },
    write: () => {},
    client: {
      async auditEvents(runId, filters) {
        cursors.push(filters.after);
        return cursors.length === 1
          ? { runId, events: [{ sequence: '1' }, { sequence: '2' }], nextAfter: '2', hasMore: true }
          : { runId, events: [{ sequence: '3' }], nextAfter: '3', hasMore: false };
      },
    },
  });
  assert.deepEqual(cursors, ['0', '2']);
  assert.equal(waits, 0);
});

test('audit export verifies before exclusively writing a private portable bundle', async (t) => {
  const { commandAudit } = await cliModule();
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'nosh-audit-cli-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const output = path.join(root, 'export');
  const fixture = await auditExportFixture();
  const { manifest, raw, verification, eventLine } = fixture;
  const printed = [];
  const lifecycle = [];
  let droppedTo;
  assert.equal(await commandAudit([
    'export', '--run', 'run-1', '--output', output,
  ], {
    geteuid: () => 0,
    invokingUser: { username: 'operator', uid: 1000, gid: 1000, home: root },
    dropPrivileges: (user) => { droppedTo = user; lifecycle.push('drop'); },
    print: (value) => printed.push(value),
    client: {
      async verifyAudit(runId, options) {
        lifecycle.push('verify');
        assert.equal(runId, 'run-1');
        assert.deepEqual(options, { full: true });
        return verification;
      },
      async exportAudit() { lifecycle.push('fetch'); return raw; },
    },
  }), 0);
  assert.deepEqual(lifecycle, ['verify', 'fetch', 'drop']);
  assert.equal(droppedTo.username, 'operator');
  assert.equal(fs.statSync(output).mode & 0o777, 0o700);
  for (const filename of [
    'bundle.jsonl', 'events.jsonl', 'manifest.json', 'checkpoints.dsse.jsonl',
  ]) {
    assert.equal(fs.statSync(path.join(output, filename)).mode & 0o777, 0o600);
  }
  assert.equal(fs.readFileSync(path.join(output, 'bundle.jsonl'), 'utf8'), raw);
  assert.equal(fs.readFileSync(path.join(output, 'events.jsonl'), 'utf8'), eventLine);
  assert.equal(JSON.parse(fs.readFileSync(path.join(output, 'manifest.json'))).runId, 'run-1');
  assert.match(fs.readFileSync(path.join(output, 'checkpoints.dsse.jsonl'), 'utf8'),
    /NoshAuditCheckpointEnvelope/);
  assert.equal(printed[0].output, output);
  assert.deepEqual(printed[0].files, {
    bundle: 'bundle.jsonl',
    events: 'events.jsonl',
    manifest: 'manifest.json',
    checkpoints: 'checkpoints.dsse.jsonl',
  });
  await assert.rejects(
    commandAudit(['export', '--run', 'run-1', '--output', output], {
      geteuid: () => 0,
      invokingUser: { username: 'operator', uid: 1000, gid: 1000, home: root },
      dropPrivileges: () => {},
      client: {
        async verifyAudit() { return verification; },
        async exportAudit() { return raw; },
      },
    }),
    (error) => error.code === 'EEXIST',
  );
});

test('audit export accepts both legacy and producer-provenance event records', async () => {
  const { validateAuditExportBundle } = await cliModule();
  for (const legacy of [true, false]) {
    const fixture = await auditExportFixture({ legacy });
    assert.doesNotThrow(() => {
      validateAuditExportBundle(fixture.raw, fixture.verification);
    });
  }
});

test('audit export rejects a broken event chain or checkpoint before creating output', async (t) => {
  const { commandAudit } = await cliModule();
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'nosh-audit-invalid-export-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const fixture = await auditExportFixture();
  const attempts = [
    {
      name: 'event',
      mutate(entries) { entries[1].payload.text = 'tampered'; },
      message: /record hash does not match/,
    },
    {
      name: 'checkpoint',
      mutate(entries) {
        const payload = entries[2].envelope.payload;
        entries[2].envelope.payload = `${payload[0] === 'A' ? 'B' : 'A'}${payload.slice(1)}`;
      },
      message: /valid trusted signature|DSSE payload/,
    },
    {
      name: 'payload-summary',
      mutate(entries) {
        entries[0].payloadChunks = {
          ...entries[0].payloadChunks,
          complete: false,
          pendingGroupCount: 1,
          pendingChunkCount: 1,
        };
      },
      message: /payload chunk summary does not match/,
    },
  ];
  for (const attempt of attempts) {
    const entries = fixture.raw.trimEnd().split('\n').map(JSON.parse);
    attempt.mutate(entries);
    const raw = entries.map(fixture.canonicalJsonLine).join('');
    const output = path.join(root, attempt.name);
    await assert.rejects(
      commandAudit(['export', '--run', 'run-1', '--output', output], {
        geteuid: () => 0,
        invokingUser: { username: 'operator', uid: 1000, gid: 1000, home: root },
        dropPrivileges: () => {},
        client: {
          async verifyAudit() { return fixture.verification; },
          async exportAudit() { return raw; },
        },
      }),
      attempt.message,
    );
    assert.equal(fs.existsSync(output), false);
  }
});

test('audit export rejects a valid signed prefix that is older than the verified head', async (t) => {
  const { commandAudit } = await cliModule();
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'nosh-audit-prefix-export-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const fixture = await auditExportFixture();
  const prefixManifest = {
    ...fixture.manifest,
    eventCount: 0,
    checkpointCount: 0,
    segmentCount: 0,
    lastSequence: '0',
    lastRecordHash: null,
  };
  const raw = fixture.canonicalJsonLine(prefixManifest);

  await assert.rejects(
    commandAudit(['export', '--run', 'run-1', '--output', path.join(root, 'export')], {
      geteuid: () => 0,
      invokingUser: { username: 'operator', uid: 1000, gid: 1000, home: root },
      dropPrivileges: () => {},
      client: {
        async verifyAudit() { return fixture.verification; },
        async exportAudit() { return raw; },
      },
    }),
    (error) => error.code === 'AUDIT_EXPORT_SNAPSHOT_CHANGED',
  );
  assert.equal(fs.existsSync(path.join(root, 'export')), false);
});

test('live audit access refuses an unprivileged management-socket caller', async () => {
  const { commandAudit } = await cliModule();
  await assert.rejects(
    commandAudit(['status', '--run', 'run-1'], { geteuid: () => 1000 }),
    (error) => error.code === 'GUARD_ROOT_REQUIRED',
  );
});
