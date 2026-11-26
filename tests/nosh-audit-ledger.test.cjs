'use strict';

const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const { pathToFileURL } = require('node:url');

const appRoot = path.resolve(__dirname, '..');

async function importModule(relativePath) {
  return import(pathToFileURL(path.join(appRoot, relativePath)).href);
}

function httpRequest(port, requestPath, options = {}) {
  const body = options.body == null ? null : Buffer.from(options.body, 'utf8');
  return new Promise((resolve, reject) => {
    const request = http.request({
      hostname: '127.0.0.1',
      port,
      agent: false,
      path: requestPath,
      method: options.method || 'GET',
      headers: {
        ...(options.headers || {}),
        ...(body ? {
          'content-type': 'application/json',
          'content-length': body.length,
        } : {}),
      },
    }, (response) => {
      const chunks = [];
      response.on('data', (chunk) => chunks.push(chunk));
      response.once('error', reject);
      response.once('end', () => resolve({
        statusCode: response.statusCode,
        headers: response.headers,
        body: Buffer.concat(chunks).toString('utf8'),
      }));
    });
    request.once('error', reject);
    if (body) request.write(body);
    request.end();
  });
}

function abortHttpResponse(port, requestPath) {
  return new Promise((resolve, reject) => {
    let settled = false;
    const finish = (callback, value) => {
      if (settled) return;
      settled = true;
      callback(value);
    };
    const request = http.request({
      hostname: '127.0.0.1',
      port,
      path: requestPath,
      agent: false,
    }, (response) => {
      response.once('data', () => {
        response.destroy();
        finish(resolve);
      });
      response.once('end', () => finish(resolve));
      response.once('error', (error) => {
        if (!settled) finish(reject, error);
      });
    });
    request.once('error', (error) => {
      if (!settled) finish(reject, error);
    });
    request.end();
  });
}

async function listenLocal(server, t) {
  t.after(() => new Promise((resolve) => server.close(resolve)));
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  return server.address().port;
}

function tempDir(t) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'nosh-audit-test-'));
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
  return directory;
}

function fixture(t) {
  const stateDir = tempDir(t);
  const workspace = fs.mkdtempSync(path.join(stateDir, 'workspace-'));
  const stat = fs.statSync(workspace, { bigint: true });
  const run = {
    runId: 'run-audit-001',
    createdAt: '2026-10-12T12:00:00.000Z',
    workspaceKey: crypto.createHash('sha256').update(workspace).digest('hex'),
    workspaceIdentity: { dev: String(stat.dev), ino: String(stat.ino) },
    workdir: workspace,
    agentId: 'daybreak',
    profileRevision: 'profile-001',
  };
  return { stateDir, workspace, run };
}

async function ledgerFixture(t, options = {}) {
  const data = fixture(t);
  const { AuditLedger } = await importModule('lib/guardd/audit-ledger.js');
  const ledger = new AuditLedger({
    stateDir: data.stateDir,
    runResolver: async (runId) => runId === data.run.runId ? data.run : null,
    now: options.now || (() => new Date('2026-10-12T12:00:01.000Z')),
    segmentRecords: options.segmentRecords,
    segmentBytes: options.segmentBytes,
    maxRunBytes: options.maxRunBytes,
    maxExportBytes: options.maxExportBytes,
    maxEventPageBytes: options.maxEventPageBytes,
    faultInjector: options.faultInjector,
  });
  await ledger.initialize();
  return { ...data, ledger };
}

async function reopenLedger(data, options = {}) {
  const { AuditLedger } = await importModule('lib/guardd/audit-ledger.js');
  const ledger = new AuditLedger({
    stateDir: data.stateDir,
    runResolver: async (runId) => runId === data.run.runId ? data.run : null,
    now: options.now || (() => new Date('2026-10-12T12:00:02.000Z')),
    segmentRecords: options.segmentRecords,
    segmentBytes: options.segmentBytes,
    maxRunBytes: options.maxRunBytes,
    maxExportBytes: options.maxExportBytes,
    maxEventPageBytes: options.maxEventPageBytes,
    faultInjector: options.faultInjector,
  });
  await ledger.initialize();
  return ledger;
}

function input(run, overrides = {}) {
  return {
    runId: run.runId,
    workspaceKey: run.workspaceKey,
    source: 'collab',
    eventType: 'collab.message',
    sessionId: 'session-001',
    agentId: 'daybreak',
    payloadState: 'redacted',
    payload: { body: 'hello' },
    ...overrides,
  };
}

test('audit ledger durably orders, signs, queries, and exports canonical records', async (t) => {
  const { ledger, run } = await ledgerFixture(t);
  const receipts = await Promise.all([
    ledger.append(input(run, { traceId: 'call-1' })),
    ledger.append(input(run, {
      traceId: 'call-2',
      eventType: 'tool.request',
      source: 'notty.mcp',
      payload: { tool: 'terminal_write' },
    })),
    ledger.append(input(run, {
      traceId: 'call-2',
      eventType: 'tool.result',
      source: 'notty.mcp',
      payload: { ok: true },
    })),
  ]);
  assert.deepEqual(receipts.map((entry) => entry.sequence), ['1', '2', '3']);
  assert.ok(receipts.every((entry) => entry.accepted && entry.durable));

  const verification = await ledger.verify(run.runId);
  assert.equal(verification.ok, true);
  assert.equal(verification.eventCount, 3);
  assert.equal(verification.checkpointCount, 3);
  assert.equal(verification.lastSequence, '3');
  assert.match(verification.keyId, /^sha256:[a-f0-9]{64}$/);
  assert.equal('runDir' in verification, false);

  const page = await ledger.events(run.runId, {
    after: '1',
    limit: 1,
    source: 'notty.mcp',
  });
  assert.equal(page.events.length, 1);
  assert.equal(page.events[0].sequence, '2');
  assert.equal(page.hasMore, true);
  assert.equal(page.nextAfter, '2');

  const sessions = await ledger.sessions(run.runId);
  assert.deepEqual(sessions.sessions, [{
    sessionId: 'session-001',
    firstSequence: '1',
    lastSequence: '3',
    eventCount: 3,
    sources: ['collab', 'notty.mcp'],
  }]);

  const exported = (await ledger.export(run.runId)).trim().split('\n').map(JSON.parse);
  assert.equal(exported[0].kind, 'NoshAuditExportManifest');
  assert.equal(exported.filter((entry) => entry.kind === 'NoshAuditEvent').length, 3);
  assert.equal(
    exported.filter((entry) => entry.kind === 'NoshAuditCheckpointEnvelope').length,
    3,
  );

  const index = await ledger.readIndex(run.runId);
  assert.equal(fs.statSync(path.join(index.runDir, '000001.events.jsonl')).mode & 0o777, 0o600);
  assert.equal(fs.statSync(path.join(index.runDir, 'checkpoints.dsse.jsonl')).mode & 0o777, 0o600);
  assert.equal(fs.statSync(ledger.privateKeyPath).mode & 0o777, 0o600);
});

test('audit event pages stop at the byte budget and advance without skipping', async (t) => {
  const { ledger, run } = await ledgerFixture(t, { maxEventPageBytes: 1 });
  await ledger.append(input(run, { payload: { body: 'first' } }));
  await ledger.append(input(run, { payload: { body: 'second' } }));
  await ledger.append(input(run, { payload: { body: 'third' } }));

  const first = await ledger.events(run.runId, { limit: 1_000 });
  assert.equal(first.events.length, 1, 'an oversized first record remains pageable');
  assert.equal(first.nextAfter, '1');
  assert.equal(first.hasMore, true);
  assert.ok(first.pageBytes > 1);

  const second = await ledger.events(run.runId, {
    after: first.nextAfter,
    limit: 1_000,
  });
  assert.equal(second.events[0].sequence, '2');
  assert.equal(second.hasMore, true);
});

test('audit ledger rejects configured file and page limits above its readable caps', async (t) => {
  const data = fixture(t);
  const { AuditLedger } = await importModule('lib/guardd/audit-ledger.js');
  const options = {
    stateDir: data.stateDir,
    runResolver: async () => null,
  };

  assert.throws(
    () => new AuditLedger({
      ...options,
      segmentBytes: (256 * 1024 * 1024) + 1,
    }),
    /segmentBytes must be an integer between 1 and 268435456/,
  );
  assert.throws(
    () => new AuditLedger({
      ...options,
      maxEventPageBytes: (8 * 1024 * 1024) + 1,
    }),
    /maxEventPageBytes must be an integer between 1 and 8388608/,
  );
});

test('audit ledger does not bless empty artifact files without a signed append intent', async (t) => {
  await t.test('event segment', async (t) => {
    const { ledger, run } = await ledgerFixture(t);
    const index = await ledger.ensureRun(run);
    fs.writeFileSync(path.join(index.runDir, '000001.events.jsonl'), '', { mode: 0o600 });

    await assert.rejects(
      ledger.verify(run.runId),
      /audit segment 000001\.events\.jsonl is empty without a pending append/,
    );
  });

  await t.test('checkpoint log', async (t) => {
    const { ledger, run } = await ledgerFixture(t);
    const index = await ledger.ensureRun(run);
    fs.writeFileSync(path.join(index.runDir, 'checkpoints.dsse.jsonl'), '', { mode: 0o600 });

    await assert.rejects(
      ledger.verify(run.runId),
      /audit checkpoint log is empty without a pending append/,
    );
  });
});

test('audit ledger recovers a signed append intent after every durable write boundary', async (t) => {
  const phases = [
    'after-intent',
    'after-event',
    'after-checkpoint',
    'after-current-seal',
    'after-head',
  ];
  for (const phase of phases) {
    await t.test(phase, async (t) => {
      let injected = false;
      const data = await ledgerFixture(t, {
        segmentRecords: 1,
        faultInjector(current) {
          if (!injected && current === phase) {
            injected = true;
            throw new Error(`simulated crash at ${phase}`);
          }
        },
      });
      await assert.rejects(
        data.ledger.append(input(data.run)),
        new RegExp(`simulated crash at ${phase}`),
      );
      const index = await data.ledger.readIndex(data.run.runId);
      assert.equal(fs.existsSync(path.join(index.runDir, 'pending-append.dsse.json')), true);

      const recovered = await reopenLedger(data, { segmentRecords: 1 });
      const verified = await recovered.verify(data.run.runId);
      assert.equal(verified.eventCount, 1);
      assert.equal(verified.checkpointCount, 1);
      assert.equal(verified.lastSequence, '1');
      assert.equal(verified.segments[0].sealed, true);
      assert.equal(fs.existsSync(path.join(index.runDir, 'pending-append.dsse.json')), false);
    });
  }
});

test('audit ledger completes exact partial event and checkpoint suffixes', async (t) => {
  let injected = false;
  const data = await ledgerFixture(t, {
    faultInjector(phase) {
      if (!injected && phase === 'after-intent') {
        injected = true;
        throw new Error('simulated crash after intent');
      }
    },
  });
  await assert.rejects(
    data.ledger.append(input(data.run)),
    /simulated crash after intent/,
  );
  const index = await data.ledger.readIndex(data.run.runId);
  const envelope = JSON.parse(fs.readFileSync(
    path.join(index.runDir, 'pending-append.dsse.json'),
    'utf8',
  ));
  const intent = JSON.parse(Buffer.from(envelope.payload, 'base64').toString('utf8'));
  const { canonicalJsonLine } = await importModule('lib/audit/record.js');
  const eventLine = Buffer.from(canonicalJsonLine(intent.record), 'utf8');
  const checkpointLine = Buffer.from(canonicalJsonLine(intent.checkpointEnvelope), 'utf8');
  fs.writeFileSync(
    path.join(index.runDir, intent.segment.name),
    eventLine.subarray(0, Math.floor(eventLine.length / 2)),
    { mode: 0o600 },
  );
  fs.writeFileSync(
    path.join(index.runDir, 'checkpoints.dsse.jsonl'),
    checkpointLine.subarray(0, Math.floor(checkpointLine.length / 2)),
    { mode: 0o600 },
  );
  fs.writeFileSync(
    path.join(index.runDir, 'head.json'),
    `${JSON.stringify(intent.head, null, 2)}\n`,
    { mode: 0o600 },
  );

  const recovered = await reopenLedger(data);
  const verified = await recovered.verify(data.run.runId);
  assert.equal(verified.eventCount, 1);
  assert.equal(verified.checkpointCount, 1);
  assert.equal(fs.readFileSync(
    path.join(index.runDir, intent.segment.name),
  ).equals(eventLine), true);
  assert.equal(fs.readFileSync(
    path.join(index.runDir, 'checkpoints.dsse.jsonl'),
  ).equals(checkpointLine), true);
});

test('audit ledger leaves a divergent partial append quarantined', async (t) => {
  let injected = false;
  const data = await ledgerFixture(t, {
    faultInjector(phase) {
      if (!injected && phase === 'after-intent') {
        injected = true;
        throw new Error('simulated crash after intent');
      }
    },
  });
  await assert.rejects(data.ledger.append(input(data.run)), /simulated crash/);
  const index = await data.ledger.readIndex(data.run.runId);
  const segmentPath = path.join(index.runDir, '000001.events.jsonl');
  fs.writeFileSync(segmentPath, '{', { mode: 0o600 });

  const recovered = await reopenLedger(data);
  await assert.rejects(
    recovered.verify(data.run.runId),
    /diverges from its signed pending append/,
  );
  assert.equal(fs.readFileSync(segmentPath, 'utf8'), '{');
  assert.equal(fs.existsSync(path.join(index.runDir, 'pending-append.dsse.json')), true);
});

test('audit ledger rejects a pending append without a trusted intent signature', async (t) => {
  let injected = false;
  const data = await ledgerFixture(t, {
    faultInjector(phase) {
      if (!injected && phase === 'after-intent') {
        injected = true;
        throw new Error('simulated crash after intent');
      }
    },
  });
  await assert.rejects(data.ledger.append(input(data.run)), /simulated crash/);
  const index = await data.ledger.readIndex(data.run.runId);
  const pendingPath = path.join(index.runDir, 'pending-append.dsse.json');
  const envelope = JSON.parse(fs.readFileSync(pendingPath, 'utf8'));
  const signature = envelope.signatures[0].sig;
  envelope.signatures[0].sig = `${signature[0] === 'A' ? 'B' : 'A'}${signature.slice(1)}`;
  const { canonicalJsonLine } = await importModule('lib/audit/record.js');
  fs.writeFileSync(pendingPath, canonicalJsonLine(envelope), { mode: 0o600 });

  const recovered = await reopenLedger(data);
  await assert.rejects(
    recovered.verify(data.run.runId),
    /no valid trusted signature/,
  );
  assert.equal(fs.existsSync(path.join(index.runDir, '000001.events.jsonl')), false);
  assert.equal(fs.existsSync(pendingPath), true);
});

test('audit ledger rejects same-size changes to a pending append prefix', async (t) => {
  const data = await ledgerFixture(t);
  await data.ledger.append(input(data.run, { payload: { body: 'first' } }));
  data.ledger.faultInjector = (phase) => {
    if (phase === 'after-intent') throw new Error('simulated crash after intent');
  };
  await assert.rejects(
    data.ledger.append(input(data.run, { payload: { body: 'second' } })),
    /simulated crash/,
  );
  const index = await data.ledger.readIndex(data.run.runId);
  const segmentPath = path.join(index.runDir, '000001.events.jsonl');
  const original = fs.readFileSync(segmentPath, 'utf8');
  const changed = original.replace('first', 'frost');
  assert.equal(Buffer.byteLength(changed), Buffer.byteLength(original));
  fs.writeFileSync(segmentPath, changed, { mode: 0o600 });

  const recovered = await reopenLedger(data);
  await assert.rejects(
    recovered.verify(data.run.runId),
    /segment prefix changed before pending replay/,
  );
  assert.equal(fs.existsSync(path.join(index.runDir, 'pending-append.dsse.json')), true);
});

test('audit ledger rejects a conflicting partial seal before replaying an intent', async (t) => {
  let injected = false;
  const data = await ledgerFixture(t, {
    segmentRecords: 1,
    faultInjector(phase) {
      if (!injected && phase === 'after-intent') {
        injected = true;
        throw new Error('simulated crash after intent');
      }
    },
  });
  await assert.rejects(data.ledger.append(input(data.run)), /simulated crash/);
  const index = await data.ledger.readIndex(data.run.runId);
  const sealPath = path.join(index.runDir, '000001.seal.dsse.json');
  fs.writeFileSync(sealPath, '[', { mode: 0o600 });

  const recovered = await reopenLedger(data, { segmentRecords: 1 });
  await assert.rejects(
    recovered.verify(data.run.runId),
    /segment seal 000001\.events\.jsonl diverges/,
  );
  assert.equal(fs.existsSync(path.join(index.runDir, '000001.events.jsonl')), false);
  assert.equal(fs.readFileSync(sealPath, 'utf8'), '[');
});

test('audit ledger completes an exact partial segment seal', async (t) => {
  let injected = false;
  const data = await ledgerFixture(t, {
    segmentRecords: 1,
    faultInjector(phase) {
      if (!injected && phase === 'after-intent') {
        injected = true;
        throw new Error('simulated crash after intent');
      }
    },
  });
  await assert.rejects(data.ledger.append(input(data.run)), /simulated crash/);
  const index = await data.ledger.readIndex(data.run.runId);
  const envelope = JSON.parse(fs.readFileSync(
    path.join(index.runDir, 'pending-append.dsse.json'),
    'utf8',
  ));
  const intent = JSON.parse(Buffer.from(envelope.payload, 'base64').toString('utf8'));
  const { canonicalJsonLine } = await importModule('lib/audit/record.js');
  const sealLine = Buffer.from(canonicalJsonLine(intent.seals[0].envelope), 'utf8');
  const sealPath = path.join(index.runDir, '000001.seal.dsse.json');
  fs.writeFileSync(
    sealPath,
    sealLine.subarray(0, Math.floor(sealLine.length / 2)),
    { mode: 0o600 },
  );

  const recovered = await reopenLedger(data, { segmentRecords: 1 });
  const verified = await recovered.verify(data.run.runId);
  assert.equal(verified.eventCount, 1);
  assert.equal(verified.segments[0].sealed, true);
  assert.equal(fs.readFileSync(sealPath).equals(sealLine), true);
});

test('audit ledger removes trusted orphan transaction staging files before admission', async (t) => {
  const { ledger, run } = await ledgerFixture(t);
  await ledger.append(input(run, { payload: { body: 'first' } }));
  const index = await ledger.readIndex(run.runId);
  const orphan = path.join(
    index.runDir,
    'pending-append.dsse.json.123.00000000-0000-4000-8000-000000000001.tmp',
  );
  fs.writeFileSync(orphan, 'uncommitted staging bytes', { mode: 0o600 });
  const headOrphan = path.join(
    index.runDir,
    'head.json.123.00000000-0000-4000-8000-000000000002.tmp',
  );
  fs.writeFileSync(headOrphan, 'uncommitted head bytes', { mode: 0o600 });

  const receipt = await ledger.append(input(run, { payload: { body: 'second' } }));
  assert.equal(receipt.sequence, '2');
  assert.equal(fs.existsSync(orphan), false);
  assert.equal(fs.existsSync(headOrphan), false);
  assert.equal((await ledger.verify(run.runId)).eventCount, 2);
});

test('audit ledger recovers a prior segment seal prepared by a pending append', async (t) => {
  const data = await ledgerFixture(t, { segmentRecords: 10 });
  await data.ledger.append(input(data.run, { payload: { body: 'first' } }));

  let injected = false;
  const crashing = await reopenLedger(data, {
    segmentRecords: 1,
    faultInjector(phase) {
      if (!injected && phase === 'after-prior-seal') {
        injected = true;
        throw new Error('simulated crash after prior seal');
      }
    },
  });
  await assert.rejects(
    crashing.append(input(data.run, { payload: { body: 'second' } })),
    /simulated crash after prior seal/,
  );

  const recovered = await reopenLedger(data, { segmentRecords: 1 });
  const verified = await recovered.verify(data.run.runId);
  assert.equal(verified.eventCount, 2);
  assert.deepEqual(verified.segments.map(({ records, sealed }) => ({ records, sealed })), [
    { records: 1, sealed: true },
    { records: 1, sealed: true },
  ]);
});

test('audit ledger verifies chunk commits and reports crash-orphaned chunks as incomplete', async (t) => {
  const { ledger, run } = await ledgerFixture(t);
  const groupId = '00000000-0000-4000-8000-000000000001';
  const payloadBytes = Buffer.from(JSON.stringify({
    body: 'x'.repeat(400 * 1024),
  }), 'utf8');
  const payloadDigest = `sha256:${crypto.createHash('sha256').update(payloadBytes).digest('hex')}`;
  const chunks = [];
  for (let offset = 0; offset < payloadBytes.length; offset += 384 * 1024) {
    chunks.push(payloadBytes.subarray(offset, offset + 384 * 1024));
  }
  const chunkInput = (index) => input(run, {
    eventType: 'audit.payload.chunk',
    traceId: 'large-message-1',
    payload: {
      protocol: 'nosh-audit-payload-v1',
      chunkGroupId: groupId,
      parentEventType: 'collab.message',
      payloadDigest,
      index,
      count: chunks.length,
      encoding: 'base64',
      data: chunks[index].toString('base64'),
    },
  });

  const first = await ledger.append(chunkInput(0));
  const pending = await ledger.verify(run.runId);
  assert.deepEqual(pending.payloadChunks, {
    schemaVersion: 1,
    protocol: 'nosh-audit-payload-v1',
    complete: false,
    committedGroupCount: 0,
    pendingGroupCount: 1,
    pendingChunkCount: 1,
  });

  await assert.rejects(
    ledger.append(chunkInput(0)),
    (error) => (
      error.code === 'AUDIT_PAYLOAD_INTEGRITY_FAILURE'
      && /duplicate or out of order/.test(error.message)
    ),
  );
  assert.equal((await ledger.verify(run.runId)).eventCount, 1);

  const second = await ledger.append(chunkInput(1));
  const commit = {
    protocol: 'nosh-audit-payload-v1',
    chunked: true,
    committed: true,
    chunkGroupId: groupId,
    parentEventType: 'collab.message',
    encoding: 'base64-json-utf8',
    payloadDigest,
    bytes: payloadBytes.length,
    chunks: chunks.length,
    chunkRecords: [first, second].map(({ sequence, recordHash }) => ({
      sequence,
      recordHash,
    })),
  };
  await ledger.append(input(run, {
    traceId: 'large-message-1',
    payload: commit,
  }));

  const verified = await ledger.verify(run.runId);
  assert.equal(verified.payloadChunks.complete, true);
  assert.equal(verified.payloadChunks.committedGroupCount, 1);
  assert.equal(verified.payloadChunks.pendingGroupCount, 0);
  const manifest = JSON.parse((await ledger.export(run.runId)).split('\n', 1)[0]);
  assert.deepEqual(manifest.payloadChunks, verified.payloadChunks);
});

test('audit ledger refuses a chunk commit with missing or mismatched signed chunks', async (t) => {
  const { ledger, run } = await ledgerFixture(t);
  const data = Buffer.from(JSON.stringify({ body: 'x'.repeat(400 * 1024) }), 'utf8');
  const pieces = [data.subarray(0, 384 * 1024), data.subarray(384 * 1024)];
  const payloadDigest = `sha256:${crypto.createHash('sha256').update(data).digest('hex')}`;
  const chunkGroupId = '00000000-0000-4000-8000-000000000002';
  const first = await ledger.append(input(run, {
    eventType: 'audit.payload.chunk',
    traceId: 'large-message-2',
    payload: {
      protocol: 'nosh-audit-payload-v1',
      chunkGroupId,
      parentEventType: 'collab.message',
      payloadDigest,
      index: 0,
      count: 2,
      encoding: 'base64',
      data: pieces[0].toString('base64'),
    },
  }));
  const incompleteCommit = {
    protocol: 'nosh-audit-payload-v1',
    chunked: true,
    committed: true,
    chunkGroupId,
    parentEventType: 'collab.message',
    encoding: 'base64-json-utf8',
    payloadDigest,
    bytes: data.length,
    chunks: 2,
    chunkRecords: [{ sequence: first.sequence, recordHash: first.recordHash }],
  };

  await assert.rejects(
    ledger.append(input(run, {
      traceId: 'large-message-2',
      payload: incompleteCommit,
    })),
    (error) => (
      error.code === 'AUDIT_PAYLOAD_INTEGRITY_FAILURE'
      && /record list does not match/.test(error.message)
    ),
  );
  await assert.rejects(
    ledger.append(input(run, {
      traceId: 'large-message-2',
      payload: {
        ...incompleteCommit,
        payloadDigest: `sha256:${'f'.repeat(64)}`,
        chunkRecords: [
          { sequence: first.sequence, recordHash: first.recordHash },
          { sequence: '2', recordHash: `sha256:${'e'.repeat(64)}` },
        ],
      },
    })),
    (error) => (
      error.code === 'AUDIT_PAYLOAD_INTEGRITY_FAILURE'
      && /does not match its chunk group/.test(error.message)
    ),
  );
  const verified = await ledger.verify(run.runId);
  assert.equal(verified.eventCount, 1);
  assert.equal(verified.payloadChunks.complete, false);
});

test('audit payload verifier bounds pending orphan state', async () => {
  const {
    auditPayloadChunkSummary,
    consumeAuditPayloadRecord,
    createAuditPayloadChunkState,
  } = await importModule('lib/audit/payload-chunks.js');
  const state = createAuditPayloadChunkState();
  for (let index = 0; index < 64; index += 1) {
    consumeAuditPayloadRecord(state, {
      sequence: String(index + 1),
      recordHash: `sha256:${index.toString(16).padStart(64, '0')}`,
      source: 'untrusted.producer',
      eventType: 'audit.payload.chunk',
      observedAt: null,
      sessionId: null,
      turnId: null,
      agentId: null,
      traceId: null,
      payloadState: 'redacted',
      payload: {
        protocol: 'nosh-audit-payload-v1',
        chunkGroupId: `00000000-0000-4000-8000-${index.toString(16).padStart(12, '0')}`,
        parentEventType: 'terminal.output',
        payloadDigest: `sha256:${'a'.repeat(64)}`,
        index: 0,
        count: 1,
        encoding: 'base64',
        data: Buffer.from('x').toString('base64'),
      },
    });
  }
  assert.equal(auditPayloadChunkSummary(state).pendingGroupCount, 64);
  assert.throws(
    () => consumeAuditPayloadRecord(state, {
      sequence: '65',
      recordHash: `sha256:${'f'.repeat(64)}`,
      source: 'untrusted.producer',
      eventType: 'audit.payload.chunk',
      observedAt: null,
      sessionId: null,
      turnId: null,
      agentId: null,
      traceId: null,
      payloadState: 'redacted',
      payload: {
        protocol: 'nosh-audit-payload-v1',
        chunkGroupId: '00000000-0000-4000-8000-000000000040',
        parentEventType: 'terminal.output',
        payloadDigest: `sha256:${'a'.repeat(64)}`,
        index: 0,
        count: 1,
        encoding: 'base64',
        data: Buffer.from('x').toString('base64'),
      },
    }),
    (error) => (
      error.code === 'AUDIT_PAYLOAD_INTEGRITY_FAILURE'
      && /too many pending chunk groups/.test(error.message)
    ),
  );
});

test('audit payload verifier rejects a commit from a different producer trust class', async () => {
  const {
    consumeAuditPayloadRecord,
    createAuditPayloadChunkState,
  } = await importModule('lib/audit/payload-chunks.js');
  const bytes = Buffer.from('{}', 'utf8');
  const payloadDigest = `sha256:${crypto.createHash('sha256').update(bytes).digest('hex')}`;
  const recordHash = `sha256:${'a'.repeat(64)}`;
  const common = {
    source: 'notty.terminal',
    observedAt: null,
    sessionId: null,
    turnId: null,
    agentId: null,
    traceId: 'chunk-trust-boundary',
    payloadState: 'redacted',
  };
  const state = createAuditPayloadChunkState();
  consumeAuditPayloadRecord(state, {
    ...common,
    sequence: '1',
    recordHash,
    producerTrust: 'runner-untrusted',
    eventType: 'audit.payload.chunk',
    payload: {
      protocol: 'nosh-audit-payload-v1',
      chunkGroupId: '00000000-0000-4000-8000-000000000003',
      parentEventType: 'terminal.output',
      payloadDigest,
      index: 0,
      count: 1,
      encoding: 'base64',
      data: bytes.toString('base64'),
    },
  });

  assert.throws(() => consumeAuditPayloadRecord(state, {
    ...common,
    sequence: '2',
    recordHash: `sha256:${'b'.repeat(64)}`,
    producerTrust: 'host-authenticated',
    eventType: 'terminal.output',
    payload: {
      protocol: 'nosh-audit-payload-v1',
      chunked: true,
      committed: true,
      chunkGroupId: '00000000-0000-4000-8000-000000000003',
      parentEventType: 'terminal.output',
      encoding: 'base64-json-utf8',
      payloadDigest,
      bytes: bytes.length,
      chunks: 1,
      chunkRecords: [{ sequence: '1', recordHash }],
    },
  }), /does not match its chunk group/);
});

test('audit ledger redacts host-generated payloads at the trust boundary', async (t) => {
  const { ledger, run } = await ledgerFixture(t);
  await ledger.append(input(run, {
    payloadState: 'captured',
    payload: {
      authorization: 'Bearer host-secret',
      detail: 'Cookie: session=host-cookie',
      visible: 'retained',
    },
  }));

  const page = await ledger.events(run.runId, { limit: 10 });
  assert.equal(page.events[0].payload.authorization, '[redacted]');
  assert.doesNotMatch(page.events[0].payload.detail, /host-cookie/);
  assert.equal(page.events[0].payload.visible, 'retained');
});

test('audit ledger rejects quota exhaustion before writing an event or checkpoint', async (t) => {
  const { ledger, run } = await ledgerFixture(t, { maxRunBytes: 1 });

  await assert.rejects(
    ledger.append(input(run)),
    (error) => (
      error.code === 'AUDIT_STORAGE_QUOTA_EXCEEDED'
      && error.statusCode === 507
    ),
  );

  const index = await ledger.readIndex(run.runId);
  const entries = fs.readdirSync(index.runDir).sort();
  assert.deepEqual(entries, ['run-binding.json']);
});

test('audit export is a verified byte-bounded async stream', async (t) => {
  const { ledger, run } = await ledgerFixture(t);
  await ledger.append(input(run));

  await assert.rejects(
    ledger.prepareExport(run.runId, { maxBytes: 1 }),
    (error) => error.code === 'AUDIT_EXPORT_TOO_LARGE' && error.statusCode === 413,
  );

  const prepared = await ledger.prepareExport(run.runId);
  const chunks = [];
  for await (const chunk of prepared) chunks.push(chunk);
  const exported = chunks.join('');
  assert.equal(Buffer.byteLength(exported), prepared.byteLength);
  assert.equal(JSON.parse(exported.split('\n', 1)[0]).kind, 'NoshAuditExportManifest');
});

test('audit ledger seals full segments and verifies every segment boundary', async (t) => {
  const { ledger, run } = await ledgerFixture(t, { segmentRecords: 2 });
  await ledger.append(input(run, { payload: { index: 1 } }));
  await ledger.append(input(run, { payload: { index: 2 } }));
  await ledger.append(input(run, { payload: { index: 3 } }));

  const verification = await ledger.verify(run.runId);
  assert.equal(verification.segmentCount, 2);
  assert.deepEqual(
    verification.segments.map((segment) => ({ records: segment.records, sealed: segment.sealed })),
    [
      { records: 2, sealed: true },
      { records: 1, sealed: false },
    ],
  );
  assert.equal(verification.segments.some((segment) => 'sealEnvelope' in segment), false);
});

test('audit ledger binds each signed checkpoint to its exact segment byte offset', async (t) => {
  const { ledger, run } = await ledgerFixture(t);
  await ledger.append(input(run, { payload: { body: 'first' } }));
  await ledger.append(input(run, { payload: { body: 'second' } }));
  const index = await ledger.readIndex(run.runId);
  const checkpointPath = path.join(index.runDir, 'checkpoints.dsse.jsonl');
  const envelopes = fs.readFileSync(checkpointPath, 'utf8').trim().split('\n').map(JSON.parse);
  const statements = envelopes.map((envelope) => (
    JSON.parse(Buffer.from(envelope.payload, 'base64').toString('utf8'))
  ));
  statements[0].segmentBytes = statements[1].segmentBytes;
  const { createDsseEnvelope } = await importModule('lib/guard/review/signing.js');
  const {
    AUDIT_CHECKPOINT_PAYLOAD_TYPE,
    canonicalJsonLine,
  } = await importModule('lib/audit/record.js');
  envelopes[0] = createDsseEnvelope(
    AUDIT_CHECKPOINT_PAYLOAD_TYPE,
    statements[0],
    fs.readFileSync(ledger.privateKeyPath, 'utf8'),
  );
  fs.writeFileSync(
    checkpointPath,
    envelopes.map((envelope) => canonicalJsonLine(envelope)).join(''),
    { mode: 0o600 },
  );

  await assert.rejects(
    ledger.verify(run.runId),
    /checkpoint 1 does not match its event/,
  );
});

test('audit ledger fails closed and reports altered or incomplete evidence', async (t) => {
  const { ledger, run } = await ledgerFixture(t);
  await ledger.append(input(run));
  const index = await ledger.readIndex(run.runId);
  const segmentPath = path.join(index.runDir, '000001.events.jsonl');
  const original = fs.readFileSync(segmentPath, 'utf8');
  fs.writeFileSync(segmentPath, original.replace('hello', 'hullo'), { mode: 0o600 });

  await assert.rejects(
    ledger.verify(run.runId),
    /hash does not match|canonical JSON/,
  );
  await assert.rejects(
    ledger.append(input(run, { payload: { body: 'must not append' } })),
    (error) => error.code === 'AUDIT_INTEGRITY_FAILURE',
  );
  const status = await ledger.status(run.runId);
  assert.equal(status.healthy, false);
  assert.equal(status.integrity.code, 'AUDIT_INTEGRITY_FAILURE');

  fs.writeFileSync(segmentPath, original.slice(0, -1), { mode: 0o600 });
  await assert.rejects(ledger.verify(run.runId), /incomplete crash tail/);
  assert.equal(fs.readFileSync(segmentPath, 'utf8'), original.slice(0, -1));
});

test('audit ledger rejects malformed UTF-8 that decodes like replacement text', async (t) => {
  const { ledger, run } = await ledgerFixture(t);
  await ledger.append(input(run, { payload: { body: '\ufffd' } }));
  const index = await ledger.readIndex(run.runId);
  const segmentPath = path.join(index.runDir, '000001.events.jsonl');
  const bytes = fs.readFileSync(segmentPath);
  const marker = Buffer.from('\ufffd', 'utf8');
  const offset = bytes.indexOf(marker);
  assert.ok(offset >= 0);
  Buffer.from([0xf0, 0x9f, 0x92]).copy(bytes, offset);
  fs.writeFileSync(segmentPath, bytes, { mode: 0o600 });

  await assert.rejects(
    ledger.verify(run.runId),
    /audit segment 000001\.events\.jsonl is not valid UTF-8/,
  );
});

test('cached append state rejects same-size segment and checkpoint tampering', async (t) => {
  await t.test('current segment', async (t) => {
    const { ledger, run } = await ledgerFixture(t);
    await ledger.append(input(run));
    const index = await ledger.readIndex(run.runId);
    const segmentPath = path.join(index.runDir, '000001.events.jsonl');
    const original = fs.readFileSync(segmentPath, 'utf8');
    const changed = original.replace('hello', 'hullo');
    assert.equal(Buffer.byteLength(changed), Buffer.byteLength(original));
    fs.writeFileSync(segmentPath, changed, { mode: 0o600 });

    await assert.rejects(
      ledger.append(input(run, { payload: { body: 'must not append' } })),
      /current segment changed after verification/,
    );
    assert.equal(fs.readFileSync(segmentPath, 'utf8'), changed);
    assert.equal(fs.existsSync(path.join(index.runDir, 'pending-append.dsse.json')), false);
  });

  await t.test('checkpoint log', async (t) => {
    const { ledger, run } = await ledgerFixture(t);
    await ledger.append(input(run));
    const index = await ledger.readIndex(run.runId);
    const checkpointPath = path.join(index.runDir, 'checkpoints.dsse.jsonl');
    const original = fs.readFileSync(checkpointPath, 'utf8');
    const marker = original.indexOf('payload');
    assert.ok(marker >= 0);
    const position = marker + 'payload'.length + 3;
    const replacement = original[position] === 'a' ? 'b' : 'a';
    const changed = `${original.slice(0, position)}${replacement}${original.slice(position + 1)}`;
    assert.equal(Buffer.byteLength(changed), Buffer.byteLength(original));
    fs.writeFileSync(checkpointPath, changed, { mode: 0o600 });

    await assert.rejects(
      ledger.append(input(run, { payload: { body: 'must not append' } })),
      /checkpoint log changed after verification/,
    );
    assert.equal(fs.readFileSync(checkpointPath, 'utf8'), changed);
    assert.equal(fs.existsSync(path.join(index.runDir, 'pending-append.dsse.json')), false);
  });
});

test('cached append state rejects tampering with retained sealed evidence', async (t) => {
  await t.test('older segment', async (t) => {
    const { ledger, run } = await ledgerFixture(t, { segmentRecords: 1 });
    await ledger.append(input(run, { payload: { body: 'first' } }));
    await ledger.append(input(run, { payload: { body: 'second' } }));
    const index = await ledger.readIndex(run.runId);
    const firstSegment = path.join(index.runDir, '000001.events.jsonl');
    const original = fs.readFileSync(firstSegment, 'utf8');
    const changed = original.replace('first', 'frost');
    assert.equal(Buffer.byteLength(changed), Buffer.byteLength(original));
    fs.writeFileSync(firstSegment, changed, { mode: 0o600 });

    await assert.rejects(
      ledger.append(input(run, { payload: { body: 'must not append' } })),
      /audit segment changed after verification/,
    );
  });

  await t.test('older seal', async (t) => {
    const { ledger, run } = await ledgerFixture(t, { segmentRecords: 1 });
    await ledger.append(input(run, { payload: { body: 'first' } }));
    await ledger.append(input(run, { payload: { body: 'second' } }));
    const index = await ledger.readIndex(run.runId);
    fs.rmSync(path.join(index.runDir, '000001.seal.dsse.json'));

    await assert.rejects(
      ledger.append(input(run, { payload: { body: 'must not append' } })),
      (error) => error.code === 'AUDIT_INTEGRITY_FAILURE',
    );
  });
});

test('missing internal ledger files are path-free integrity failures', async (t) => {
  const { ledger, run, stateDir } = await ledgerFixture(t);
  const { createAuditServer } = await importModule('lib/guardd/audit-server.js');
  await ledger.append(input(run));
  const index = await ledger.readIndex(run.runId);
  fs.rmSync(path.join(index.runDir, 'checkpoints.dsse.jsonl'));

  await assert.rejects(
    ledger.verify(run.runId),
    (error) => (
      error.code === 'AUDIT_INTEGRITY_FAILURE'
      && error.statusCode === 409
      && !error.message.includes(stateDir)
    ),
  );

  const { server } = createAuditServer({
    auditLedger: ledger,
    runId: run.runId,
    workspaceKey: run.workspaceKey,
  });
  const port = await listenLocal(server, t);
  const response = await httpRequest(
    port,
    `/v1/audit/verify?runId=${encodeURIComponent(run.runId)}`,
  );
  assert.equal(response.statusCode, 409);
  assert.deepEqual(JSON.parse(response.body), {
    error: {
      code: 'AUDIT_INTEGRITY_FAILURE',
      message: 'audit ledger integrity verification failed',
    },
  });
  assert.doesNotMatch(response.body, new RegExp(stateDir.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')));
});

test('an existing run index never recreates a missing binding', async (t) => {
  const { ledger, run } = await ledgerFixture(t);
  await ledger.append(input(run));
  const index = await ledger.readIndex(run.runId);
  const bindingPath = path.join(index.runDir, 'run-binding.json');
  fs.rmSync(bindingPath);

  await assert.rejects(
    ledger.append(input(run, { payload: { body: 'must not repair evidence' } })),
    (error) => error.code === 'AUDIT_INTEGRITY_FAILURE',
  );
  assert.equal(fs.existsSync(bindingPath), false);
});

test('audit ledger rejects a missing or rolled-back durable head', async (t) => {
  const { ledger, run } = await ledgerFixture(t);
  await ledger.append(input(run, { payload: { body: 'first' } }));
  const index = await ledger.readIndex(run.runId);
  const headPath = path.join(index.runDir, 'head.json');
  const firstHead = fs.readFileSync(headPath, 'utf8');

  fs.rmSync(headPath);
  await assert.rejects(
    ledger.append(input(run, { payload: { body: 'must not hide the missing head' } })),
    /head is missing/,
  );
  fs.writeFileSync(headPath, firstHead, { mode: 0o600 });
  await ledger.append(input(run, { payload: { body: 'second' } }));

  fs.writeFileSync(headPath, firstHead, { mode: 0o600 });
  await assert.rejects(ledger.verify(run.runId), /head does not match/);

  fs.rmSync(headPath);
  await assert.rejects(ledger.verify(run.runId), /head is missing/);
});

test('audit ledger rejects forged project binding and unknown runs', async (t) => {
  const { ledger, run } = await ledgerFixture(t);
  await assert.rejects(
    ledger.append(input(run, { workspaceKey: 'f'.repeat(64) })),
    (error) => error.code === 'AUDIT_WORKSPACE_MISMATCH' && error.statusCode === 403,
  );
  await assert.rejects(
    ledger.append(input({ ...run, runId: 'missing-run' })),
    (error) => error.code === 'AUDIT_RUN_NOT_FOUND' && error.statusCode === 404,
  );
});

test('audit verification never creates an empty ledger for a known run', async (t) => {
  const { ledger, run } = await ledgerFixture(t);

  await assert.rejects(
    ledger.verify(run.runId),
    (error) => error.code === 'AUDIT_RUN_NOT_FOUND' && error.statusCode === 404,
  );
  const status = await ledger.status(run.runId);
  assert.equal(status.healthy, false);
  assert.equal(status.integrity.code, 'AUDIT_RUN_NOT_FOUND');
  assert.equal(fs.existsSync(ledger.indexPath(run.runId)), false);
});

test('audit ledger rejects path-like dot run identities', async (t) => {
  const { ledger, run } = await ledgerFixture(t);
  for (const runId of ['.', '..']) {
    await assert.rejects(
      ledger.append(input({ ...run, runId })),
      /runId is invalid/,
    );
  }
});

test('retained audit runs remain discoverable after Guard run state is removed', async (t) => {
  const { ledger, run } = await ledgerFixture(t);
  await ledger.append(input(run));
  ledger.runResolver = async () => null;

  const matching = await ledger.runs({ workspaceKey: run.workspaceKey });
  assert.equal(matching.runs.length, 1);
  assert.equal(matching.runs[0].runId, run.runId);
  assert.equal(matching.runs[0].workspacePath, run.workdir);
  assert.deepEqual((await ledger.runs({ workspaceKey: 'e'.repeat(64) })).runs, []);
  assert.equal((await ledger.verify(run.runId)).ok, true);
});

test('Guard HTTP audit routes and client preserve JSON and raw NDJSON shapes', async (t) => {
  const { ledger, run } = await ledgerFixture(t);
  const { GuardClient } = await importModule('lib/guardd/client.js');
  const { createGuardServer } = await importModule('lib/guardd/server.js');
  const service = {
    async initialize() {},
    health() { return { ok: true }; },
    async listRuns() { return [run]; },
    async watchdogTick() { return []; },
  };
  const buildService = {
    async initialize() {},
    async listRuns() { return []; },
    async watchdogTick() { return []; },
  };
  const { server } = await createGuardServer({
    service,
    buildService,
    auditLedger: ledger,
    watchdogIntervalMs: 0,
  });
  t.after(() => new Promise((resolve) => server.close(resolve)));
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  const { port } = server.address();
  const client = new GuardClient({
    socketPath: '/unused',
    requestImpl(options, callback) {
      const forwarded = { ...options };
      delete forwarded.socketPath;
      return http.request({ ...forwarded, hostname: '127.0.0.1', port }, callback);
    },
  });

  const receipt = await client.appendAuditEvent(input(run));
  assert.equal(receipt.sequence, '1');
  assert.equal((await client.auditRuns(run.workspaceKey)).runs[0].runId, run.runId);
  assert.equal((await client.auditStatus(run.runId)).healthy, true);
  assert.equal((await client.auditSessions(run.runId)).sessions.length, 1);
  assert.equal((await client.auditEvents(run.runId, { limit: 10 })).events.length, 1);
  assert.equal((await client.verifyAudit(run.runId, { full: true })).ok, true);
  const exported = await client.exportAudit(run.runId);
  assert.equal(typeof exported, 'string');
  assert.equal(JSON.parse(exported.split('\n', 1)[0]).kind, 'NoshAuditExportManifest');
});

test('audit-only server bounds concurrent and sustained expensive queries', async (t) => {
  const { createAuditServer } = await importModule('lib/guardd/audit-server.js');
  const workspaceKey = 'a'.repeat(64);
  let releaseStatus;
  let markStarted;
  const statusStarted = new Promise((resolve) => { markStarted = resolve; });
  const statusBlocked = new Promise((resolve) => { releaseStatus = resolve; });
  const blockingLedger = {
    async status(runId) {
      markStarted();
      await statusBlocked;
      return { available: true, healthy: true, runId, workspaceKey };
    },
  };
  const blocking = createAuditServer({
    auditLedger: blockingLedger,
    runId: 'bounded-run',
    workspaceKey,
    maxConcurrentQueries: 1,
  });
  const blockingPort = await listenLocal(blocking.server, t);
  const first = httpRequest(
    blockingPort,
    '/v1/audit/status?runId=bounded-run',
  );
  await statusStarted;
  const rejected = await httpRequest(
    blockingPort,
    '/v1/audit/status?runId=bounded-run',
  );
  assert.equal(rejected.statusCode, 503);
  assert.equal(JSON.parse(rejected.body).error.code, 'AUDIT_BUSY');
  releaseStatus();
  assert.equal((await first).statusCode, 200);

  const rateLimited = createAuditServer({
    auditLedger: {
      async status(runId) {
        return { available: true, healthy: true, runId, workspaceKey };
      },
    },
    runId: 'rate-run',
    workspaceKey,
    queryRateCapacity: 1,
    queryRatePerSecond: 1,
    rateLimitNow: () => 0,
  });
  const ratePort = await listenLocal(rateLimited.server, t);
  assert.equal((await httpRequest(
    ratePort,
    '/v1/audit/status?runId=rate-run',
  )).statusCode, 200);
  const throttled = await httpRequest(
    ratePort,
    '/v1/audit/status?runId=rate-run',
  );
  assert.equal(throttled.statusCode, 429);
  assert.equal(throttled.headers['retry-after'], '1');
  assert.equal(JSON.parse(throttled.body).error.code, 'AUDIT_RATE_LIMITED');
});

test('audit-only server derives producer trust and protects host namespaces', async (t) => {
  const { ledger, run } = await ledgerFixture(t);
  const { createAuditServer } = await importModule('lib/guardd/audit-server.js');
  const producerToken = 'h'.repeat(43);
  const { server } = createAuditServer({
    auditLedger: ledger,
    runId: run.runId,
    workspaceKey: run.workspaceKey,
    hostProducerToken: producerToken,
  });
  const port = await listenLocal(server, t);
  const post = (body, token) => httpRequest(port, '/v1/audit/events', {
    method: 'POST',
    body: JSON.stringify(body),
    headers: token == null ? {} : { 'x-nosh-audit-producer-token': token },
  });

  const forged = await post(input(run, {
    source: 'notty.runner',
    producerTrust: 'host-authenticated',
  }));
  assert.equal(forged.statusCode, 201);
  assert.equal(JSON.parse(forged.body).producerTrust, 'runner-untrusted');

  for (const claim of [
    input(run, { source: 'codex.transcript' }),
    input(run, { eventType: 'network.http.request' }),
  ]) {
    const rejected = await post(claim);
    assert.equal(rejected.statusCode, 403);
    assert.equal(JSON.parse(rejected.body).error.code, 'AUDIT_PRODUCER_FORBIDDEN');
  }

  const invalidToken = await post(input(run, { source: 'notty.runner' }), 'x'.repeat(43));
  assert.equal(invalidToken.statusCode, 403);
  assert.equal(JSON.parse(invalidToken.body).error.code, 'AUDIT_PRODUCER_UNAUTHORIZED');

  const host = await post(input(run, {
    source: 'codex.transcript',
    eventType: 'source.discontinuity',
  }), producerToken);
  assert.equal(host.statusCode, 201);
  assert.equal(JSON.parse(host.body).producerTrust, 'host-authenticated');

  const events = (await ledger.events(run.runId, { limit: 10 })).events;
  assert.deepEqual(events.map((event) => event.producerTrust), [
    'runner-untrusted',
    'host-authenticated',
  ]);
});

test('audit-only server rejects oversized bodies and exports before buffering them', async (t) => {
  const { ledger, run } = await ledgerFixture(t);
  const { createAuditServer } = await importModule('lib/guardd/audit-server.js');
  await ledger.append(input(run));
  const { server } = createAuditServer({
    auditLedger: ledger,
    runId: run.runId,
    workspaceKey: run.workspaceKey,
    maxBodyBytes: 16,
    maxExportBytes: 1,
  });
  const port = await listenLocal(server, t);

  const oversized = await httpRequest(port, '/v1/audit/events', {
    method: 'POST',
    body: JSON.stringify(input(run)),
  });
  assert.equal(oversized.statusCode, 413);
  assert.equal(JSON.parse(oversized.body).error.code, 'AUDIT_EVENT_TOO_LARGE');

  const exportResponse = await httpRequest(
    port,
    `/v1/audit/export?runId=${encodeURIComponent(run.runId)}`,
  );
  assert.equal(exportResponse.statusCode, 413);
  assert.equal(JSON.parse(exportResponse.body).error.code, 'AUDIT_EXPORT_TOO_LARGE');

  const health = await httpRequest(
    port,
    `/v1/audit/health?runId=${encodeURIComponent(run.runId)}`,
  );
  assert.equal(health.statusCode, 200);
  assert.equal(JSON.parse(health.body).workspaceKey, run.workspaceKey);
});

test('aborted streaming exports release the expensive-query slot', async (t) => {
  const { createAuditServer } = await importModule('lib/guardd/audit-server.js');
  const workspaceKey = 'b'.repeat(64);
  const chunk = 'x'.repeat(1024 * 1024);
  let finishExport;
  const exportFinished = new Promise((resolve) => { finishExport = resolve; });
  const ledger = {
    async prepareExport() {
      return {
        byteLength: Buffer.byteLength(chunk) * 64,
        async * [Symbol.asyncIterator]() {
          try {
            for (let index = 0; index < 64; index += 1) yield chunk;
          } finally {
            finishExport();
          }
        },
      };
    },
    async status(runId) {
      return { available: true, healthy: true, runId, workspaceKey };
    },
  };
  const { server } = createAuditServer({
    auditLedger: ledger,
    runId: 'aborted-export-run',
    workspaceKey,
    maxConcurrentQueries: 1,
  });
  const port = await listenLocal(server, t);

  await abortHttpResponse(
    port,
    '/v1/audit/export?runId=aborted-export-run',
  );
  await exportFinished;
  await new Promise((resolve) => setImmediate(resolve));

  const status = await httpRequest(
    port,
    '/v1/audit/status?runId=aborted-export-run',
  );
  assert.equal(status.statusCode, 200);
});

test('audit-only server binds every route to one project and exposes no lifecycle API', async (t) => {
  const { ledger, run } = await ledgerFixture(t);
  const { GuardClient } = await importModule('lib/guardd/client.js');
  const { createAuditServer } = await importModule('lib/guardd/audit-server.js');
  const { server } = createAuditServer({
    auditLedger: ledger,
    runId: run.runId,
    workspaceKey: run.workspaceKey,
  });
  t.after(() => new Promise((resolve) => server.close(resolve)));
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  const { port } = server.address();
  const requestImpl = (options, callback) => {
    const forwarded = { ...options };
    delete forwarded.socketPath;
    return http.request({ ...forwarded, hostname: '127.0.0.1', port }, callback);
  };
  const client = new GuardClient({ socketPath: '/unused', requestImpl });
  await client.appendAuditEvent(input(run));
  const exported = await client.exportAudit(run.runId);
  assert.equal(JSON.parse(exported.split('\n', 1)[0]).kind, 'NoshAuditExportManifest');
  await assert.rejects(
    client.auditStatus('another-run'),
    (error) => error.code === 'AUDIT_RUN_MISMATCH' && error.statusCode === 403,
  );
  await assert.rejects(
    client.appendAuditEvent(input(run, { workspaceKey: 'e'.repeat(64) })),
    (error) => error.code === 'AUDIT_RUN_MISMATCH' && error.statusCode === 403,
  );
  await assert.rejects(
    client.listRuns(),
    (error) => error.code === 'AUDIT_NOT_FOUND' && error.statusCode === 404,
  );
});
