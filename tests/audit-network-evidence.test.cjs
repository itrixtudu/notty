const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');

async function loadModule() {
  return import('../lib/guardd/audit-network-evidence.js');
}

function digest(bytes) {
  return `sha256:${crypto.createHash('sha256').update(bytes).digest('hex')}`;
}

test('imports redacted request/response metadata with stable trace IDs', async () => {
  const { importNetworkEvidence } = await loadModule();
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'notty-network-audit-'));
  const lines = [
    {
      recordKind: 'http-request',
      observedAt: '2026-10-12T12:00:00.000Z',
      method: 'POST',
      hostname: 'example.test',
      displayUrl: 'https://example.test/upload?token=%3Credacted%3E',
      requestBodyDigest: `sha256:${'a'.repeat(64)}`,
      authorization: 'Bearer do-not-copy',
      headers: { cookie: 'do-not-copy' },
    },
    {
      recordKind: 'http-response',
      observedAt: '2026-10-12T12:00:01.000Z',
      status: 201,
      bodyDigest: `sha256:${'b'.repeat(64)}`,
      bodyBytes: 42,
      body: 'do-not-copy',
    },
  ];
  const bytes = Buffer.from(`${lines.map(JSON.stringify).join('\n')}\n`);
  const sourcePath = path.join(root, 'http.jsonl');
  await fs.writeFile(sourcePath, bytes, { mode: 0o600 });
  const emitted = [];
  const run = {
    runId: 'run-1',
    workspaceKey: 'c'.repeat(64),
    evidenceDir: root,
  };
  const evidence = {
    manifestPath: path.join(root, 'evidence-manifest.json'),
    manifest: {
      runId: run.runId,
      generatedAt: '2026-10-12T12:01:00.000Z',
      endedAt: '2026-10-12T12:01:00.000Z',
      complete: true,
      sources: [{
        name: 'http-evidence',
        path: sourcePath,
        present: true,
        required: true,
        complete: true,
        bytes: bytes.length,
        records: 2,
        hash: digest(bytes),
        lostEvents: 0,
        parseErrors: 0,
        completionMarker: 'complete',
      }],
    },
  };

  const result = await importNetworkEvidence({
    run,
    evidence,
    appendEvent: async (event) => emitted.push(event),
  });

  assert.equal(result.records, 2);
  assert.deepEqual(
    emitted.map((event) => event.eventType),
    [
      'network.source.coverage',
      'network.http.request',
      'network.http.response',
      'network.source.discontinuity',
      'network.source.discontinuity',
      'network.capture.incomplete',
    ],
  );
  assert.equal(emitted[1].payload.authorization, undefined);
  assert.equal(emitted[1].payload.headers, undefined);
  assert.equal(emitted[2].payload.body, undefined);
  assert.match(emitted[1].traceId, /^net-[a-f0-9]{64}$/);
  assert.deepEqual(emitted.at(-1).payload.missingLayers, ['dns', 'transport']);
  assert.equal(emitted.at(-1).payload.securityEvidenceComplete, true);
  assert.equal(emitted.at(-1).payload.auditCoverageComplete, false);
});

test('rejects evidence changed after manifest finalization before record import', async () => {
  const { importNetworkEvidence } = await loadModule();
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'notty-network-audit-'));
  const sourcePath = path.join(root, 'managed_dns.jsonl');
  const original = Buffer.from(`${JSON.stringify({ source: 'managed_dns', type: 'query', qname: 'example.test' })}\n`);
  await fs.writeFile(sourcePath, original, { mode: 0o600 });
  const run = { runId: 'run-2', workspaceKey: 'd'.repeat(64), evidenceDir: root };
  const evidence = {
    manifest: {
      runId: run.runId,
      generatedAt: '2026-10-12T12:00:00.000Z',
      complete: true,
      sources: [{
        name: 'managed_dns', path: sourcePath, present: true, required: true,
        complete: true, records: 1, bytes: original.length, hash: digest(original),
      }],
    },
  };
  await fs.appendFile(sourcePath, `${JSON.stringify({ source: 'managed_dns', type: 'answer' })}\n`);
  const emitted = [];
  await assert.rejects(
    importNetworkEvidence({ run, evidence, appendEvent: async (event) => emitted.push(event) }),
    /digest changed after finalization/,
  );
  assert.deepEqual(emitted, []);
});

test('rejects finalized network record-count drift before claiming coverage', async () => {
  const { importNetworkEvidence } = await loadModule();
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'notty-network-audit-'));
  const sourcePath = path.join(root, 'managed_dns.jsonl');
  const bytes = Buffer.from(`${JSON.stringify({
    source: 'managed_dns', type: 'query', qname: 'example.test',
  })}\n`);
  await fs.writeFile(sourcePath, bytes, { mode: 0o600 });
  const run = { runId: 'run-count-drift', workspaceKey: 'f'.repeat(64), evidenceDir: root };
  const evidence = {
    manifest: {
      runId: run.runId,
      generatedAt: '2026-10-12T12:00:00.000Z',
      complete: true,
      sources: [{
        name: 'managed_dns', path: sourcePath, present: true, required: true,
        complete: true, records: 2, bytes: bytes.length, hash: digest(bytes),
      }],
    },
  };
  const emitted = [];

  await assert.rejects(
    importNetworkEvidence({ run, evidence, appendEvent: async (event) => emitted.push(event) }),
    /record count changed after finalization/,
  );
  assert.deepEqual(emitted, []);
});

test('rejects malformed UTF-8 before claiming network coverage', async () => {
  const { importNetworkEvidence } = await loadModule();
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'notty-network-audit-'));
  const sourcePath = path.join(root, 'managed_dns.jsonl');
  const bytes = Buffer.concat([
    Buffer.from('{"source":"managed_dns","type":"query","qname":"'),
    Buffer.from([0xff]),
    Buffer.from('"}\n'),
  ]);
  await fs.writeFile(sourcePath, bytes, { mode: 0o600 });
  const run = { runId: 'run-invalid-utf8', workspaceKey: '1'.repeat(64), evidenceDir: root };
  const evidence = {
    manifest: {
      runId: run.runId,
      generatedAt: '2026-10-12T12:00:00.000Z',
      complete: true,
      sources: [{
        name: 'managed_dns', path: sourcePath, present: true, required: true,
        complete: true, records: 1, bytes: bytes.length, hash: digest(bytes),
      }],
    },
  };
  const emitted = [];

  await assert.rejects(
    importNetworkEvidence({ run, evidence, appendEvent: async (event) => emitted.push(event) }),
    /not valid UTF-8/,
  );
  assert.deepEqual(emitted, []);
});

test('rejects network evidence reached through a path escaping the run directory', async () => {
  const { importNetworkEvidence } = await loadModule();
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'notty-network-audit-'));
  const outside = await fs.mkdtemp(path.join(os.tmpdir(), 'notty-network-audit-outside-'));
  const bytes = Buffer.from('{"source":"managed_dns","type":"query"}\n');
  await fs.writeFile(path.join(outside, 'managed_dns.jsonl'), bytes, { mode: 0o600 });
  await fs.symlink(outside, path.join(root, 'linked-evidence'));
  const sourcePath = path.join(root, 'linked-evidence', 'managed_dns.jsonl');
  const run = { runId: 'run-path-escape', workspaceKey: '2'.repeat(64), evidenceDir: root };
  const evidence = {
    manifest: {
      runId: run.runId,
      generatedAt: '2026-10-12T12:00:00.000Z',
      complete: true,
      sources: [{
        name: 'managed_dns', path: sourcePath, present: true, required: true,
        complete: true, records: 1, bytes: bytes.length, hash: digest(bytes),
      }],
    },
  };
  const emitted = [];

  await assert.rejects(
    importNetworkEvidence({ run, evidence, appendEvent: async (event) => emitted.push(event) }),
    /escapes its run directory/,
  );
  assert.deepEqual(emitted, []);
});

test('rejects present network evidence with missing attestations before claiming coverage', async () => {
  const { importNetworkEvidence } = await loadModule();
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'notty-network-audit-'));
  const sourcePath = path.join(root, 'managed_dns.jsonl');
  const bytes = Buffer.from(`${JSON.stringify({
    source: 'managed_dns', type: 'query', qname: 'example.test',
  })}\n`);
  await fs.writeFile(sourcePath, bytes, { mode: 0o600 });
  const run = { runId: 'run-missing-attestation', workspaceKey: 'a'.repeat(64), evidenceDir: root };
  const completeDescriptor = {
    name: 'managed_dns', path: sourcePath, present: true, required: true,
    complete: true, records: 1, bytes: bytes.length, hash: digest(bytes),
  };

  for (const field of ['hash', 'bytes', 'records']) {
    const descriptor = { ...completeDescriptor };
    delete descriptor[field];
    const emitted = [];
    await assert.rejects(
      importNetworkEvidence({
        run,
        evidence: {
          manifest: {
            runId: run.runId,
            generatedAt: '2026-10-12T12:00:00.000Z',
            complete: true,
            sources: [descriptor],
          },
        },
        appendEvent: async (event) => emitted.push(event),
      }),
      new RegExp(`network evidence ${field === 'hash' ? 'digest' : `${field.slice(0, -1)} count`} is missing or invalid`),
    );
    assert.deepEqual(emitted, []);
  }
});

test('absent optional descriptors remain explicit audit coverage gaps', async () => {
  const { importNetworkEvidence } = await loadModule();
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'notty-network-audit-'));
  const run = { runId: 'run-optional-gaps', workspaceKey: 'e'.repeat(64), evidenceDir: root };
  const evidence = {
    manifestPath: path.join(root, 'evidence-manifest.json'),
    manifest: {
      runId: run.runId,
      generatedAt: '2026-10-12T12:00:00.000Z',
      complete: true,
      sources: [
        { name: 'managed_dns', path: null, present: false, required: false, complete: true },
        { name: 'nosh-l4', path: null, present: false, required: false, complete: true },
        { name: 'http-evidence', path: null, present: false, required: false, complete: true },
      ],
    },
  };
  const emitted = [];

  const result = await importNetworkEvidence({
    run,
    evidence,
    appendEvent: async (event) => emitted.push(event),
  });

  assert.equal(result.sources, 0);
  assert.ok(result.gaps >= 3);
  assert.equal(
    emitted.filter((event) => event.eventType === 'network.source.coverage').length,
    0,
  );
  const completion = emitted.at(-1);
  assert.equal(completion.eventType, 'network.capture.incomplete');
  assert.equal(completion.payload.auditCoverageComplete, false);
  assert.deepEqual(completion.payload.missingLayers, ['dns', 'transport', 'http']);
});
