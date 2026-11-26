const assert = require('node:assert/strict');
const { createHash } = require('node:crypto');
const fs = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');

const hash = value => 'sha256:' + createHash('sha256').update(value).digest('hex');
const at = '2026-10-01T10:00:00.000Z';

test('signed ledger import, report, owner isolation and private artifact expiry', async t => {
  const { AuditLedger } = await import('../lib/guardd/audit-ledger.js');
  const { finalizeRuntimeInspectionEvidence, runtimeCaptureAction, pruneRuntimeInspectionArtifacts } =
    await import('../lib/guardd/runtime-inspection-evidence.js');
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'inspection-report-'));
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  const workspace = path.join(root, 'workspace');
  await fs.mkdir(workspace);
  const stat = await fs.stat(workspace, { bigint: true });
  const run = { runId: 'inspection-01', ordinaryInspection: true, ownerUid: process.getuid(),
    workdir: workspace, workspaceKey: createHash('sha256').update(workspace).digest('hex'),
    workspaceIdentity: { dev: String(stat.dev), ino: String(stat.ino) }, evidenceDir: path.join(root, 'evidence'),
    status: 'stopped', httpCapture: { status: 'complete' }, runtimeInspection: { provider: 'mitmproxy' } };
  await fs.mkdir(run.evidenceDir);
  const auditLedger = new AuditLedger({ stateDir: root, runResolver: async () => run });
  await auditLedger.initialize();
  const service = { auditLedger, store: { listRuns: async () => [run], readRun: async () => run } };
  await auditLedger.append({ runId: run.runId, source: 'codex.transcript', eventType: 'tool.request',
    observedAt: at, traceId: 'call-1', sessionId: 'session-1', payload: { arguments: JSON.stringify({
      method: 'GET', url: 'https://example.test/a?token=PRIVATE-SENTINEL', requestBodyDigest: hash('different'),
      body: 'PRIVATE-SENTINEL', headers: { 'X-Custom': 'PRIVATE-SENTINEL' },
    }) } });
  const record = { runId: run.runId, recordKind: 'http-request', exchangeId: hash('exchange'),
    observedAt: at, method: 'GET', scheme: 'https', hostname: 'example.test', port: 443,
    requestBodyDigest: hash(''), requestTargetDigest: hash('/a?token=PRIVATE-SENTINEL'),
    displayUrl: 'https://example.test/a?token=%3Credacted%3E' };
  const bytes = Buffer.from(JSON.stringify(record) + '\n');
  const collector = path.join(run.evidenceDir, 'http-capture');
  await fs.mkdir(collector, { mode: 0o700 });
  const session = { runId: run.runId, attemptId: '11111111-1111-4111-a111-111111111111',
    evidencePath: path.join(collector, 'http.ndjson'), flowPath: path.join(collector, 'flows.mitm') };
  await fs.writeFile(session.flowPath, 'private', { mode: 0o600 });
  await fs.writeFile(session.evidencePath, bytes, { mode: 0o600 });
  const result = { source: { bytes: bytes.length, hash: hash(bytes), records: 1, complete: true, present: true } };
  const finish = () => finalizeRuntimeInspectionEvidence(service, run, { session, result });
  assert.equal((await finish()).summary.records, 1);
  assert.equal((await finish()).summary.appended, 0);
  const input = { captureId: run.runId, ownerUid: run.ownerUid };
  const inventory = await runtimeCaptureAction(service, 'status', input);
  assert.equal(inventory.attempts[0].attemptId, session.attemptId);
  await fs.writeFile(session.flowPath, 'changed');
  await assert.rejects(runtimeCaptureAction(service, 'open', { ...input, attemptId: session.attemptId }), /identity changed/);
  await fs.writeFile(session.flowPath, 'private');
  const file = path.join(run.evidenceDir, 'inspection-artifacts.json');
  const initial = await fs.readFile(file);
  const fake = JSON.parse(initial);
  fake.viewer = { captureId: 'another-owner', attemptId: '22222222-2222-4222-a222-222222222222',
    containerId: 'c'.repeat(64), archiveAttemptId: session.attemptId };
  await fs.writeFile(file, JSON.stringify(fake));
  await assert.rejects(runtimeCaptureAction(service, 'stop', input), /viewer receipt identity mismatch/);
  delete fake.viewer;
  fake.attempts[0].artifacts[1].path = path.join(run.evidenceDir, 'unrelated-file');
  fake.attempts[0].artifacts[1].name = 'unrelated-file';
  await fs.writeFile(file, JSON.stringify(fake));
  await assert.rejects(pruneRuntimeInspectionArtifacts(service, run.ownerUid, Date.now() + 8 * 86400000),
    /invalid retained inspection artifact/);
  await fs.writeFile(file, initial);
  await assert.rejects(runtimeCaptureAction(service, 'open', { ...input,
    attemptId: '22222222-2222-4222-a222-222222222222' }), /No finalized/);
  const report = await runtimeCaptureAction(service, 'reconcile', input);
  assert.doesNotMatch(JSON.stringify((await auditLedger.events(run.runId)).events), /PRIVATE-SENTINEL/);
  assert.equal(report.counts.matched, 1);
  assert.equal(report.counts.bodyMismatch, 1);
  assert.equal(report.rows[0].declaredIntents[0].callId, 'call-1');
  assert.doesNotMatch(JSON.stringify(report), /PRIVATE-SENTINEL/);
  await assert.rejects(runtimeCaptureAction(service, 'reconcile', { ...input, ownerUid: run.ownerUid + 1 }), /owner/);
  await pruneRuntimeInspectionArtifacts(service, run.ownerUid, Date.now() + 8 * 86400000);
  await assert.rejects(fs.stat(session.evidencePath), { code: 'ENOENT' });
  assert.deepEqual(await runtimeCaptureAction(service, 'reconcile', input), report);
  assert.equal((await finish()).summary.expired, true);

  const { HTTP_EVIDENCE_MAX_LINE_BYTES, createHttpRequestEvidence } = await import('../lib/guardd/http-evidence.js');
  const nextId = '22222222-2222-4222-a222-222222222222';
  const later = path.join(collector, 'attempt-' + nextId);
  await fs.mkdir(later, { mode: 0o700 });
  const interrupted = { runId: run.runId, attemptId: nextId, evidencePath: path.join(later, 'http.ndjson') };
  const common = { runId: run.runId, observedAt: at, method: 'POST', url: 'http://fixture.test/', requestBody: Buffer.alloc(0) };
  const managed = createHttpRequestEvidence({ ...common, provider: 'mitmproxy',
    clientAddress: '172.18.0.3', clientPort: 1234, proxyAddress: '172.18.0.2', proxyPort: 8080 });
  const imported = createHttpRequestEvidence({ ...common, provider: 'burp-har', captureAuthority: 'review-only' });
  await fs.writeFile(interrupted.evidencePath, Buffer.concat([
    Buffer.alloc(HTTP_EVIDENCE_MAX_LINE_BYTES + 1, 65), Buffer.from([10,255,10]),
    Buffer.from(JSON.stringify(imported) + '\n' + JSON.stringify(managed) + '\n{"incomplete":'),
  ]), { mode: 0o600 });
  const partial = await finalizeRuntimeInspectionEvidence(service, run, { session: interrupted, result: null });
  assert.equal(partial.source.records, 1);
  assert.equal(partial.source.complete, false);
  assert.equal(partial.source.parseErrors, 4);
  assert.deepEqual(JSON.parse(await fs.readFile(partial.source.path)), managed);
});

test('reconciliation distinguishes ambiguous intent, source trust, unresolved gaps and Burp traffic', async () => {
  const { reconcileInspection } = await import('../lib/guardd/inspection-reconciliation.js');
  const run = { runId: 'a', workspaceKey: 'b', httpCapture: { gaps: ['collector-unavailable'] },
    runtimeInspection: { provider: 'burp' } };
  const common = { runId: run.runId, project: { workspaceKey: run.workspaceKey }, observedAt: at };
  const event = { ...common, source: 'codex.transcript', eventType: 'tool.request',
    payload: { arguments: { url: 'http://example.test/request', method: 'POST' } } };
  const request = { ...common, eventId: 'http-1', source: 'guard.network', eventType: 'network.http.request',
    producerTrust: 'host-internal', payload: { recordKind: 'http-request', evidenceSource: 'http-evidence',
      exchangeId: 'ex-1', hostname: 'example.test', port: 80, scheme: 'http', method: 'POST',
      requestTargetDigest: hash('/request'), observedAt: at, clientAddress: '192.0.2.8',
      clientPort: 9933, proxyAddress: '192.0.2.10', proxyPort: 8080 } };
  const summary = { runId: run.runId, workspaceKey: run.workspaceKey, interface: 'br-example', leg: 'burp-to-recorder',
    packets: [{ protocol: 'tcp', sourceAddress: '192.0.2.8', sourcePort: 9933, destinationAddress: '192.0.2.10',
      destinationPort: 8080, timestamp: at }] };
  const report = reconcileInspection(run, [
    { ...event, eventId: 'intent-a' }, { ...event, eventId: 'intent-b' }, request,
    { ...request, eventId: 'repeated', payload: { ...request.payload, exchangeId: 'ex-2' } },
    { ...request, producerTrust: 'runner-untrusted', payload: { ...request.payload, exchangeId: 'forged' } },
    { ...event, eventId: 'earlier', observedAt: '2026-10-01T09:00:00.000Z' },
  ], summary);
  assert.equal(report.counts.ambiguous, 2);
  assert.equal(report.counts.intentOnly, 1);
  assert.equal(report.rows[1].repeatedTargetAfter, 'ex-1');
  assert.equal(report.observationLeg, 'burp-to-recorder');
  assert.equal(report.rows[0].transportEvents[0].source, 'supplied-packet-summary');
  assert.throws(() => reconcileInspection(run, [request], { ...summary, leg: 'workload-to-proxy' }), /binding/);
  const outcome = reconcileInspection(run, [
    { ...event, eventId: 'intent-a', traceId: 'call-id', sessionId: 'session-a' },
    { ...event, eventId: 'result-a', eventType: 'tool.result', traceId: 'call-id', sessionId: 'session-a',
      payload: { result: { responseBodyDigest: hash('expected'), representation: 'http-entity' } } },
    request,
    { ...request, eventId: 'response-a', eventType: 'network.http.response', payload: {
      ...request.payload, recordKind: 'http-response', bodyDigest: hash('observed'), bodyComplete: true } },
  ]);
  assert.equal(outcome.counts.bodyMismatch, 1);
  assert.equal(outcome.rows[0].toolResultEventId, 'result-a');
  assert.equal(outcome.rows[0].responseBodyMismatch, true);
  assert.deepEqual(report.gaps, ['collector-unavailable']);
  assert.throws(() => reconcileInspection(run, [{ ...request, runId: 'other' }]), /workspace/);
});
