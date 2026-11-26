import fs from 'node:fs/promises';
import { constants } from 'node:fs';
import { createHash, randomUUID } from 'node:crypto';
import path from 'node:path';
import { importNetworkEvidence } from './audit-network-evidence.js';
import { reconcileInspection } from './inspection-reconciliation.js';
import { HTTP_EVIDENCE_MAX_LINE_BYTES, HTTP_EVIDENCE_MAX_RECORDS, validateHttpEvidenceRecord } from './http-evidence.js';
import { openManagedBurpCapture } from './burp-capture-manager.js';
import { startBurpArchiveViewer, stopBurpArchiveViewer } from './burp-archive-viewer.js';

const MAX_AGE = 7 * 24 * 60 * 60 * 1000;
const OWNER_LIMIT = 1024 ** 3;
const ownerOperations = new Map();
const ATTEMPT_ID = /^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/;
const HASH = /^sha256:[a-f0-9]{64}$/;
const MAX_BYTES = { 'flows.mitm': 256 * 1024 ** 2, 'debug.ndjson': 256 * 1024 ** 2,
  'http.ndjson': 128 * 1024 ** 2, 'http-partial.ndjson': 128 * 1024 ** 2 };

function withOwner(uid, operation) {
  const next = (ownerOperations.get(uid) || Promise.resolve()).catch(() => {}).then(operation);
  ownerOperations.set(uid, next);
  return next.finally(() => { if (ownerOperations.get(uid) === next) ownerOperations.delete(uid); });
}

function receiptPath(run) {
  return path.join(run.evidenceDir, 'inspection-artifacts.json');
}

function validTime(value) {
  return typeof value === 'string' && Number.isFinite(Date.parse(value))
    && new Date(value).toISOString() === value;
}

function validateReceipt(run, value) {
  if (!value || value.runId !== run.runId || value.ownerUid !== run.ownerUid || !Array.isArray(value.attempts)
      || value.attempts.length > 64) throw new Error('inspection artifact receipt identity mismatch');
  const ids = new Set();
  const paths = new Set();
  const directories = new Set();
  const base = path.join(run.evidenceDir, 'http-capture');
  for (const attempt of value.attempts) {
    if (!ATTEMPT_ID.test(attempt?.id ?? '') || ids.has(attempt.id) || !validTime(attempt.finalizedAt)
        || typeof attempt.imported !== 'boolean' || !Array.isArray(attempt.artifacts)
        || attempt.artifacts.length < 1 || attempt.artifacts.length > 4
        || (attempt.expiredAt !== undefined && !validTime(attempt.expiredAt))) throw new Error('invalid inspection attempt receipt');
    ids.add(attempt.id);
    let directory;
    for (const file of attempt.artifacts) {
      if (!file || !Object.hasOwn(MAX_BYTES, file.name) || typeof file.path !== 'string' || paths.has(file.path)
          || !Number.isSafeInteger(file.bytes) || file.bytes < 0 || file.bytes > MAX_BYTES[file.name]
          || !/^\d+$/.test(file.dev) || !/^\d+$/.test(file.ino) || !HASH.test(file.digest ?? '')) {
        throw new Error('invalid retained inspection artifact');
      }
      const parent = path.dirname(file.path);
      if ((parent !== base && parent !== path.join(base, 'attempt-' + attempt.id))
          || file.path !== path.join(parent, file.name) || (directory && directory !== parent)) {
        throw new Error('retained inspection artifact does not belong to its attempt');
      }
      directory = parent;
      paths.add(file.path);
    }
    if (directories.has(directory)) throw new Error('duplicate inspection attempt directory');
    directories.add(directory);
    const source = attempt.source;
    const evidence = attempt.artifacts.find(file => file.path === source?.path);
    if (!evidence || !['http.ndjson','http-partial.ndjson'].includes(evidence.name) || source.name !== 'http-evidence'
        || source.present !== true || source.required !== false || typeof source.complete !== 'boolean'
        || source.bytes !== evidence.bytes || source.hash !== evidence.digest || !Number.isSafeInteger(source.records)
        || source.records < 0 || source.records > 1_000_000) throw new Error('invalid inspection source receipt');
  }
  if (value.viewer !== undefined && (!value.viewer || value.viewer.captureId !== run.runId
      || !ATTEMPT_ID.test(value.viewer.attemptId ?? '') || !ids.has(value.viewer.archiveAttemptId)
      || (value.viewer.containerId !== null && !/^[a-f0-9]{64}$/.test(value.viewer.containerId ?? ''))
      || !value.attempts.find(entry => entry.id === value.viewer.archiveAttemptId && !entry.expiredAt
        && entry.artifacts.some(file => file.name === 'flows.mitm')))) throw new Error('inspection viewer receipt identity mismatch');
  return value;
}

async function readReceipt(run) {
  const file = receiptPath(run);
  let handle;
  try {
    handle = await fs.open(file, constants.O_RDONLY | constants.O_NOFOLLOW);
    const stat = await handle.stat();
    if (await fs.realpath(file) !== file || !stat.isFile() || stat.nlink !== 1 ||
        stat.uid !== process.geteuid() || stat.mode & 0o077 || stat.size > 1024 * 1024) {
      throw new Error('unsafe inspection artifact receipt');
    }
    const value = JSON.parse(await handle.readFile('utf8'));
    return validateReceipt(run, value);
  } catch (error) {
    if (error.code !== 'ENOENT') throw error;
    return { runId: run.runId, ownerUid: run.ownerUid, attempts: [] };
  } finally { await handle?.close(); }
}

async function saveReceipt(run, receipt) {
  validateReceipt(run, receipt);
  const file = receiptPath(run);
  const temp = file + '.' + randomUUID() + '.tmp';
  const handle = await fs.open(temp, 'wx', 0o600);
  try {
    await handle.writeFile(JSON.stringify(receipt));
    await handle.sync();
  } finally { await handle.close(); }
  await fs.rename(temp, file);
  const parent = await fs.open(run.evidenceDir, 'r');
  try { await parent.sync(); } finally { await parent.close(); }
}

async function trustedArtifact(run, file, name) {
  if (!Object.hasOwn(MAX_BYTES, name) || path.basename(file) !== name || !file.startsWith(run.evidenceDir + path.sep) ||
      await fs.realpath(file) !== file) throw new Error('inspection artifact escaped its run');
  const handle = await fs.open(file, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const stat = await handle.stat({ bigint: true });
    if (!stat.isFile() || stat.nlink !== 1n || stat.uid !== BigInt(process.geteuid())
        || stat.mode & 0o077n || stat.size > BigInt(MAX_BYTES[name])) throw new Error('unsafe inspection artifact');
    const bytes = Number(stat.size);
    const hash = createHash('sha256');
    const buffer = Buffer.allocUnsafe(Math.min(64 * 1024, bytes));
    for (let position = 0; position < bytes;) {
      const count = (await handle.read(buffer, 0, Math.min(buffer.length, bytes - position), position)).bytesRead;
      if (!count) throw new Error('inspection artifact ended while hashing');
      hash.update(buffer.subarray(0, count));
      position += count;
    }
    const after = await handle.stat({ bigint: true });
    if (after.ctimeNs !== stat.ctimeNs || after.size !== stat.size) throw new Error('inspection artifact changed while hashing');
    return { path: file, name, bytes, dev: String(stat.dev), ino: String(stat.ino), digest: 'sha256:' + hash.digest('hex') };
  } finally { await handle.close(); }
}

async function importAttempt(service, run, attempt) {
  return importNetworkEvidence({ run, auditLedger: service.auditLedger, evidence: { manifest: {
    runId: run.runId, generatedAt: attempt.finalizedAt, complete: attempt.source.complete,
    sources: [attempt.source],
  } } });
}

// Called only after Guard contains the exact collector. Preserve complete
// normalized records from a crash without synthesizing terminal statistics.
async function recoverPartial(run, evidence) {
  const file = path.join(path.dirname(evidence.path), 'http-partial.ndjson');
  const temp = file + '.' + randomUUID() + '.tmp';
  const input = await fs.open(evidence.path, constants.O_RDONLY | constants.O_NOFOLLOW);
  let output;
  let records = 0;
  let errors = 0;
  try {
    const stat = await input.stat({ bigint: true });
    if (String(stat.dev) !== evidence.dev || String(stat.ino) !== evidence.ino || Number(stat.size) !== evidence.bytes
        || evidence.bytes > MAX_BYTES['http.ndjson']) throw new Error('partial inspection file identity changed');
    const original = Buffer.allocUnsafe(evidence.bytes);
    for (let offset = 0; offset < original.length;) {
      const n = (await input.read(original, offset, original.length - offset, offset)).bytesRead;
      if (!n) throw new Error('partial inspection file truncated while reading');
      offset += n;
    }
    if ('sha256:' + createHash('sha256').update(original).digest('hex') !== evidence.digest) {
      throw new Error('partial inspection digest changed');
    }
    output = await fs.open(temp, 'wx', 0o600);
    const utf8 = new TextDecoder('utf-8', { fatal: true });
    let rows = 0;
    let bytes = 0;
    let batch = [];
    let batchBytes = 0;
    for (let start = 0; start < original.length;) {
      const end = original.indexOf(10, start);
      if (end === -1 || ++rows > HTTP_EVIDENCE_MAX_RECORDS) { errors++; break; }
      const line = original.subarray(start, end);
      start = end + 1;
      if (!line.length || line.length > HTTP_EVIDENCE_MAX_LINE_BYTES) { errors++; continue; }
      let record;
      try { record = validateHttpEvidenceRecord(JSON.parse(utf8.decode(line))); }
      catch { errors++; continue; }
      if (record.runId !== run.runId) throw new Error('partial inspection records mismatch run identity');
      if (record.captureAuthority !== 'managed' || record.provider !== 'mitmproxy' || record.captureMode !== 'managed-proxy') {
        errors++; continue;
      }
      if (record.recordKind === 'http-capture-stats') continue;
      const normalized = Buffer.from(JSON.stringify(record) + '\n');
      if (normalized.length > HTTP_EVIDENCE_MAX_LINE_BYTES || bytes + normalized.length > MAX_BYTES['http-partial.ndjson']) {
        errors++; break;
      }
      batch.push(normalized);
      bytes += normalized.length;
      batchBytes += normalized.length;
      records++;
      if (batchBytes >= 256 * 1024) {
        await output.writeFile(Buffer.concat(batch, batchBytes));
        batch = [];
        batchBytes = 0;
      }
    }
    if (batchBytes) await output.writeFile(Buffer.concat(batch, batchBytes));
    await output.sync();
    await output.close();
    output = null;
    await fs.rename(temp, file);
  } finally {
    await input.close();
    await output?.close();
    await fs.unlink(temp).catch(error => { if (error.code !== 'ENOENT') throw error; });
  }
  const artifact = await trustedArtifact(run, file, 'http-partial.ndjson');
  return { artifact, source: {
    present: true, complete: false, bytes: artifact.bytes, records,
    hash: artifact.digest, parseErrors: errors,
    completionMarker: 'inspection-collector-interrupted',
  } };
}

export function finalizeRuntimeInspectionEvidence(service, run, { session, result }) {
  return withOwner(run.ownerUid, async () => {
    const base = path.join(run.evidenceDir, 'http-capture');
    const sourceDir = path.dirname(session.evidencePath);
    if (!run.ordinaryInspection || session.runId !== run.runId || (result && !result.source?.present)
        || !ATTEMPT_ID.test(session.attemptId) || (sourceDir !== base && sourceDir !== path.join(base, 'attempt-' + session.attemptId))) {
      throw new Error('inspection source does not belong to this run');
    }
    const receipt = await readReceipt(run);
    let attempt = receipt.attempts.find(entry => entry.id === session.attemptId);
    if (!attempt) {
      let evidence;
      try { evidence = await trustedArtifact(run, session.evidencePath, 'http.ndjson'); }
      catch (error) { if (!result && error.code === 'ENOENT') return { source: null, summary: null }; throw error; }
      const artifacts = [evidence];
      let source = result?.source;
      if (!source) {
        const partial = await recoverPartial(run, evidence);
        source = partial.source;
        evidence = partial.artifact;
        artifacts.push(evidence);
      }
      const { bytes, hash, records, complete, lostEvents, parseErrors, completionMarker } = source;
      for (const [file, name] of [[session.flowPath, 'flows.mitm'], [session.debugPath, 'debug.ndjson']]) {
        if (!file || artifacts.some(item => item.path === file)) continue;
        try { artifacts.push(await trustedArtifact(run, file, name)); }
        catch (error) { if (result || error.code !== 'ENOENT') throw error; }
      }
      attempt = { id: session.attemptId, finalizedAt: new Date().toISOString(), artifacts, imported: false,
        source: { name: 'http-evidence', path: evidence.path, present: true, required: false,
          bytes, hash, records, complete, lostEvents, parseErrors, completionMarker } };
      receipt.attempts.push(attempt);
      await saveReceipt(run, receipt);
    }
    if (result && attempt.source.hash !== result.source.hash) throw new Error('inspection artifact changed after finalization');
    if (attempt.expiredAt && attempt.imported) return { source: attempt.source, summary: { appended: 0, expired: true } };
    const summary = await importAttempt(service, run, attempt);
    attempt.imported = true;
    await saveReceipt(run, receipt);
    return { source: attempt.source, summary };
  });
}

function terminal(run) {
  return Boolean(run.endedAt || run.stoppedAt || ['stopped', 'failed', 'quarantined', 'removed'].includes(run.status));
}

export function pruneRuntimeInspectionArtifacts(service, ownerUid, now = Date.now()) {
  return withOwner(ownerUid, async () => {
    const candidates = [];
    const failures = [];
    let used = 0;
    for (const run of await service.store.listRuns()) {
      if (!run.ordinaryInspection || run.ownerUid !== ownerUid) continue;
      let receipt;
      try { receipt = await readReceipt(run); }
      catch (error) { failures.push(run.runId + ': ' + error.message); continue; }
      for (const attempt of receipt.attempts) {
        if (attempt.expiredAt) continue;
        const bytes = attempt.artifacts.reduce((sum, file) => sum + file.bytes, 0);
        used += bytes;
        if (terminal(run) && attempt.imported && !receipt.viewer) {
          candidates.push({ run, attempt, receipt, bytes });
        }
      }
    }
    candidates.sort((a, b) => a.attempt.finalizedAt.localeCompare(b.attempt.finalizedAt));
    for (const { run, receipt, attempt, bytes } of candidates) {
      if (used <= OWNER_LIMIT && now - Date.parse(attempt.finalizedAt) <= MAX_AGE) break;
      const verified = [];
      let refused = false;
      for (const file of attempt.artifacts) {
        try {
          const current = await trustedArtifact(run, file.path, file.name);
          if (current.dev !== file.dev || current.ino !== file.ino || current.bytes !== file.bytes || current.digest !== file.digest) {
            throw new Error('retained inspection artifact identity changed');
          }
          verified.push(file.path);
        } catch (error) {
          if (error.code === 'ENOENT') continue;
          failures.push(run.runId + ': ' + error.message);
          refused = true;
          break;
        }
      }
      if (refused) continue;
      try {
        for (const file of verified) await fs.unlink(file);
        attempt.expiredAt = new Date(now).toISOString();
        await saveReceipt(run, receipt);
      } catch (error) { failures.push(run.runId + ': ' + error.message); continue; }
      used -= bytes;
    }
    if (failures.length) throw new Error('inspection retention needs attention: ' + failures.slice(0, 8).join(', '));
  });
}

function publicCapture(run, receipt) {
  const archive = receipt.attempts.some(item => !item.expiredAt && item.artifacts.some(f => f.name === 'flows.mitm'));
  return { captureId: run.runId, ownerUid: run.ownerUid, workspace: run.workdir, phase: run.workload,
    provider: run.runtimeInspection.provider, failureMode: run.runtimeInspection.failureMode, runtimeInspection: true,
    stopped: terminal(run), state: run.httpCapture?.status || run.status, gaps: run.httpCapture?.gaps || [],
    intervals: run.httpCapture?.intervals || [], archiveAvailable: archive,
    attempts: receipt.attempts.map(attempt => ({ attemptId: attempt.id, finalizedAt: attempt.finalizedAt,
      expiredAt: attempt.expiredAt || null, archiveAvailable: !attempt.expiredAt && attempt.artifacts.some(file => file.name === 'flows.mitm') })),
    ...(receipt.viewer ? { viewer: { containerId: receipt.viewer.containerId } } : {}) };
}

export async function listRuntimeInspections(service, input) {
  const runs = (await service.store.listRuns()).filter(run => run.ordinaryInspection &&
    (input.allOwners === true || run.ownerUid === input.ownerUid));
  const captures = [];
  for (const run of runs) captures.push(publicCapture(run, await readReceipt(run)));
  return captures;
}

export async function runtimeCaptureAction(service, action, input) {
  const run = await service.store.readRun(input.captureId);
  if (!run.ordinaryInspection || !Number.isSafeInteger(input.ownerUid) || run.ownerUid !== input.ownerUid) {
    throw new Error('inspection does not belong to the invoking owner');
  }
  if (action === 'stop' && !terminal(run)) {
    await service.inspectionAction('stop', { captureId: run.runId, ownerUid: run.ownerUid });
    return runtimeCaptureAction(service, 'status', input);
  }
  return withOwner(run.ownerUid, async () => {
    const receipt = await readReceipt(run);
    if (action === 'status') return publicCapture(run, receipt);
    if (action === 'reconcile') {
      for (const attempt of receipt.attempts.filter(item => !item.imported)) {
        await importAttempt(service, run, attempt);
        attempt.imported = true;
        await saveReceipt(run, receipt);
      }
      return service.auditLedger.withRunLock(run.runId, async () => {
        const snapshot = await service.auditLedger.verifyRun(run.runId);
        return { ...reconcileInspection(run, snapshot.records, input.packetSummary), ledgerHead: snapshot.durableHeadSequence };
      });
    }
    if (action === 'stop') {
      if (receipt.viewer) {
        await stopBurpArchiveViewer(receipt);
        delete receipt.viewer;
        await saveReceipt(run, receipt);
      }
      return publicCapture(run, receipt);
    }
    if (action !== 'open') throw new Error('unknown inspection operation');
    if (!input.attemptId && !terminal(run) && run.runtimeInspection.provider === 'burp' && run.inspectionSession?.captureId) {
      return openManagedBurpCapture(run.inspectionSession.captureId, { ownerUid: run.ownerUid });
    }
    if (input.attemptId !== undefined && !ATTEMPT_ID.test(input.attemptId)) throw new Error('invalid inspection archive attempt ID');
    const attempt = receipt.attempts.findLast(item => !item.expiredAt && (!input.attemptId || item.id === input.attemptId)
      && item.artifacts.some(file => file.name === 'flows.mitm'));
    const artifact = attempt?.artifacts.find(file => file.name === 'flows.mitm');
    if (!terminal(run) || !artifact) throw new Error('No finalized retained flow archive is available. Use capture reconcile to view metadata.');
    const current = await trustedArtifact(run, artifact.path, 'flows.mitm');
    if (current.dev !== artifact.dev || current.ino !== artifact.ino || current.bytes !== artifact.bytes || current.digest !== artifact.digest) {
      throw new Error('retained flow archive identity changed');
    }
    if (receipt.viewer && receipt.viewer.archiveAttemptId !== attempt.id) {
      await stopBurpArchiveViewer(receipt);
      delete receipt.viewer;
      await saveReceipt(run, receipt);
    }
    const saveViewer = async viewer => {
      receipt.viewer = { ...viewer, archiveAttemptId: attempt.id };
      await saveReceipt(run, receipt);
    };
    try {
      const result = await startBurpArchiveViewer({ captureId: run.runId, archiveAttemptId: attempt.id,
        flowPath: artifact.path, viewer: receipt.viewer }, { onViewerPreparing: saveViewer, onViewerAllocated: saveViewer });
      return { viewer: 'mitmproxy', url: result.url };
    } catch (error) {
      if (error.viewer) await saveViewer(error.viewer);
      throw error;
    }
  });
}
