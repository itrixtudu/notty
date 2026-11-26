import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import { constants as fsConstants } from 'node:fs';
import path from 'node:path';
import { TextDecoder } from 'node:util';

import {
  AUDIT_CHECKPOINT_PAYLOAD_TYPE,
  AUDIT_EXPORT_MANIFEST_KIND,
  AUDIT_SEGMENT_SEAL_PAYLOAD_TYPE,
  auditCheckpointStatement,
  auditSegmentSealStatement,
  canonicalJsonLine,
  createAuditRecord,
  normalizeAuditInput,
  validateRunId,
  validateWorkspaceKey,
  verifyAuditRecord,
} from '../audit/record.js';
import {
  auditPayloadChunkSummary,
  consumeAuditPayloadRecord,
  verifyAuditPayloadChunks,
} from '../audit/payload-chunks.js';
import { inspectionAuditPayload, redactAuditValue } from '../auditClient.js';
import { jcsCanonicalize, sha256Digest } from '../guard/review/jcs.js';
import {
  createDsseEnvelope,
  ed25519KeyId,
  generateEd25519KeyPair,
  verifyDsseEnvelope,
} from '../guard/review/signing.js';

const DEFAULT_SEGMENT_RECORDS = 1_000;
const DEFAULT_SEGMENT_BYTES = 64 * 1024 * 1024;
const DEFAULT_MAX_RUN_BYTES = 256 * 1024 * 1024;
const DEFAULT_MAX_EXPORT_BYTES = 384 * 1024 * 1024;
const DEFAULT_MAX_EVENT_PAGE_BYTES = 8 * 1024 * 1024;
const MAX_SEGMENT_BYTES = 256 * 1024 * 1024;
const MAX_CHECKPOINT_BYTES = 256 * 1024 * 1024;
const MAX_SEAL_BYTES = 1024 * 1024;
const MAX_HEAD_BYTES = 64 * 1024;
const MAX_PENDING_APPEND_BYTES = 8 * 1024 * 1024;
const AUDIT_APPEND_INTENT_PAYLOAD_TYPE = 'application/vnd.nosh.audit.append-intent.v1+json';
const PENDING_APPEND_NAME = 'pending-append.dsse.json';
const PENDING_APPEND_TEMP_PATTERN = /^pending-append\.dsse\.json\.\d+\.[a-f0-9-]+\.tmp$/;
const HEAD_TEMP_PATTERN = /^head\.json\.\d+\.[a-f0-9-]+\.tmp$/;
const SEGMENT_PATTERN = /^(\d{6})\.events\.jsonl$/;
const INDEX_PATTERN = /^audit\/[a-f0-9]{64}\/sessions\/\d{4}\/\d{2}\/\d{2}\/[A-Za-z0-9_.-]{1,255}$/;
const STRICT_UTF8_DECODER = new TextDecoder('utf-8', { fatal: true });

function auditError(message, code = 'AUDIT_INTEGRITY_FAILURE', statusCode = 409) {
  const error = new Error(message);
  error.code = code;
  error.statusCode = statusCode;
  return error;
}

function integrityError(error) {
  if (String(error.code || '').startsWith('AUDIT_')) {
    return error;
  }
  if (error.code === 'ENOENT') {
    return auditError('audit ledger evidence is missing');
  }
  error.code = 'AUDIT_INTEGRITY_FAILURE';
  error.statusCode = 409;
  return error;
}

function currentUid() {
  return typeof process.geteuid === 'function' ? process.geteuid() : null;
}

async function secureDirectory(directory, options = {}) {
  const expectedMode = options.mode ?? 0o700;
  let created = false;
  try {
    await fs.mkdir(directory, { mode: expectedMode });
    created = true;
  } catch (error) {
    if (error.code !== 'EEXIST') throw error;
  }
  const stat = await fs.lstat(directory);
  if (!stat.isDirectory() || stat.isSymbolicLink()) {
    throw new Error(`audit path is not a real directory: ${directory}`);
  }
  const uid = currentUid();
  if (uid != null && stat.uid !== uid) {
    throw new Error(`audit directory must be owned by uid ${uid}: ${directory}`);
  }
  if ((stat.mode & 0o7777) !== expectedMode) {
    if (!created) {
      throw new Error(
        `audit directory mode must be ${expectedMode.toString(8)}: ${directory}`,
      );
    }
    await fs.chmod(directory, expectedMode);
  }
  if (created) {
    await syncDirectory(directory);
    await syncDirectory(path.dirname(directory));
  }
  return created;
}

async function secureDirectoryTree(root, segments) {
  let current = root;
  for (const segment of segments) {
    current = path.join(current, segment);
    await secureDirectory(current);
  }
  return current;
}

async function syncDirectory(directory) {
  const handle = await fs.open(
    directory,
    fsConstants.O_RDONLY | (fsConstants.O_DIRECTORY || 0),
  );
  try {
    await handle.sync();
  } finally {
    await handle.close();
  }
}

async function readStableFileHandle(handle, before, label) {
  const bytes = Buffer.alloc(before.size);
  let offset = 0;
  while (offset < bytes.length) {
    const { bytesRead } = await handle.read(
      bytes,
      offset,
      bytes.length - offset,
      offset,
    );
    if (bytesRead === 0) {
      throw auditError(`${label} was truncated while being read`);
    }
    offset += bytesRead;
  }
  const overflow = Buffer.alloc(1);
  const { bytesRead: overflowBytes } = await handle.read(
    overflow,
    0,
    1,
    before.size,
  );
  const after = await handle.stat();
  if (
    overflowBytes !== 0
    || after.dev !== before.dev
    || after.ino !== before.ino
    || after.size !== before.size
    || after.nlink !== before.nlink
    || after.mode !== before.mode
    || after.uid !== before.uid
    || after.mtimeMs !== before.mtimeMs
    || after.ctimeMs !== before.ctimeMs
  ) {
    throw auditError(`${label} changed while being read`);
  }
  return bytes;
}

async function recoverAtomicLink(filePath, handle, stat) {
  const directory = path.dirname(filePath);
  const basename = path.basename(filePath);
  const matches = [];
  for (const entry of await fs.readdir(directory, { withFileTypes: true })) {
    if (
      !entry.isFile()
      || !entry.name.startsWith(`${basename}.`)
      || !/^\d+\.[a-f0-9-]+\.tmp$/.test(entry.name.slice(basename.length + 1))
    ) {
      continue;
    }
    const candidatePath = path.join(directory, entry.name);
    const candidate = await fs.lstat(candidatePath);
    if (candidate.dev === stat.dev && candidate.ino === stat.ino) {
      matches.push(candidatePath);
    }
  }
  if (matches.length !== 1) {
    throw auditError('audit atomic file has an unexpected hard link');
  }
  await fs.unlink(matches[0]);
  await syncDirectory(directory);
  const recovered = await handle.stat();
  if (recovered.nlink !== 1) {
    throw auditError('audit atomic file link recovery failed');
  }
  return recovered;
}

function normalizedFileIdentity(stat) {
  return {
    dev: String(stat.dev),
    ino: String(stat.ino),
    size: Number(stat.size),
    uid: String(stat.uid),
    mode: Number(stat.mode & 0o7777n),
    nlink: Number(stat.nlink),
    mtimeNs: String(stat.mtimeNs),
    ctimeNs: String(stat.ctimeNs),
  };
}

async function secureHandleIdentity(handle, filePath, maximumBytes) {
  const stat = await handle.stat({ bigint: true });
  const current = await fs.lstat(filePath, { bigint: true });
  const uid = currentUid();
  if (
    !stat.isFile()
    || stat.nlink !== 1n
    || (uid != null && stat.uid !== BigInt(uid))
    || (stat.mode & 0o7777n) !== 0o600n
    || stat.size > BigInt(maximumBytes)
    || !current.isFile()
    || current.isSymbolicLink()
    || current.dev !== stat.dev
    || current.ino !== stat.ino
    || current.size !== stat.size
    || current.uid !== stat.uid
    || current.mode !== stat.mode
    || current.nlink !== stat.nlink
    || current.mtimeNs !== stat.mtimeNs
    || current.ctimeNs !== stat.ctimeNs
  ) {
    throw auditError('audit file identity changed during validation');
  }
  return normalizedFileIdentity(stat);
}

async function trustedFileIdentity(filePath, maximumBytes) {
  const handle = await fs.open(
    filePath,
    fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW || 0),
  );
  try {
    return await secureHandleIdentity(handle, filePath, maximumBytes);
  } finally {
    await handle.close();
  }
}

async function trustedFile(filePath, maximumBytes, options = {}) {
  const handle = await fs.open(
    filePath,
    fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW || 0),
  );
  try {
    let stat = await handle.stat();
    const uid = currentUid();
    if (
      !stat.isFile()
      || (stat.nlink !== 1 && !(options.recoverAtomicLink && stat.nlink === 2))
    ) {
      throw new Error(`audit file must be a singly-linked regular file: ${filePath}`);
    }
    if (uid != null && stat.uid !== uid) {
      throw new Error(`audit file must be owned by uid ${uid}: ${filePath}`);
    }
    if ((stat.mode & 0o7777) !== 0o600) {
      throw new Error(`audit file mode must be 600: ${filePath}`);
    }
    if (stat.size > maximumBytes) {
      throw new Error(`audit file exceeds its size limit: ${filePath}`);
    }
    if (stat.nlink === 2) stat = await recoverAtomicLink(filePath, handle, stat);
    const beforeIdentity = await secureHandleIdentity(handle, filePath, maximumBytes);
    const bytes = await readStableFileHandle(handle, stat, 'audit file');
    const identity = await secureHandleIdentity(handle, filePath, maximumBytes);
    if (!sameFileIdentity(beforeIdentity, identity)) {
      throw auditError('audit file changed while being read');
    }
    if (options.identity) Object.assign(options.identity, identity);
    return bytes;
  } finally {
    await handle.close();
  }
}

async function writeExclusive(filePath, bytes) {
  const handle = await fs.open(
    filePath,
    fsConstants.O_WRONLY
      | fsConstants.O_CREAT
      | fsConstants.O_EXCL
      | (fsConstants.O_NOFOLLOW || 0),
    0o600,
  );
  try {
    const stat = await handle.stat();
    if (!stat.isFile() || stat.nlink !== 1 || (stat.mode & 0o7777) !== 0o600) {
      throw new Error(`new audit file is not secure: ${filePath}`);
    }
    await handle.writeFile(bytes);
    await handle.datasync();
  } finally {
    await handle.close();
  }
  await syncDirectory(path.dirname(filePath));
}

async function replacePrivateJson(filePath, document) {
  const temporary = `${filePath}.${process.pid}.${crypto.randomUUID()}.tmp`;
  try {
    await writeExclusive(temporary, `${JSON.stringify(document, null, 2)}\n`);
    await fs.rename(temporary, filePath);
    await syncDirectory(path.dirname(filePath));
  } catch (error) {
    await fs.unlink(temporary).catch(() => {});
    throw error;
  }
}

async function writeAtomicExclusive(filePath, bytes) {
  const temporary = `${filePath}.${process.pid}.${crypto.randomUUID()}.tmp`;
  let linked = false;
  try {
    await writeExclusive(temporary, bytes);
    await fs.link(temporary, filePath);
    linked = true;
    await syncDirectory(path.dirname(filePath));
  } finally {
    await fs.unlink(temporary).catch(() => {});
    if (linked) await syncDirectory(path.dirname(filePath));
  }
}

async function unlinkDurable(filePath) {
  await fs.unlink(filePath);
  await syncDirectory(path.dirname(filePath));
}

function decimalSize(value, label) {
  if (!/^(?:0|[1-9][0-9]*)$/.test(value || '')) {
    throw auditError(`${label} is invalid`);
  }
  const parsed = Number(value);
  if (!Number.isSafeInteger(parsed)) {
    throw auditError(`${label} exceeds the safe integer range`);
  }
  return parsed;
}

function sameHeadState(head, expected) {
  if (!head || !expected) return head === expected;
  return (
    head.schemaVersion === 1
    && head.kind === 'NoshAuditHead'
    && head.runId === expected.runId
    && head.workspaceKey === expected.workspaceKey
    && head.sequence === expected.sequence
    && head.recordHash === expected.recordHash
    && head.segment === expected.segment
    && head.checkpointKeyId === expected.checkpointKeyId
  );
}

function sameFileIdentity(actual, expected) {
  return Boolean(
    actual
    && expected
    && actual.dev === expected.dev
    && actual.ino === expected.ino
    && actual.size === expected.size
    && actual.uid === expected.uid
    && actual.mode === expected.mode
    && actual.nlink === expected.nlink
    && actual.mtimeNs === expected.mtimeNs
    && actual.ctimeNs === expected.ctimeNs
  );
}

async function appendDurable(filePath, bytes, expectedSize = null) {
  const handle = await fs.open(
    filePath,
    fsConstants.O_WRONLY
      | fsConstants.O_APPEND
      | fsConstants.O_CREAT
      | (fsConstants.O_NOFOLLOW || 0),
    0o600,
  );
  try {
    const stat = await handle.stat();
    const uid = currentUid();
    if (
      !stat.isFile()
      || stat.nlink !== 1
      || (uid != null && stat.uid !== uid)
      || (stat.mode & 0o7777) !== 0o600
    ) {
      throw new Error(`audit append target is not secure: ${filePath}`);
    }
    if (expectedSize != null && stat.size !== expectedSize) {
      throw auditError(`audit append target changed size before append: ${filePath}`);
    }
    const current = await fs.lstat(filePath);
    if (
      !current.isFile()
      || current.isSymbolicLink()
      || current.dev !== stat.dev
      || current.ino !== stat.ino
    ) {
      throw new Error(`audit append target changed during validation: ${filePath}`);
    }
    await handle.writeFile(bytes);
    await handle.datasync();
    const after = await handle.stat();
    return { bytes: after.size, dev: after.dev, ino: after.ino };
  } finally {
    await handle.close();
    await syncDirectory(path.dirname(filePath));
  }
}

async function appendFreshDurable(filePath, bytes, expectedIdentity, maximumBytes) {
  const created = expectedIdentity == null;
  const flags = fsConstants.O_WRONLY
    | fsConstants.O_APPEND
    | (fsConstants.O_NOFOLLOW || 0)
    | (created ? fsConstants.O_CREAT | fsConstants.O_EXCL : 0);
  const handle = await fs.open(filePath, flags, 0o600);
  try {
    const before = await secureHandleIdentity(handle, filePath, maximumBytes);
    if (
      (created && before.size !== 0)
      || (!created && !sameFileIdentity(before, expectedIdentity))
    ) {
      throw auditError('audit append target identity changed before commit');
    }
    await handle.writeFile(bytes);
    await handle.datasync();
    const after = await secureHandleIdentity(handle, filePath, maximumBytes);
    if (after.size !== before.size + Buffer.byteLength(bytes)) {
      throw auditError('audit append target completed to an unexpected size');
    }
    return after;
  } finally {
    await handle.close();
    if (created) await syncDirectory(path.dirname(filePath));
  }
}

async function directoryFileBytes(directory) {
  let bytes = 0;
  for (const entry of await fs.readdir(directory, { withFileTypes: true })) {
    const filePath = path.join(directory, entry.name);
    const stat = await fs.lstat(filePath);
    const uid = currentUid();
    if (
      !entry.isFile()
      || !stat.isFile()
      || stat.isSymbolicLink()
      || stat.nlink !== 1
      || (uid != null && stat.uid !== uid)
      || (stat.mode & 0o7777) !== 0o600
    ) {
      throw auditError(`audit run contains an untrusted entry: ${filePath}`);
    }
    bytes += stat.size;
    if (!Number.isSafeInteger(bytes)) {
      throw auditError('audit run storage size exceeds the safe integer range');
    }
  }
  return bytes;
}

function parseCanonicalJsonLines(bytes, label) {
  if (!bytes.length) return [];
  let source;
  try {
    source = STRICT_UTF8_DECODER.decode(bytes);
  } catch {
    throw auditError(`${label} is not valid UTF-8`);
  }
  if (!Buffer.from(source, 'utf8').equals(bytes)) {
    throw auditError(`${label} is not byte-canonical UTF-8`);
  }
  if (!source.endsWith('\n')) {
    throw auditError(`${label} has an incomplete crash tail`);
  }
  const lines = source.slice(0, -1).split('\n');
  return lines.map((line, index) => {
    let value;
    try {
      value = JSON.parse(line);
    } catch (error) {
      throw auditError(`${label} line ${index + 1} is not valid JSON`);
    }
    if (canonicalJsonLine(value) !== `${line}\n`) {
      throw auditError(`${label} line ${index + 1} is not canonical JSON`);
    }
    return value;
  });
}

function segmentName(index) {
  return `${String(index).padStart(6, '0')}.events.jsonl`;
}

function segmentSealName(segment) {
  return segment.replace(/\.events\.jsonl$/, '.seal.dsse.json');
}

function dateSegments(value) {
  const parsed = new Date(value || Date.now());
  if (Number.isNaN(parsed.getTime())) throw new Error('Guard run timestamp is invalid');
  return [
    String(parsed.getUTCFullYear()).padStart(4, '0'),
    String(parsed.getUTCMonth() + 1).padStart(2, '0'),
    String(parsed.getUTCDate()).padStart(2, '0'),
  ];
}

function publicVerification(result) {
  const {
    records: ignoredRecords,
    checkpoints: ignoredCheckpoints,
    runDir: ignoredRunDir,
    payloadChunkState: ignoredPayloadChunkState,
    checkpointDigest: ignoredCheckpointDigest,
    checkpointIdentity: ignoredCheckpointIdentity,
    checkpointHashState: ignoredCheckpointHashState,
    segments = [],
    ...publicResult
  } = result;
  return {
    ...publicResult,
    segments: segments.map(({
      sealEnvelope: ignoredSealEnvelope,
      sealIdentity: ignoredSealIdentity,
      identity: ignoredIdentity,
      hashState: ignoredHashState,
      ...segment
    }) => segment),
  };
}

function * auditExportDocuments(manifest, verified, segmentSeals) {
  yield manifest;
  yield * verified.records;
  for (const checkpoint of verified.checkpoints) {
    yield {
      schemaVersion: 1,
      kind: 'NoshAuditCheckpointEnvelope',
      envelope: checkpoint.envelope,
    };
  }
  for (const envelope of segmentSeals) {
    yield {
      schemaVersion: 1,
      kind: 'NoshAuditSegmentSealEnvelope',
      envelope,
    };
  }
}

export class AuditLedger {
  constructor(options = {}) {
    if (typeof options.runResolver !== 'function') {
      throw new TypeError('AuditLedger requires a Guard run resolver');
    }
    this.stateDir = path.resolve(options.stateDir);
    this.root = path.join(this.stateDir, 'audit');
    this.indexDir = path.join(this.root, 'run-index');
    this.runResolver = options.runResolver;
    this.now = options.now || (() => new Date());
    this.segmentRecords = options.segmentRecords ?? DEFAULT_SEGMENT_RECORDS;
    if (!Number.isSafeInteger(this.segmentRecords) || this.segmentRecords < 1) {
      throw new TypeError('segmentRecords must be a positive integer');
    }
    this.segmentBytes = options.segmentBytes ?? DEFAULT_SEGMENT_BYTES;
    if (
      !Number.isSafeInteger(this.segmentBytes)
      || this.segmentBytes < 1
      || this.segmentBytes > MAX_SEGMENT_BYTES
    ) {
      throw new TypeError(
        `segmentBytes must be an integer between 1 and ${MAX_SEGMENT_BYTES}`,
      );
    }
    this.maxRunBytes = options.maxRunBytes ?? DEFAULT_MAX_RUN_BYTES;
    if (!Number.isSafeInteger(this.maxRunBytes) || this.maxRunBytes < 1) {
      throw new TypeError('maxRunBytes must be a positive integer');
    }
    this.maxExportBytes = options.maxExportBytes ?? DEFAULT_MAX_EXPORT_BYTES;
    if (!Number.isSafeInteger(this.maxExportBytes) || this.maxExportBytes < 1) {
      throw new TypeError('maxExportBytes must be a positive integer');
    }
    this.maxEventPageBytes = options.maxEventPageBytes ?? DEFAULT_MAX_EVENT_PAGE_BYTES;
    if (
      !Number.isSafeInteger(this.maxEventPageBytes)
      || this.maxEventPageBytes < 1
      || this.maxEventPageBytes > DEFAULT_MAX_EVENT_PAGE_BYTES
    ) {
      throw new TypeError(
        `maxEventPageBytes must be an integer between 1 and ${DEFAULT_MAX_EVENT_PAGE_BYTES}`,
      );
    }
    this.privateKeyPath = path.join(this.root, 'audit-signing-private.pem');
    this.publicKeyPath = path.join(this.root, 'audit-signing-public.pem');
    this.privateKeyPem = null;
    this.publicKeyPem = null;
    this.keyId = null;
    this.faultInjector = typeof options.faultInjector === 'function'
      ? options.faultInjector
      : null;
    this.locks = new Map();
    this.appendStates = new Map();
  }

  async injectFault(phase, context = {}) {
    if (this.faultInjector) await this.faultInjector(phase, context);
  }

  async assertRunQuota(runDir, additionalBytes) {
    if (!Number.isSafeInteger(additionalBytes) || additionalBytes < 0) {
      throw new TypeError('audit storage reservation must be a non-negative integer');
    }
    const usedBytes = await directoryFileBytes(runDir);
    if (usedBytes > this.maxRunBytes || additionalBytes > this.maxRunBytes - usedBytes) {
      throw auditError(
        `audit run storage quota of ${this.maxRunBytes} bytes would be exceeded`,
        'AUDIT_STORAGE_QUOTA_EXCEEDED',
        507,
      );
    }
    return { usedBytes, reservedBytes: additionalBytes, maxRunBytes: this.maxRunBytes };
  }

  async initialize() {
    await secureDirectory(this.root);
    await secureDirectory(this.indexDir);
    await this.initializeSigningKey();
  }

  async initializeSigningKey() {
    let privateKeyPem;
    try {
      privateKeyPem = (await trustedFile(
        this.privateKeyPath,
        64 * 1024,
        { recoverAtomicLink: true },
      )).toString('utf8');
    } catch (error) {
      if (error.code !== 'ENOENT') throw error;
      const generated = generateEd25519KeyPair();
      try {
        await writeAtomicExclusive(this.privateKeyPath, generated.privateKeyPem);
        await writeAtomicExclusive(this.publicKeyPath, generated.publicKeyPem);
        privateKeyPem = generated.privateKeyPem;
      } catch (writeError) {
        if (writeError.code !== 'EEXIST') throw writeError;
        privateKeyPem = (await trustedFile(
          this.privateKeyPath,
          64 * 1024,
          { recoverAtomicLink: true },
        ))
          .toString('utf8');
      }
    }
    const derivedPublicKeyPem = crypto
      .createPublicKey(privateKeyPem)
      .export({ type: 'spki', format: 'pem' });
    let storedPublicKeyPem;
    try {
      storedPublicKeyPem = (await trustedFile(
        this.publicKeyPath,
        64 * 1024,
        { recoverAtomicLink: true },
      ))
        .toString('utf8');
    } catch (error) {
      if (error.code !== 'ENOENT') throw error;
      try {
        await writeAtomicExclusive(this.publicKeyPath, derivedPublicKeyPem);
        storedPublicKeyPem = derivedPublicKeyPem;
      } catch (writeError) {
        if (writeError.code !== 'EEXIST') throw writeError;
        storedPublicKeyPem = (await trustedFile(
          this.publicKeyPath,
          64 * 1024,
          { recoverAtomicLink: true },
        )).toString('utf8');
      }
    }
    if (ed25519KeyId(storedPublicKeyPem) !== ed25519KeyId(derivedPublicKeyPem)) {
      throw new Error('audit signing public key does not match its private key');
    }
    this.privateKeyPem = privateKeyPem;
    this.publicKeyPem = storedPublicKeyPem;
    this.keyId = ed25519KeyId(storedPublicKeyPem);
  }

  withRunLock(runId, callback) {
    const previous = this.locks.get(runId) || Promise.resolve();
    const current = previous.then(callback, callback);
    const tracked = current.then(
      () => undefined,
      () => undefined,
    );
    tracked.finally(() => {
      if (this.locks.get(runId) === tracked) this.locks.delete(runId);
    });
    this.locks.set(runId, tracked);
    return current;
  }

  rememberAppendState(runId, verified) {
    const state = {
      lastSequence: verified.lastSequence,
      lastRecordHash: verified.lastRecordHash,
      checkpointBytes: verified.checkpointBytes,
      checkpointDigest: verified.checkpointDigest,
      checkpointIdentity: verified.checkpointIdentity,
      checkpointHashState: verified.checkpointHashState.copy(),
      segments: verified.segments.map((segment) => ({
        name: segment.name,
        records: segment.records,
        bytes: segment.bytes,
        digest: segment.digest,
        identity: segment.identity,
        hashState: segment.hashState.copy(),
        sealed: segment.sealed,
        sealIdentity: segment.sealIdentity,
      })),
      payloadChunkState: verified.payloadChunkState,
    };
    this.appendStates.set(runId, state);
    return state;
  }

  async assertCachedHead(index, runId, state) {
    const headPath = path.join(index.runDir, 'head.json');
    if (state.lastSequence === '0') {
      try {
        await fs.lstat(headPath);
      } catch (error) {
        if (error.code === 'ENOENT') {
          const segments = await this.listSegmentNames(index.runDir);
          if (segments.length) {
            throw auditError('audit event segment appeared after empty-ledger verification');
          }
          try {
            await fs.lstat(path.join(index.runDir, 'checkpoints.dsse.jsonl'));
          } catch (checkpointError) {
            if (checkpointError.code === 'ENOENT') return;
            throw checkpointError;
          }
          throw auditError('audit checkpoint log appeared after empty-ledger verification');
        }
        throw error;
      }
      throw auditError('audit head exists without a signed ledger record');
    }
    let head;
    try {
      head = JSON.parse((await trustedFile(headPath, 64 * 1024)).toString('utf8'));
    } catch (error) {
      if (error.code === 'ENOENT') {
        throw auditError('audit head is missing for a non-empty ledger');
      }
      throw error;
    }
    if (
      head?.schemaVersion !== 1
      || head?.kind !== 'NoshAuditHead'
      || head?.runId !== runId
      || head?.workspaceKey !== index.workspaceKey
      || head?.sequence !== state.lastSequence
      || head?.recordHash !== state.lastRecordHash
      || head?.segment !== state.segments.at(-1)?.name
      || head?.checkpointKeyId !== this.keyId
    ) {
      throw auditError('audit head changed after verification');
    }
    for (const segment of state.segments) {
      const segmentIdentity = await trustedFileIdentity(
        path.join(index.runDir, segment.name),
        MAX_SEGMENT_BYTES,
      );
      if (
        !sameFileIdentity(segmentIdentity, segment.identity)
        || segmentIdentity.size !== segment.bytes
      ) {
        const current = segment === state.segments.at(-1) ? 'current ' : '';
        throw auditError(`audit ${current}segment changed after verification`);
      }
      const sealPath = path.join(index.runDir, segmentSealName(segment.name));
      if (segment.sealed) {
        const sealIdentity = await trustedFileIdentity(sealPath, MAX_SEAL_BYTES);
        if (!sameFileIdentity(sealIdentity, segment.sealIdentity)) {
          throw auditError(`audit segment seal changed after verification: ${segment.name}`);
        }
      } else {
        try {
          await fs.lstat(sealPath);
          throw auditError(`audit unexpected segment seal appeared: ${segment.name}`);
        } catch (error) {
          if (error.code !== 'ENOENT') throw error;
        }
      }
    }
    const checkpointIdentity = await trustedFileIdentity(
      path.join(index.runDir, 'checkpoints.dsse.jsonl'),
      MAX_CHECKPOINT_BYTES,
    );
    if (
      !sameFileIdentity(checkpointIdentity, state.checkpointIdentity)
      || checkpointIdentity.size !== state.checkpointBytes
    ) {
      throw auditError('audit checkpoint log changed after verification');
    }
  }

  indexPath(runId) {
    return path.join(this.indexDir, `${validateRunId(runId)}.json`);
  }

  async readIndex(runId) {
    const source = await trustedFile(
      this.indexPath(runId),
      64 * 1024,
      { recoverAtomicLink: true },
    );
    const index = JSON.parse(source.toString('utf8'));
    if (
      index?.schemaVersion !== 1
      || index?.kind !== 'NoshAuditRunIndex'
      || index?.runId !== runId
      || typeof index.relativePath !== 'string'
      || !INDEX_PATTERN.test(index.relativePath)
    ) {
      throw auditError('audit run index is invalid');
    }
    const runDir = path.resolve(this.stateDir, index.relativePath);
    if (!runDir.startsWith(`${this.root}${path.sep}`)) {
      throw auditError('audit run index escapes the audit root');
    }
    return { ...index, runDir };
  }

  async ensureRun(run) {
    const normalized = normalizeAuditInput({
      runId: run.runId,
      workspaceKey: run.workspaceKey,
      source: 'audit.broker',
      eventType: 'audit.binding',
      payload: null,
    }, run);
    let existing = null;
    try {
      existing = await this.readIndex(run.runId);
    } catch (error) {
      if (error.code !== 'ENOENT') throw error;
    }
    if (existing) {
      if (existing.workspaceKey !== normalized.workspace.workspaceKey) {
        throw auditError('audit run index workspace binding changed');
      }
      let binding;
      try {
        binding = JSON.parse((await trustedFile(
          path.join(existing.runDir, 'run-binding.json'),
          64 * 1024,
          { recoverAtomicLink: true },
        )).toString('utf8'));
      } catch (error) {
        if (error.code === 'ENOENT') {
          throw auditError('audit run binding is missing');
        }
        throw error;
      }
      if (
        binding.runId !== run.runId
        || binding.workspaceKey !== normalized.workspace.workspaceKey
        || binding.workspaceIdentity?.dev !== normalized.workspace.dev
        || binding.workspaceIdentity?.ino !== normalized.workspace.ino
      ) {
        throw auditError('audit run binding changed from the Guard workspace identity');
      }
      return existing;
    }
    const dates = dateSegments(run.createdAt);
    const workspaceDir = await secureDirectoryTree(this.root, [
      normalized.workspace.workspaceKey,
      'sessions',
      ...dates,
    ]);
    const runDir = path.join(workspaceDir, run.runId);
    await secureDirectory(runDir);
    let binding = {
      schemaVersion: 1,
      kind: 'NoshAuditRunBinding',
      createdAt: this.now().toISOString(),
      runId: run.runId,
      workspaceKey: normalized.workspace.workspaceKey,
      workspaceIdentity: {
        dev: normalized.workspace.dev,
        ino: normalized.workspace.ino,
      },
      workspacePath: typeof run.workdir === 'string' ? run.workdir : null,
      agentId: typeof run.agentId === 'string' ? run.agentId : null,
      profileRevision: typeof run.profileRevision === 'string'
        ? run.profileRevision
        : null,
    };
    const bindingPath = path.join(runDir, 'run-binding.json');
    try {
      await writeAtomicExclusive(bindingPath, canonicalJsonLine(binding));
    } catch (error) {
      if (error.code !== 'EEXIST') throw error;
      const current = JSON.parse(
        (await trustedFile(
          bindingPath,
          64 * 1024,
          { recoverAtomicLink: true },
        )).toString('utf8'),
      );
      const stableCurrent = { ...current, createdAt: binding.createdAt };
      if (jcsCanonicalize(stableCurrent) !== jcsCanonicalize(binding)) {
        throw auditError('audit run binding conflicts with retained evidence');
      }
      binding = current;
    }
    const relativePath = path.relative(this.stateDir, runDir);
    const index = {
      schemaVersion: 1,
      kind: 'NoshAuditRunIndex',
      runId: run.runId,
      workspaceKey: normalized.workspace.workspaceKey,
      relativePath,
      createdAt: binding.createdAt,
    };
    try {
      await writeAtomicExclusive(this.indexPath(run.runId), canonicalJsonLine(index));
    } catch (error) {
      if (error.code !== 'EEXIST') throw error;
      return this.readIndex(run.runId);
    }
    return { ...index, runDir };
  }

  async listSegmentNames(runDir) {
    const entries = await fs.readdir(runDir);
    return entries.filter((entry) => SEGMENT_PATTERN.test(entry)).sort();
  }

  pendingAppendPath(runDir) {
    return path.join(runDir, PENDING_APPEND_NAME);
  }

  async cleanupOrphanTransactionTemps(runDir) {
    let removed = false;
    for (const entry of await fs.readdir(runDir, { withFileTypes: true })) {
      if (
        !PENDING_APPEND_TEMP_PATTERN.test(entry.name)
        && !HEAD_TEMP_PATTERN.test(entry.name)
      ) {
        continue;
      }
      const temporaryPath = path.join(runDir, entry.name);
      const stat = await fs.lstat(temporaryPath);
      const uid = currentUid();
      if (
        !entry.isFile()
        || !stat.isFile()
        || stat.isSymbolicLink()
        || stat.nlink !== 1
        || (uid != null && stat.uid !== uid)
        || (stat.mode & 0o7777) !== 0o600
      ) {
        throw auditError('audit transaction staging entry is not trusted');
      }
      await fs.unlink(temporaryPath);
      removed = true;
    }
    if (removed) await syncDirectory(runDir);
  }

  async readPendingAppend(index) {
    const pendingPath = this.pendingAppendPath(index.runDir);
    let handle;
    try {
      handle = await fs.open(
        pendingPath,
        fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW || 0),
      );
    } catch (error) {
      if (error.code === 'ENOENT') return null;
      throw error;
    }
    try {
      let stat = await handle.stat();
      const uid = currentUid();
      if (
        !stat.isFile()
        || ![1, 2].includes(stat.nlink)
        || (uid != null && stat.uid !== uid)
        || (stat.mode & 0o7777) !== 0o600
        || stat.size > MAX_PENDING_APPEND_BYTES
      ) {
        throw auditError('audit pending append is not a trusted private file');
      }
      if (stat.nlink === 2) {
        const matches = [];
        for (const entry of await fs.readdir(index.runDir, { withFileTypes: true })) {
          if (!PENDING_APPEND_TEMP_PATTERN.test(entry.name) || !entry.isFile()) continue;
          const candidatePath = path.join(index.runDir, entry.name);
          const candidate = await fs.lstat(candidatePath);
          if (candidate.dev === stat.dev && candidate.ino === stat.ino) {
            matches.push(candidatePath);
          }
        }
        if (matches.length !== 1) {
          throw auditError('audit pending append has an unexpected hard link');
        }
        await fs.unlink(matches[0]);
        await syncDirectory(index.runDir);
        stat = await handle.stat();
        if (stat.nlink !== 1) {
          throw auditError('audit pending append link recovery failed');
        }
      }
      const bytes = await readStableFileHandle(handle, stat, 'audit pending append');
      const parsed = parseCanonicalJsonLines(bytes, 'audit pending append');
      if (parsed.length !== 1) {
        throw auditError('audit pending append must contain exactly one envelope');
      }
      const verified = verifyDsseEnvelope(parsed[0], {
        payloadType: AUDIT_APPEND_INTENT_PAYLOAD_TYPE,
        trustedKeys: [{ publicKeyPem: this.publicKeyPem }],
      });
      return {
        envelope: parsed[0],
        statement: verified.statement,
        identity: { dev: stat.dev, ino: stat.ino },
      };
    } finally {
      await handle.close();
    }
  }

  validatePendingAppend(index, pending) {
    const intent = pending.statement;
    if (
      intent?.schemaVersion !== 1
      || intent?.kind !== 'NoshAuditAppendIntent'
      || intent.runId !== index.runId
      || intent.workspaceKey !== index.workspaceKey
      || !intent.prior
      || !intent.segment
      || !intent.record
      || !intent.checkpointEnvelope
      || !intent.head
      || !Array.isArray(intent.seals)
      || intent.seals.length > 2
    ) {
      throw auditError('audit pending append statement is invalid');
    }
    if (
      typeof intent.issuedAt !== 'string'
      || new Date(intent.issuedAt).toISOString() !== intent.issuedAt
    ) {
      throw auditError('audit pending append timestamp is invalid');
    }
    if (!/^(?:0|[1-9][0-9]*)$/.test(intent.prior.sequence || '')) {
      throw auditError('audit pending prior sequence is invalid');
    }
    const priorSequence = BigInt(intent.prior.sequence);
    const expectedSequence = priorSequence + 1n;
    if (
      (priorSequence === 0n && (
        intent.prior.recordHash !== null
        || intent.prior.segment !== null
      ))
      || (priorSequence > 0n && (
        !/^sha256:[a-f0-9]{64}$/.test(intent.prior.recordHash || '')
        || !SEGMENT_PATTERN.test(intent.prior.segment || '')
      ))
      || intent.prior.checkpointKeyId !== this.keyId
    ) {
      throw auditError('audit pending append prior head is invalid');
    }
    verifyAuditRecord(intent.record, {
      sequence: expectedSequence,
      previousHash: intent.prior.recordHash,
      runId: index.runId,
      workspaceKey: index.workspaceKey,
    });
    if (!SEGMENT_PATTERN.test(intent.segment.name || '')) {
      throw auditError('audit pending append segment is invalid');
    }
    const segmentExpectedBytes = decimalSize(
      intent.segment.expectedBytes,
      'audit pending segment offset',
    );
    const segmentResultingBytes = decimalSize(
      intent.segment.resultingBytes,
      'audit pending segment result size',
    );
    const checkpointExpectedBytes = decimalSize(
      intent.checkpointExpectedBytes,
      'audit pending checkpoint offset',
    );
    if (
      !/^sha256:[a-f0-9]{64}$/.test(intent.segment.priorDigest || '')
      || !/^sha256:[a-f0-9]{64}$/.test(intent.checkpointExpectedDigest || '')
    ) {
      throw auditError('audit pending append prior content digest is invalid');
    }
    const recordLine = Buffer.from(canonicalJsonLine(intent.record), 'utf8');
    if (segmentExpectedBytes + recordLine.length !== segmentResultingBytes) {
      throw auditError('audit pending append segment sizes do not match its event');
    }
    const verifiedCheckpoint = verifyDsseEnvelope(intent.checkpointEnvelope, {
      payloadType: AUDIT_CHECKPOINT_PAYLOAD_TYPE,
      trustedKeys: [{ publicKeyPem: this.publicKeyPem }],
    });
    const checkpoint = auditCheckpointStatement(verifiedCheckpoint.statement);
    if (
      jcsCanonicalize(checkpoint) !== jcsCanonicalize(verifiedCheckpoint.statement)
      || checkpoint.workspaceKey !== index.workspaceKey
      || checkpoint.runId !== index.runId
      || checkpoint.sequence !== intent.record.sequence
      || checkpoint.recordHash !== intent.record.recordHash
      || checkpoint.segment !== intent.segment.name
      || checkpoint.segmentBytes !== String(segmentResultingBytes)
    ) {
      throw auditError('audit pending append checkpoint does not match its event');
    }
    const expectedHead = {
      schemaVersion: 1,
      kind: 'NoshAuditHead',
      runId: index.runId,
      workspaceKey: index.workspaceKey,
      sequence: intent.record.sequence,
      recordHash: intent.record.recordHash,
      segment: intent.segment.name,
      checkpointKeyId: this.keyId,
    };
    if (
      !sameHeadState(intent.head, expectedHead)
      || typeof intent.head.updatedAt !== 'string'
      || new Date(intent.head.updatedAt).toISOString() !== intent.head.updatedAt
    ) {
      throw auditError('audit pending append head does not match its event');
    }
    const seals = intent.seals.map((entry) => {
      if (!entry || !SEGMENT_PATTERN.test(entry.segment || '') || !entry.envelope) {
        throw auditError('audit pending append segment seal is invalid');
      }
      const verifiedSeal = verifyDsseEnvelope(entry.envelope, {
        payloadType: AUDIT_SEGMENT_SEAL_PAYLOAD_TYPE,
        trustedKeys: [{ publicKeyPem: this.publicKeyPem }],
      });
      const statement = auditSegmentSealStatement(verifiedSeal.statement);
      if (
        jcsCanonicalize(statement) !== jcsCanonicalize(verifiedSeal.statement)
        || statement.workspaceKey !== index.workspaceKey
        || statement.runId !== index.runId
        || statement.segment !== entry.segment
      ) {
        throw auditError('audit pending append segment seal statement is invalid');
      }
      return { ...entry, statement };
    });
    if (new Set(seals.map((entry) => entry.segment)).size !== seals.length) {
      throw auditError('audit pending append repeats a segment seal');
    }
    return {
      ...pending,
      intent,
      priorSequence,
      segmentExpectedBytes,
      segmentResultingBytes,
      checkpointExpectedBytes,
      recordLine,
      checkpointLine: Buffer.from(canonicalJsonLine(intent.checkpointEnvelope), 'utf8'),
      seals,
      priorHead: priorSequence === 0n ? null : {
        schemaVersion: 1,
        kind: 'NoshAuditHead',
        runId: index.runId,
        workspaceKey: index.workspaceKey,
        sequence: intent.prior.sequence,
        recordHash: intent.prior.recordHash,
        segment: intent.prior.segment,
        checkpointKeyId: this.keyId,
      },
    };
  }

  async inspectAppendTarget(filePath, expectedBytes, appendedBytes, maximumBytes, label) {
    let current = Buffer.alloc(0);
    try {
      current = await trustedFile(filePath, maximumBytes);
    } catch (error) {
      if (error.code !== 'ENOENT' || expectedBytes !== 0) throw error;
    }
    const resultingBytes = expectedBytes + appendedBytes.length;
    if (current.length < expectedBytes || current.length > resultingBytes) {
      throw auditError(`${label} is outside its pending append bounds`);
    }
    const presentSuffix = current.subarray(expectedBytes);
    if (!appendedBytes.subarray(0, presentSuffix.length).equals(presentSuffix)) {
      throw auditError(`${label} diverges from its signed pending append`);
    }
    return { current, presentSuffix, resultingBytes };
  }

  async inspectPendingSeal(index, seal, segmentBytes) {
    const segmentLength = Buffer.isBuffer(segmentBytes)
      ? segmentBytes.length
      : segmentBytes.length;
    const segmentDigest = Buffer.isBuffer(segmentBytes)
      ? sha256Digest(segmentBytes)
      : segmentBytes.digest;
    if (
      seal.statement.segmentBytes !== String(segmentLength)
      || seal.statement.segmentDigest !== segmentDigest
    ) {
      throw auditError(`audit pending append seal does not match ${seal.segment}`);
    }
    const sealPath = path.join(index.runDir, segmentSealName(seal.segment));
    const expected = Buffer.from(canonicalJsonLine(seal.envelope), 'utf8');
    const target = await this.inspectAppendTarget(
      sealPath,
      0,
      expected,
      MAX_SEAL_BYTES,
      `audit segment seal ${seal.segment}`,
    );
    return { path: sealPath, expected, ...target };
  }

  async inspectPendingAppend(index, pending) {
    const transaction = this.validatePendingAppend(index, pending);
    let currentHead = null;
    try {
      currentHead = JSON.parse((await trustedFile(
        path.join(index.runDir, 'head.json'),
        MAX_HEAD_BYTES,
      )).toString('utf8'));
    } catch (error) {
      if (error.code !== 'ENOENT') throw error;
    }
    const headIsPrior = sameHeadState(currentHead, transaction.priorHead);
    const headIsResult = Boolean(
      currentHead
      && jcsCanonicalize(currentHead) === jcsCanonicalize(transaction.intent.head)
    );
    if (!headIsPrior && !headIsResult) {
      throw auditError('audit head diverges from its signed pending append');
    }
    const segmentPath = path.join(index.runDir, transaction.intent.segment.name);
    const segment = await this.inspectAppendTarget(
      segmentPath,
      transaction.segmentExpectedBytes,
      transaction.recordLine,
      MAX_SEGMENT_BYTES,
      'audit event segment',
    );
    const segmentPrefix = segment.current.subarray(0, transaction.segmentExpectedBytes);
    if (sha256Digest(segmentPrefix) !== transaction.intent.segment.priorDigest) {
      throw auditError('audit event segment prefix changed before pending replay');
    }
    const checkpointPath = path.join(index.runDir, 'checkpoints.dsse.jsonl');
    const checkpoint = await this.inspectAppendTarget(
      checkpointPath,
      transaction.checkpointExpectedBytes,
      transaction.checkpointLine,
      MAX_CHECKPOINT_BYTES,
      'audit checkpoint log',
    );
    const checkpointPrefix = checkpoint.current.subarray(
      0,
      transaction.checkpointExpectedBytes,
    );
    if (sha256Digest(checkpointPrefix) !== transaction.intent.checkpointExpectedDigest) {
      throw auditError('audit checkpoint prefix changed before pending replay');
    }
    const finalSegmentBytes = Buffer.concat([
      segmentPrefix,
      transaction.recordLine,
    ]);
    const finalCheckpointBytes = Buffer.concat([
      checkpointPrefix,
      transaction.checkpointLine,
    ]);
    const seals = [];
    for (const seal of transaction.seals) {
      const bytes = seal.segment === transaction.intent.segment.name
        ? finalSegmentBytes
        : await trustedFile(path.join(index.runDir, seal.segment), MAX_SEGMENT_BYTES);
      seals.push({
        ...seal,
        ...(await this.inspectPendingSeal(index, seal, bytes)),
      });
    }
    return {
      ...transaction,
      currentHead,
      headIsResult,
      segment: { ...segment, path: segmentPath },
      checkpoint: { ...checkpoint, path: checkpointPath },
      segmentFinalDigest: sha256Digest(finalSegmentBytes),
      checkpointFinalDigest: sha256Digest(finalCheckpointBytes),
      seals,
    };
  }

  async inspectFreshPendingAppend(index, pending, state) {
    const transaction = this.validatePendingAppend(index, pending);
    await this.assertCachedHead(index, index.runId, state);
    const priorSegment = state.segments.at(-1) || null;
    if (
      transaction.intent.prior.sequence !== state.lastSequence
      || transaction.intent.prior.recordHash !== state.lastRecordHash
      || transaction.intent.prior.segment !== (priorSegment?.name || null)
      || transaction.checkpointExpectedBytes !== state.checkpointBytes
      || transaction.intent.checkpointExpectedDigest !== state.checkpointDigest
    ) {
      throw auditError('audit pending append does not match the verified cache state');
    }
    let currentHead = null;
    try {
      currentHead = JSON.parse((await trustedFile(
        path.join(index.runDir, 'head.json'),
        MAX_HEAD_BYTES,
      )).toString('utf8'));
    } catch (error) {
      if (error.code !== 'ENOENT') throw error;
    }
    if (!sameHeadState(currentHead, transaction.priorHead)) {
      throw auditError('audit head changed after append intent creation');
    }
    const continuesSegment = priorSegment?.name === transaction.intent.segment.name;
    const expectedSegmentIdentity = continuesSegment ? priorSegment.identity : null;
    if (
      transaction.segmentExpectedBytes !== (continuesSegment ? priorSegment.bytes : 0)
      || transaction.intent.segment.priorDigest !== (
        continuesSegment ? priorSegment.digest : sha256Digest(Buffer.alloc(0))
      )
    ) {
      throw auditError('audit pending append segment does not match the verified cache state');
    }
    if (expectedSegmentIdentity) {
      const current = await trustedFileIdentity(
        path.join(index.runDir, transaction.intent.segment.name),
        MAX_SEGMENT_BYTES,
      );
      if (!sameFileIdentity(current, expectedSegmentIdentity)) {
        throw auditError('audit current segment changed after append intent creation');
      }
    } else {
      try {
        await fs.lstat(path.join(index.runDir, transaction.intent.segment.name));
        throw auditError('audit new segment appeared after append intent creation');
      } catch (error) {
        if (error.code !== 'ENOENT') throw error;
      }
    }
    const expectedCheckpointIdentity = state.checkpointIdentity;
    if (expectedCheckpointIdentity) {
      const current = await trustedFileIdentity(
        path.join(index.runDir, 'checkpoints.dsse.jsonl'),
        MAX_CHECKPOINT_BYTES,
      );
      if (!sameFileIdentity(current, expectedCheckpointIdentity)) {
        throw auditError('audit checkpoint log changed after append intent creation');
      }
    } else {
      try {
        await fs.lstat(path.join(index.runDir, 'checkpoints.dsse.jsonl'));
        throw auditError('audit checkpoint log appeared after append intent creation');
      } catch (error) {
        if (error.code !== 'ENOENT') throw error;
      }
    }
    const segmentHashState = continuesSegment
      ? priorSegment.hashState.copy()
      : crypto.createHash('sha256');
    segmentHashState.update(transaction.recordLine);
    const segmentFinalDigest = `sha256:${segmentHashState.copy().digest('hex')}`;
    const checkpointHashState = state.checkpointHashState.copy();
    checkpointHashState.update(transaction.checkpointLine);
    const checkpointFinalDigest = `sha256:${checkpointHashState.copy().digest('hex')}`;
    const seals = [];
    for (const seal of transaction.seals) {
      let expected;
      if (seal.segment === transaction.intent.segment.name) {
        expected = {
          length: transaction.segmentResultingBytes,
          digest: segmentFinalDigest,
        };
      } else if (seal.segment === priorSegment?.name) {
        expected = { length: priorSegment.bytes, digest: priorSegment.digest };
      } else {
        throw auditError('audit pending append seal references an unexpected segment');
      }
      seals.push({
        ...seal,
        ...(await this.inspectPendingSeal(index, seal, expected)),
      });
    }
    return {
      ...transaction,
      expectedSegmentIdentity,
      expectedCheckpointIdentity,
      segmentHashState,
      checkpointHashState,
      segmentFinalDigest,
      checkpointFinalDigest,
      seals,
    };
  }

  async completeAppendTarget(target, appendedBytes) {
    const remaining = appendedBytes.subarray(target.presentSuffix.length);
    const result = await appendDurable(target.path, remaining, target.current.length);
    if (result.bytes !== target.resultingBytes) {
      throw auditError('audit pending append completed to an unexpected size');
    }
    return result.bytes;
  }

  async completePendingAppend(index, pending) {
    const transaction = await this.inspectPendingAppend(index, pending);
    for (const seal of transaction.seals.filter((entry) => (
      entry.segment !== transaction.intent.segment.name
    ))) {
      await this.completeAppendTarget(seal, seal.expected);
      seal.identity = await trustedFileIdentity(seal.path, MAX_SEAL_BYTES);
      await this.injectFault('after-prior-seal', { runId: index.runId });
    }
    await this.completeAppendTarget(transaction.segment, transaction.recordLine);
    await this.injectFault('after-event', { runId: index.runId });
    await this.completeAppendTarget(transaction.checkpoint, transaction.checkpointLine);
    await this.injectFault('after-checkpoint', { runId: index.runId });
    for (const seal of transaction.seals.filter((entry) => (
      entry.segment === transaction.intent.segment.name
    ))) {
      await this.completeAppendTarget(seal, seal.expected);
      seal.identity = await trustedFileIdentity(seal.path, MAX_SEAL_BYTES);
      await this.injectFault('after-current-seal', { runId: index.runId });
    }
    if (!transaction.headIsResult) {
      await replacePrivateJson(path.join(index.runDir, 'head.json'), transaction.intent.head);
    }
    await this.injectFault('after-head', { runId: index.runId });
    return transaction;
  }

  async completeFreshPendingAppend(index, pending, state) {
    const transaction = await this.inspectFreshPendingAppend(index, pending, state);
    for (const seal of transaction.seals.filter((entry) => (
      entry.segment !== transaction.intent.segment.name
    ))) {
      await this.completeAppendTarget(seal, seal.expected);
      seal.identity = await trustedFileIdentity(seal.path, MAX_SEAL_BYTES);
      await this.injectFault('after-prior-seal', { runId: index.runId });
    }
    const segmentIdentity = await appendFreshDurable(
      path.join(index.runDir, transaction.intent.segment.name),
      transaction.recordLine,
      transaction.expectedSegmentIdentity,
      MAX_SEGMENT_BYTES,
    );
    await this.injectFault('after-event', { runId: index.runId });
    const checkpointIdentity = await appendFreshDurable(
      path.join(index.runDir, 'checkpoints.dsse.jsonl'),
      transaction.checkpointLine,
      transaction.expectedCheckpointIdentity,
      MAX_CHECKPOINT_BYTES,
    );
    await this.injectFault('after-checkpoint', { runId: index.runId });
    for (const seal of transaction.seals.filter((entry) => (
      entry.segment === transaction.intent.segment.name
    ))) {
      await this.completeAppendTarget(seal, seal.expected);
      seal.identity = await trustedFileIdentity(seal.path, MAX_SEAL_BYTES);
      await this.injectFault('after-current-seal', { runId: index.runId });
    }
    await replacePrivateJson(path.join(index.runDir, 'head.json'), transaction.intent.head);
    await this.injectFault('after-head', { runId: index.runId });
    return {
      ...transaction,
      segmentIdentity,
      checkpointIdentity,
    };
  }

  createSegmentSealEnvelope(input) {
    const statement = auditSegmentSealStatement({
      issuedAt: this.now().toISOString(),
      workspaceKey: input.index.workspaceKey,
      runId: input.index.runId,
      segment: input.segment,
      firstSequence: input.firstSequence,
      lastSequence: input.lastSequence,
      recordCount: input.recordCount,
      lastRecordHash: input.lastRecordHash,
      segmentDigest: sha256Digest(input.bytes),
      segmentBytes: input.bytes.length,
    });
    return createDsseEnvelope(
      AUDIT_SEGMENT_SEAL_PAYLOAD_TYPE,
      statement,
      this.privateKeyPem,
    );
  }

  async clearPendingAppend(index, pending) {
    const pendingPath = this.pendingAppendPath(index.runDir);
    const stat = await fs.lstat(pendingPath);
    if (stat.dev !== pending.identity.dev || stat.ino !== pending.identity.ino) {
      throw auditError('audit pending append changed before commit cleanup');
    }
    await unlinkDurable(pendingPath);
    await this.cleanupOrphanTransactionTemps(index.runDir);
  }

  async runs(filters = {}) {
    const workspaceKey = filters.workspaceKey == null
      ? null
      : validateWorkspaceKey(filters.workspaceKey);
    const entries = await fs.readdir(this.indexDir, { withFileTypes: true });
    const runs = [];
    for (const entry of entries.sort((left, right) => left.name.localeCompare(right.name))) {
      if (!entry.isFile() || !/^[A-Za-z0-9_.-]{1,255}\.json$/.test(entry.name)) {
        continue;
      }
      const runId = entry.name.slice(0, -'.json'.length);
      const index = await this.readIndex(runId);
      if (workspaceKey && index.workspaceKey !== workspaceKey) continue;
      const binding = JSON.parse(
        (await trustedFile(
          path.join(index.runDir, 'run-binding.json'),
          64 * 1024,
          { recoverAtomicLink: true },
        ))
          .toString('utf8'),
      );
      if (
        binding?.kind !== 'NoshAuditRunBinding'
        || binding?.schemaVersion !== 1
        || binding.runId !== runId
        || binding.workspaceKey !== index.workspaceKey
      ) {
        throw auditError(`audit run binding is invalid: ${runId}`);
      }
      runs.push({
        runId,
        workspaceKey: index.workspaceKey,
        createdAt: binding.createdAt,
        workspacePath: binding.workspacePath,
        workspaceIdentity: binding.workspaceIdentity,
        agentId: binding.agentId,
        profileRevision: binding.profileRevision,
      });
    }
    runs.sort((left, right) => (
      String(right.createdAt).localeCompare(String(left.createdAt))
      || right.runId.localeCompare(left.runId)
    ));
    return { workspaceKey, runs };
  }

  async verifyRun(runId) {
    const selectedRunId = validateRunId(runId);
    let index;
    try {
      index = await this.readIndex(selectedRunId);
    } catch (error) {
      if (error.code !== 'ENOENT') throw error;
      throw auditError(
        `audit ledger does not exist for run: ${selectedRunId}`,
        'AUDIT_RUN_NOT_FOUND',
        404,
      );
    }
    const binding = JSON.parse(
      (await trustedFile(
        path.join(index.runDir, 'run-binding.json'),
        64 * 1024,
        { recoverAtomicLink: true },
      )).toString('utf8'),
    );
    if (
      binding?.schemaVersion !== 1
      || binding?.kind !== 'NoshAuditRunBinding'
      || binding?.runId !== runId
      || binding?.workspaceKey !== index.workspaceKey
      || !/^[0-9]+$/.test(binding?.workspaceIdentity?.dev || '')
      || !/^[0-9]+$/.test(binding?.workspaceIdentity?.ino || '')
    ) {
      throw auditError('audit run binding is invalid');
    }
    const pending = await this.readPendingAppend(index);
    await this.cleanupOrphanTransactionTemps(index.runDir);
    if (pending) await this.completePendingAppend(index, pending);
    const segments = await this.listSegmentNames(index.runDir);
    for (let indexOffset = 0; indexOffset < segments.length; indexOffset += 1) {
      if (segments[indexOffset] !== segmentName(indexOffset + 1)) {
        throw auditError('audit event segments are not contiguous from 000001');
      }
    }
    const records = [];
    const recordLocations = [];
    const segmentResults = [];
    let expectedSequence = 1n;
    let previousHash = null;
    for (let segmentOffset = 0; segmentOffset < segments.length; segmentOffset += 1) {
      const segment = segments[segmentOffset];
      const segmentIdentity = {};
      const bytes = await trustedFile(
        path.join(index.runDir, segment),
        MAX_SEGMENT_BYTES,
        { identity: segmentIdentity },
      );
      const parsed = parseCanonicalJsonLines(bytes, `audit segment ${segment}`);
      if (parsed.length === 0) {
        throw auditError(`audit segment ${segment} is empty without a pending append`);
      }
      const firstSequence = expectedSequence;
      let recordOffset = 0;
      for (const record of parsed) {
        verifyAuditRecord(record, {
          sequence: expectedSequence,
          previousHash,
          runId,
          workspaceKey: index.workspaceKey,
        });
        records.push(record);
        recordOffset += Buffer.byteLength(canonicalJsonLine(record), 'utf8');
        recordLocations.push({ segment, segmentBytes: String(recordOffset) });
        previousHash = record.recordHash;
        expectedSequence += 1n;
      }
      const sealPath = path.join(index.runDir, segmentSealName(segment));
      let sealed = false;
      let sealEnvelope = null;
      let sealIdentity = null;
      try {
        sealIdentity = {};
        const envelope = JSON.parse(
          (await trustedFile(
            sealPath,
            MAX_SEAL_BYTES,
            { identity: sealIdentity },
          )).toString('utf8'),
        );
        const verified = verifyDsseEnvelope(envelope, {
          payloadType: AUDIT_SEGMENT_SEAL_PAYLOAD_TYPE,
          trustedKeys: [{ publicKeyPem: this.publicKeyPem }],
        });
        const statement = auditSegmentSealStatement(verified.statement);
        if (jcsCanonicalize(statement) !== jcsCanonicalize(verified.statement)) {
          throw auditError(`audit segment seal is not normalized: ${segment}`);
        }
        if (
          statement.workspaceKey !== index.workspaceKey
          || statement.runId !== runId
          || statement.segment !== segment
          || statement.firstSequence !== String(firstSequence)
          || statement.lastSequence !== String(expectedSequence - 1n)
          || statement.recordCount !== String(parsed.length)
          || statement.lastRecordHash !== previousHash
          || statement.segmentDigest !== sha256Digest(bytes)
          || statement.segmentBytes !== String(bytes.length)
        ) {
          throw auditError(`audit segment seal does not match ${segment}`);
        }
        sealed = true;
        sealEnvelope = envelope;
      } catch (error) {
        if (error.code !== 'ENOENT') throw error;
        sealIdentity = null;
      }
      if (segmentOffset < segments.length - 1 && !sealed) {
        throw auditError(`audit segment ${segment} was superseded without a seal`);
      }
      const segmentHashState = crypto.createHash('sha256').update(bytes);
      segmentResults.push({
        name: segment,
        records: parsed.length,
        bytes: bytes.length,
        digest: `sha256:${segmentHashState.copy().digest('hex')}`,
        identity: segmentIdentity,
        hashState: segmentHashState,
        sealed,
        sealIdentity,
        ...(sealEnvelope ? { sealEnvelope } : {}),
      });
    }

    const checkpointsPath = path.join(index.runDir, 'checkpoints.dsse.jsonl');
    let checkpointEnvelopes = [];
    let checkpointBytes = 0;
    let checkpointHashState = crypto.createHash('sha256');
    let checkpointDigest = `sha256:${checkpointHashState.copy().digest('hex')}`;
    let checkpointIdentity = null;
    try {
      checkpointIdentity = {};
      const bytes = await trustedFile(
        checkpointsPath,
        MAX_CHECKPOINT_BYTES,
        { identity: checkpointIdentity },
      );
      checkpointBytes = bytes.length;
      checkpointHashState = crypto.createHash('sha256').update(bytes);
      checkpointDigest = `sha256:${checkpointHashState.copy().digest('hex')}`;
      checkpointEnvelopes = parseCanonicalJsonLines(
        bytes,
        'audit checkpoints',
      );
    } catch (error) {
      if (error.code !== 'ENOENT') throw error;
      checkpointIdentity = null;
    }
    if (checkpointIdentity && records.length === 0) {
      throw auditError('audit checkpoint log is empty without a pending append');
    }
    if (checkpointEnvelopes.length !== records.length) {
      throw auditError('audit checkpoint count does not match event count');
    }
    const checkpoints = checkpointEnvelopes.map((envelope, indexOffset) => {
      const verified = verifyDsseEnvelope(envelope, {
        payloadType: AUDIT_CHECKPOINT_PAYLOAD_TYPE,
        trustedKeys: [{ publicKeyPem: this.publicKeyPem }],
      });
      const statement = auditCheckpointStatement(verified.statement);
      if (jcsCanonicalize(statement) !== jcsCanonicalize(verified.statement)) {
        throw auditError(`audit checkpoint ${indexOffset + 1} is not normalized`);
      }
      const record = records[indexOffset];
      const location = recordLocations[indexOffset];
      if (
        statement.workspaceKey !== index.workspaceKey
        || statement.runId !== runId
        || statement.sequence !== record.sequence
        || statement.recordHash !== record.recordHash
        || statement.segment !== location.segment
        || statement.segmentBytes !== location.segmentBytes
      ) {
        throw auditError(`audit checkpoint ${indexOffset + 1} does not match its event`);
      }
      return { envelope, statement };
    });
    const lastRecord = records.at(-1) || null;
    let head = null;
    try {
      head = JSON.parse(
        (await trustedFile(path.join(index.runDir, 'head.json'), 64 * 1024))
          .toString('utf8'),
      );
    } catch (error) {
      if (error.code !== 'ENOENT') throw error;
    }
    if (records.length > 0 && !head) {
      throw auditError('audit head is missing for a non-empty ledger');
    }
    if (records.length === 0 && head) {
      throw auditError('audit head exists without a signed ledger record');
    }
    if (head) {
      if (
        head.schemaVersion !== 1
        || head.kind !== 'NoshAuditHead'
        || head.runId !== runId
        || head.workspaceKey !== index.workspaceKey
        || !/^(?:0|[1-9][0-9]*)$/.test(head.sequence || '')
        || head.sequence !== lastRecord.sequence
        || head.recordHash !== lastRecord.recordHash
        || head.segment !== segmentResults.at(-1)?.name
        || head.checkpointKeyId !== this.keyId
      ) {
        throw auditError('audit head does not match the signed ledger tail');
      }
    }
    const {
      state: payloadChunkState,
      summary: payloadChunks,
    } = verifyAuditPayloadChunks(records);
    const result = {
      ok: true,
      schemaVersion: 1,
      runId,
      workspaceKey: index.workspaceKey,
      keyId: this.keyId,
      eventCount: records.length,
      lastSequence: lastRecord?.sequence || '0',
      lastRecordHash: lastRecord?.recordHash || null,
      segmentCount: segmentResults.length,
      segments: segmentResults,
      checkpointCount: checkpoints.length,
      checkpointBytes,
      checkpointDigest,
      checkpointIdentity,
      checkpointHashState,
      durableHeadSequence: head?.sequence || '0',
      payloadChunks,
      payloadChunkState,
      records,
      checkpoints,
      runDir: index.runDir,
    };
    if (pending) await this.clearPendingAppend(index, pending);
    this.rememberAppendState(runId, result);
    return result;
  }

  async resolveRun(runId) {
    let run;
    try {
      run = await this.runResolver(validateRunId(runId));
    } catch (error) {
      if (error.code !== 'ENOENT') throw error;
      run = null;
    }
    if (!run) {
      throw auditError('Guard run does not exist', 'AUDIT_RUN_NOT_FOUND', 404);
    }
    if (
      (!run.workspaceKey || !run.workspaceIdentity?.dev || !run.workspaceIdentity?.ino)
      && typeof run.workdir === 'string'
    ) {
      const canonicalPath = await fs.realpath(path.resolve(run.workdir));
      const stat = await fs.stat(canonicalPath, { bigint: true });
      if (!stat.isDirectory()) {
        throw auditError('Guard run workspace is no longer a directory');
      }
      const workspaceKey = crypto
        .createHash('sha256')
        .update(canonicalPath)
        .digest('hex');
      if (run.workspaceKey && run.workspaceKey !== workspaceKey) {
        throw auditError('Guard run workspace key no longer matches its canonical path');
      }
      run = {
        ...run,
        workspaceKey,
        workspaceIdentity: { dev: String(stat.dev), ino: String(stat.ino) },
      };
    }
    return run;
  }

  async append(input) {
    const runId = validateRunId(input?.runId);
    return this.withRunLock(runId, async () => {
      try {
        const run = await this.resolveRun(runId);
        const payload = run.ordinaryInspection && input.eventType === 'tool.request'
          ? inspectionAuditPayload(input.payload) : input.payload;
        const normalized = normalizeAuditInput({
          ...input,
          payload: redactAuditValue(payload),
        }, run);
        const index = await this.ensureRun(run);
        let verified = this.appendStates.get(runId);
        let hasPendingAppend = false;
        try {
          await fs.lstat(this.pendingAppendPath(index.runDir));
          hasPendingAppend = true;
        } catch (error) {
          if (error.code !== 'ENOENT') throw error;
        }
        if (!verified || hasPendingAppend) {
          try {
            verified = await this.verifyRun(runId);
          } catch (error) {
            throw integrityError(error);
          }
        } else {
          try {
            await this.assertCachedHead(index, runId, verified);
          } catch (error) {
            throw integrityError(error);
          }
        }
        let priorSegment = verified.segments.at(-1) || null;
        const priorNeedsSeal = Boolean(
          priorSegment
          && !priorSegment.sealed
          && (
            priorSegment.records >= this.segmentRecords
            || priorSegment.bytes >= this.segmentBytes
          ),
        );
        const effectivePriorSegment = priorNeedsSeal
          ? { ...priorSegment, sealed: true }
          : priorSegment;
        let segmentIndex = effectivePriorSegment
          ? Number(SEGMENT_PATTERN.exec(effectivePriorSegment.name)[1])
          : 1;
        if (effectivePriorSegment?.sealed) segmentIndex += 1;
        if (segmentIndex > 999_999) {
          throw auditError(
            'audit run exhausted its segment namespace',
            'AUDIT_STORAGE_QUOTA_EXCEEDED',
            507,
          );
        }
        const segment = segmentName(segmentIndex);
        const sequence = String(BigInt(verified.lastSequence) + 1n);
        const record = createAuditRecord({
          ...normalized,
          eventId: crypto.randomUUID(),
          sequence,
          receivedAt: this.now().toISOString(),
          previousHash: verified.lastRecordHash,
        });
        const payloadChunkState = verified.payloadChunkState;
        consumeAuditPayloadRecord(payloadChunkState, record);
        const payloadChunks = auditPayloadChunkSummary(payloadChunkState);
        const recordLine = canonicalJsonLine(record);
        const segmentPath = path.join(index.runDir, segment);
        const expectedSegmentBytes = effectivePriorSegment?.name === segment
          ? effectivePriorSegment.bytes
          : 0;
        const resultingSegmentBytes = expectedSegmentBytes
          + Buffer.byteLength(recordLine, 'utf8');
        const checkpoint = auditCheckpointStatement({
          issuedAt: this.now().toISOString(),
          workspaceKey: index.workspaceKey,
          runId,
          sequence,
          recordHash: record.recordHash,
          segment,
          segmentBytes: resultingSegmentBytes,
        });
        const checkpointEnvelope = createDsseEnvelope(
          AUDIT_CHECKPOINT_PAYLOAD_TYPE,
          checkpoint,
          this.privateKeyPem,
        );
        const checkpointLine = canonicalJsonLine(checkpointEnvelope);
        const resultingCheckpointBytes = verified.checkpointBytes
          + Buffer.byteLength(checkpointLine, 'utf8');
        if (
          resultingSegmentBytes > MAX_SEGMENT_BYTES
          || resultingCheckpointBytes > MAX_CHECKPOINT_BYTES
        ) {
          throw auditError(
            'audit append exceeds an artifact size limit',
            'AUDIT_STORAGE_QUOTA_EXCEEDED',
            507,
          );
        }
        const recordsInSegment = (effectivePriorSegment?.name === segment
          ? effectivePriorSegment.records
          : 0) + 1;
        const sealsNewSegment = (
          recordsInSegment >= this.segmentRecords
          || resultingSegmentBytes >= this.segmentBytes
        );
        const head = {
          schemaVersion: 1,
          kind: 'NoshAuditHead',
          updatedAt: this.now().toISOString(),
          runId,
          workspaceKey: index.workspaceKey,
          sequence,
          recordHash: record.recordHash,
          segment,
          checkpointKeyId: this.keyId,
        };
        const headBytes = Buffer.byteLength(`${JSON.stringify(head, null, 2)}\n`, 'utf8');
        if (headBytes > MAX_HEAD_BYTES) {
          throw auditError('audit head exceeds its size limit');
        }
        const seals = [];
        if (priorNeedsSeal) {
          const priorBytes = await trustedFile(
            path.join(index.runDir, priorSegment.name),
            MAX_SEGMENT_BYTES,
          );
          if (priorBytes.length !== priorSegment.bytes) {
            throw auditError('audit prior segment changed before seal preparation');
          }
          const firstSequence = String(
            BigInt(verified.lastSequence) - BigInt(priorSegment.records) + 1n,
          );
          seals.push({
            segment: priorSegment.name,
            envelope: this.createSegmentSealEnvelope({
              index,
              segment: priorSegment.name,
              firstSequence,
              lastSequence: verified.lastSequence,
              recordCount: priorSegment.records,
              lastRecordHash: verified.lastRecordHash,
              bytes: priorBytes,
            }),
          });
        }
        if (sealsNewSegment) {
          let existingBytes = Buffer.alloc(0);
          try {
            existingBytes = await trustedFile(segmentPath, MAX_SEGMENT_BYTES);
          } catch (error) {
            if (error.code !== 'ENOENT' || expectedSegmentBytes !== 0) throw error;
          }
          if (existingBytes.length !== expectedSegmentBytes) {
            throw auditError('audit current segment changed before seal preparation');
          }
          seals.push({
            segment,
            envelope: this.createSegmentSealEnvelope({
              index,
              segment,
              firstSequence: String(BigInt(sequence) - BigInt(recordsInSegment) + 1n),
              lastSequence: sequence,
              recordCount: recordsInSegment,
              lastRecordHash: record.recordHash,
              bytes: Buffer.concat([existingBytes, Buffer.from(recordLine, 'utf8')]),
            }),
          });
        }
        const intent = {
          schemaVersion: 1,
          kind: 'NoshAuditAppendIntent',
          issuedAt: this.now().toISOString(),
          runId,
          workspaceKey: index.workspaceKey,
          prior: {
            sequence: verified.lastSequence,
            recordHash: verified.lastRecordHash,
            segment: priorSegment?.name || null,
            checkpointKeyId: this.keyId,
          },
          segment: {
            name: segment,
            expectedBytes: String(expectedSegmentBytes),
            resultingBytes: String(resultingSegmentBytes),
            priorDigest: effectivePriorSegment?.name === segment
              ? effectivePriorSegment.digest
              : sha256Digest(Buffer.alloc(0)),
          },
          checkpointExpectedBytes: String(verified.checkpointBytes),
          checkpointExpectedDigest: verified.checkpointDigest,
          record,
          checkpointEnvelope,
          seals,
          head,
        };
        const intentEnvelope = createDsseEnvelope(
          AUDIT_APPEND_INTENT_PAYLOAD_TYPE,
          intent,
          this.privateKeyPem,
        );
        const pendingLine = canonicalJsonLine(intentEnvelope);
        const pendingBytes = Buffer.byteLength(pendingLine, 'utf8');
        if (pendingBytes > MAX_PENDING_APPEND_BYTES) {
          throw auditError('audit pending append exceeds its size limit');
        }
        const quotaReservation = Buffer.byteLength(recordLine, 'utf8')
          + Buffer.byteLength(checkpointLine, 'utf8')
          + headBytes
          + pendingBytes
          + seals.reduce((total, entry) => (
            total + Buffer.byteLength(canonicalJsonLine(entry.envelope), 'utf8')
          ), 0);
        await this.cleanupOrphanTransactionTemps(index.runDir);
        await this.assertRunQuota(index.runDir, quotaReservation);
        await writeAtomicExclusive(this.pendingAppendPath(index.runDir), pendingLine);
        await this.injectFault('after-intent', { runId });
        const pending = await this.readPendingAppend(index);
        if (!pending) throw auditError('audit pending append disappeared before commit');
        let completed;
        try {
          completed = await this.completeFreshPendingAppend(index, pending, verified);
        } catch (error) {
          throw integrityError(error);
        }
        const committedHead = JSON.parse((await trustedFile(
          path.join(index.runDir, 'head.json'),
          MAX_HEAD_BYTES,
        )).toString('utf8'));
        if (
          completed.segmentIdentity.size !== resultingSegmentBytes
          || completed.checkpointIdentity.size !== resultingCheckpointBytes
          || jcsCanonicalize(committedHead) !== jcsCanonicalize(head)
        ) {
          throw auditError('audit append artifacts changed before commit cleanup');
        }
        const completedSealIdentities = new Map(
          completed.seals.map((entry) => [entry.segment, entry.identity]),
        );
        if (priorNeedsSeal) {
          priorSegment = {
            ...priorSegment,
            sealed: true,
            sealIdentity: completedSealIdentities.get(priorSegment.name),
          };
        }
        const sealed = sealsNewSegment;
        const segments = verified.segments.map((entry) => ({ ...entry }));
        if (priorSegment?.name === segment) {
          segments[segments.length - 1] = {
            ...segments.at(-1),
            records: recordsInSegment,
            bytes: resultingSegmentBytes,
            digest: completed.segmentFinalDigest,
            identity: completed.segmentIdentity,
            hashState: completed.segmentHashState,
            sealed,
            sealIdentity: sealed
              ? completedSealIdentities.get(segment)
              : null,
          };
        } else {
          if (priorSegment?.sealed && segments.length) {
            segments[segments.length - 1] = {
              ...segments.at(-1),
              sealed: true,
              sealIdentity: priorSegment.sealIdentity,
            };
          }
          segments.push({
            name: segment,
            records: recordsInSegment,
            bytes: resultingSegmentBytes,
            digest: completed.segmentFinalDigest,
            identity: completed.segmentIdentity,
            hashState: completed.segmentHashState,
            sealed,
            sealIdentity: sealed
              ? completedSealIdentities.get(segment)
              : null,
          });
        }
        const nextState = {
          lastSequence: sequence,
          lastRecordHash: record.recordHash,
          checkpointBytes: resultingCheckpointBytes,
          checkpointDigest: completed.checkpointFinalDigest,
          checkpointIdentity: completed.checkpointIdentity,
          checkpointHashState: completed.checkpointHashState,
          segments,
          payloadChunks,
          payloadChunkState,
        };
        try {
          await this.assertCachedHead(index, runId, nextState);
        } catch (error) {
          throw integrityError(error);
        }
        this.appendStates.set(runId, nextState);
        await this.clearPendingAppend(index, pending);
        return {
          accepted: true,
          eventId: record.eventId,
          sequence,
          recordHash: record.recordHash,
          producerTrust: record.producerTrust,
          durable: true,
        };
      } catch (error) {
        this.appendStates.delete(runId);
        throw error;
      }
    });
  }

  async status(runId) {
    const selectedRunId = validateRunId(runId);
    return this.withRunLock(selectedRunId, async () => {
      try {
        const verified = await this.verifyRun(selectedRunId);
        const sessions = new Set(
          verified.records.map((record) => record.sessionId).filter(Boolean),
        );
        return {
          available: true,
          healthy: true,
          ...publicVerification(verified),
          sessionCount: sessions.size,
        };
      } catch (error) {
        this.appendStates.delete(selectedRunId);
        return {
          available: true,
          healthy: false,
          runId: selectedRunId,
          keyId: this.keyId,
          integrity: {
            ok: false,
            code: String(error.code || '').startsWith('AUDIT_')
              ? error.code
              : 'AUDIT_INTEGRITY_FAILURE',
            message: error.message,
          },
        };
      }
    });
  }

  async verify(runId) {
    const selectedRunId = validateRunId(runId);
    return this.withRunLock(selectedRunId, async () => {
      try {
        return publicVerification(await this.verifyRun(selectedRunId));
      } catch (error) {
        this.appendStates.delete(selectedRunId);
        throw integrityError(error);
      }
    });
  }

  async sessions(runId) {
    const selectedRunId = validateRunId(runId);
    return this.withRunLock(selectedRunId, async () => {
      let verified;
      try {
        verified = await this.verifyRun(selectedRunId);
      } catch (error) {
        this.appendStates.delete(selectedRunId);
        throw integrityError(error);
      }
      const sessions = new Map();
      for (const record of verified.records) {
        const key = record.sessionId || '(unscoped)';
        const entry = sessions.get(key) || {
          sessionId: record.sessionId,
          firstSequence: record.sequence,
          lastSequence: record.sequence,
          eventCount: 0,
          sources: new Set(),
        };
        entry.lastSequence = record.sequence;
        entry.eventCount += 1;
        entry.sources.add(record.source);
        sessions.set(key, entry);
      }
      return {
        runId: selectedRunId,
        sessions: [...sessions.values()].map((entry) => ({
          ...entry,
          sources: [...entry.sources].sort(),
        })),
      };
    });
  }

  async events(runId, filters = {}) {
    const selectedRunId = validateRunId(runId);
    if (
      filters.after != null
      && !/^(?:0|[1-9][0-9]*)$/.test(String(filters.after))
    ) {
      throw new TypeError('audit event cursor must be an unsigned decimal integer');
    }
    const after = filters.after == null ? 0n : BigInt(filters.after);
    const limit = filters.limit == null ? 100 : Number(filters.limit);
    if (!Number.isSafeInteger(limit) || limit < 1 || limit > 1_000) {
      throw new TypeError('audit event limit must be between 1 and 1000');
    }
    return this.withRunLock(selectedRunId, async () => {
      let verified;
      try {
        verified = await this.verifyRun(selectedRunId);
      } catch (error) {
        this.appendStates.delete(selectedRunId);
        throw integrityError(error);
      }
      const matching = verified.records.filter((record) => (
        BigInt(record.sequence) > after
        && (filters.sessionId == null || record.sessionId === filters.sessionId)
        && (filters.source == null || record.source === filters.source)
        && (filters.eventType == null || record.eventType === filters.eventType)
      ));
      const selected = [];
      let selectedBytes = 0;
      for (const record of matching) {
        if (selected.length >= limit) break;
        const recordBytes = Buffer.byteLength(JSON.stringify(record), 'utf8')
          + (selected.length ? 1 : 0);
        if (selected.length && selectedBytes + recordBytes > this.maxEventPageBytes) break;
        selected.push(record);
        selectedBytes += recordBytes;
      }
      return {
        runId: selectedRunId,
        events: selected,
        nextAfter: selected.at(-1)?.sequence || String(after),
        hasMore: matching.length > selected.length,
        pageBytes: selectedBytes,
      };
    });
  }

  async traceIds(runId, filters = {}) {
    const selectedRunId = validateRunId(runId);
    return this.withRunLock(selectedRunId, async () => {
      let verified;
      try {
        verified = await this.verifyRun(selectedRunId);
      } catch (error) {
        this.appendStates.delete(selectedRunId);
        throw integrityError(error);
      }
      return verified.records
        .filter((record) => (
          record.traceId
          && (filters.source == null || record.source === filters.source)
        ))
        .map((record) => record.traceId);
    });
  }

  async prepareExport(runId, options = {}) {
    const selectedRunId = validateRunId(runId);
    const maxBytes = options.maxBytes ?? this.maxExportBytes;
    if (!Number.isSafeInteger(maxBytes) || maxBytes < 1) {
      throw new TypeError('audit export maxBytes must be a positive integer');
    }
    return this.withRunLock(selectedRunId, async () => {
      let verified;
      try {
        verified = await this.verifyRun(selectedRunId);
      } catch (error) {
        this.appendStates.delete(selectedRunId);
        throw integrityError(error);
      }
      const manifest = {
        schemaVersion: 1,
        kind: AUDIT_EXPORT_MANIFEST_KIND,
        exportedAt: this.now().toISOString(),
        runId: selectedRunId,
        workspaceKey: verified.workspaceKey,
        keyId: this.keyId,
        publicKeyPem: this.publicKeyPem,
        eventCount: verified.eventCount,
        checkpointCount: verified.checkpointCount,
        segmentCount: verified.segmentCount,
        lastSequence: verified.lastSequence,
        lastRecordHash: verified.lastRecordHash,
        payloadChunks: verified.payloadChunks,
      };
      const segmentSeals = verified.segments
        .filter((entry) => entry.sealed)
        .map((entry) => entry.sealEnvelope);
      if (segmentSeals.some((envelope) => !envelope)) {
        throw auditError('verified audit segment is missing its seal envelope');
      }
      let byteLength = 0;
      for (const document of auditExportDocuments(manifest, verified, segmentSeals)) {
        byteLength += Buffer.byteLength(canonicalJsonLine(document), 'utf8');
        if (byteLength > maxBytes) {
          throw auditError(
            `audit export exceeds the ${maxBytes} byte response limit`,
            'AUDIT_EXPORT_TOO_LARGE',
            413,
          );
        }
      }
      return {
        byteLength,
        async * [Symbol.asyncIterator]() {
          for (const document of auditExportDocuments(manifest, verified, segmentSeals)) {
            yield canonicalJsonLine(document);
          }
        },
      };
    });
  }

  async export(runId, options = {}) {
    const prepared = await this.prepareExport(runId, options);
    const chunks = [];
    for await (const chunk of prepared) chunks.push(chunk);
    return chunks.join('');
  }
}
