import crypto from 'node:crypto';
import { TextDecoder } from 'node:util';

export const AUDIT_PAYLOAD_CHUNK_EVENT_TYPE = 'audit.payload.chunk';
export const AUDIT_PAYLOAD_CHUNK_PROTOCOL = 'nosh-audit-payload-v1';
export const AUDIT_PAYLOAD_CHUNK_BYTES = 384 * 1024;
export const AUDIT_MAX_CHUNKED_PAYLOAD_BYTES = 256 * 1024 * 1024;

const MAX_CHUNKS = Math.ceil(
  AUDIT_MAX_CHUNKED_PAYLOAD_BYTES / AUDIT_PAYLOAD_CHUNK_BYTES,
);
const MAX_PENDING_GROUPS = 64;
const DIGEST_PATTERN = /^sha256:[a-f0-9]{64}$/;
const GROUP_ID_PATTERN = /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/;
const DECIMAL_PATTERN = /^(?:0|[1-9][0-9]*)$/;
const EVENT_TYPE_PATTERN = /^[A-Za-z][A-Za-z0-9_.:-]{0,127}$/;
const BASE64_PATTERN = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
const CHUNK_FIELDS = new Set([
  'chunkGroupId',
  'count',
  'data',
  'encoding',
  'index',
  'parentEventType',
  'payloadDigest',
  'protocol',
]);
const COMMIT_FIELDS = new Set([
  'bytes',
  'chunkGroupId',
  'chunkRecords',
  'chunked',
  'chunks',
  'committed',
  'encoding',
  'parentEventType',
  'payloadDigest',
  'protocol',
]);
const CHUNK_RECORD_FIELDS = new Set(['recordHash', 'sequence']);
const IDENTITY_FIELDS = [
  'source',
  'observedAt',
  'sessionId',
  'turnId',
  'agentId',
  'traceId',
  'producerTrust',
  'payloadState',
];
const utf8Decoder = new TextDecoder('utf-8', { fatal: true });

function payloadError(message) {
  const error = new Error(`audit payload chunk protocol violation: ${message}`);
  error.code = 'AUDIT_PAYLOAD_INTEGRITY_FAILURE';
  error.statusCode = 409;
  return error;
}

function exactObject(value, fields, label) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw payloadError(`${label} must be an object`);
  }
  const keys = Object.keys(value);
  if (keys.length !== fields.size || keys.some((key) => !fields.has(key))) {
    throw payloadError(`${label} has missing or unsupported fields`);
  }
  return value;
}

function positiveInteger(value, maximum, label) {
  if (!Number.isSafeInteger(value) || value < 1 || value > maximum) {
    throw payloadError(`${label} is invalid`);
  }
  return value;
}

function groupId(value) {
  if (typeof value !== 'string' || !GROUP_ID_PATTERN.test(value)) {
    throw payloadError('chunk group ID is invalid');
  }
  return value;
}

function digest(value, label = 'payload digest') {
  if (typeof value !== 'string' || !DIGEST_PATTERN.test(value)) {
    throw payloadError(`${label} is invalid`);
  }
  return value;
}

function eventType(value) {
  if (
    typeof value !== 'string'
    || !EVENT_TYPE_PATTERN.test(value)
    || value === AUDIT_PAYLOAD_CHUNK_EVENT_TYPE
  ) {
    throw payloadError('parent event type is invalid');
  }
  return value;
}

function canonicalBase64(value) {
  if (
    typeof value !== 'string'
    || !value
    || !BASE64_PATTERN.test(value)
  ) {
    throw payloadError('chunk data is not canonical base64');
  }
  const decoded = Buffer.from(value, 'base64');
  if (
    decoded.length < 1
    || decoded.length > AUDIT_PAYLOAD_CHUNK_BYTES
    || decoded.toString('base64') !== value
  ) {
    throw payloadError('chunk data is not canonical base64');
  }
  return decoded;
}

function recordIdentity(record) {
  return Object.fromEntries(IDENTITY_FIELDS.map((field) => [
    field,
    record[field] ?? null,
  ]));
}

function sameIdentity(left, right) {
  return IDENTITY_FIELDS.every((field) => left[field] === right[field]);
}

export function createAuditPayloadChunkState() {
  return {
    pending: new Map(),
    used: new Set(),
    committedGroupCount: 0,
    pendingChunkCount: 0,
    pendingBytes: 0,
  };
}

function consumeChunk(state, record) {
  const payload = exactObject(record.payload, CHUNK_FIELDS, 'chunk payload');
  if (payload.protocol !== AUDIT_PAYLOAD_CHUNK_PROTOCOL) {
    throw payloadError('chunk protocol is unsupported');
  }
  const id = groupId(payload.chunkGroupId);
  const parentEventType = eventType(payload.parentEventType);
  const payloadDigest = digest(payload.payloadDigest);
  const count = positiveInteger(payload.count, MAX_CHUNKS, 'chunk count');
  if (
    !Number.isSafeInteger(payload.index)
    || payload.index < 0
    || payload.index >= count
  ) {
    throw payloadError('chunk index is invalid');
  }
  if (payload.encoding !== 'base64') {
    throw payloadError('chunk encoding is unsupported');
  }
  const decoded = canonicalBase64(payload.data);
  if (payload.index < count - 1 && decoded.length !== AUDIT_PAYLOAD_CHUNK_BYTES) {
    throw payloadError('non-final chunk has an invalid byte length');
  }

  let group = state.pending.get(id);
  if (!group) {
    if (state.used.has(id)) throw payloadError('chunk group ID was reused');
    if (payload.index !== 0) throw payloadError('chunk group does not start at index zero');
    if (state.pending.size >= MAX_PENDING_GROUPS) {
      throw payloadError('too many pending chunk groups');
    }
    state.used.add(id);
    group = {
      count,
      payloadDigest,
      parentEventType,
      identity: recordIdentity(record),
      chunks: [],
      records: [],
      bytes: 0,
    };
    state.pending.set(id, group);
  } else if (
    group.count !== count
    || group.payloadDigest !== payloadDigest
    || group.parentEventType !== parentEventType
    || !sameIdentity(group.identity, recordIdentity(record))
  ) {
    throw payloadError('chunk metadata changed within a group');
  }
  if (payload.index !== group.chunks.length) {
    throw payloadError('chunk index is duplicate or out of order');
  }
  if (state.pendingChunkCount >= MAX_CHUNKS) {
    throw payloadError('too many pending chunks');
  }
  if (
    group.bytes > AUDIT_MAX_CHUNKED_PAYLOAD_BYTES - decoded.length
    || state.pendingBytes > AUDIT_MAX_CHUNKED_PAYLOAD_BYTES - decoded.length
  ) {
    throw payloadError('pending chunks exceed their byte limit');
  }
  group.bytes += decoded.length;
  group.chunks.push(decoded);
  group.records.push({ sequence: record.sequence, recordHash: record.recordHash });
  state.pendingChunkCount += 1;
  state.pendingBytes += decoded.length;
}

function consumeCommit(state, record) {
  const payload = exactObject(record.payload, COMMIT_FIELDS, 'chunk commit');
  if (payload.protocol !== AUDIT_PAYLOAD_CHUNK_PROTOCOL) {
    throw payloadError('chunk commit protocol is unsupported');
  }
  if (payload.chunked !== true || payload.committed !== true) {
    throw payloadError('chunk commit marker is invalid');
  }
  const id = groupId(payload.chunkGroupId);
  const parentEventType = eventType(payload.parentEventType);
  const payloadDigest = digest(payload.payloadDigest);
  const bytes = positiveInteger(
    payload.bytes,
    AUDIT_MAX_CHUNKED_PAYLOAD_BYTES,
    'chunked payload byte count',
  );
  const chunks = positiveInteger(payload.chunks, MAX_CHUNKS, 'chunk count');
  if (payload.encoding !== 'base64-json-utf8') {
    throw payloadError('chunk commit encoding is unsupported');
  }
  if (!Array.isArray(payload.chunkRecords) || payload.chunkRecords.length !== chunks) {
    throw payloadError('chunk commit record list does not match its chunk count');
  }
  const group = state.pending.get(id);
  if (!group) throw payloadError('chunk commit has no pending chunk group');
  if (
    record.eventType !== parentEventType
    || group.parentEventType !== parentEventType
    || group.payloadDigest !== payloadDigest
    || group.count !== chunks
    || group.chunks.length !== chunks
    || group.bytes !== bytes
    || Math.ceil(bytes / AUDIT_PAYLOAD_CHUNK_BYTES) !== chunks
    || !sameIdentity(group.identity, recordIdentity(record))
  ) {
    throw payloadError('chunk commit does not match its chunk group');
  }
  for (let index = 0; index < payload.chunkRecords.length; index += 1) {
    const reference = exactObject(
      payload.chunkRecords[index],
      CHUNK_RECORD_FIELDS,
      `chunk record reference ${index}`,
    );
    if (
      typeof reference.sequence !== 'string'
      || !DECIMAL_PATTERN.test(reference.sequence)
      || typeof reference.recordHash !== 'string'
      || !DIGEST_PATTERN.test(reference.recordHash)
      || reference.sequence !== group.records[index].sequence
      || reference.recordHash !== group.records[index].recordHash
    ) {
      throw payloadError(`chunk record reference ${index} does not match its signed record`);
    }
  }
  const decoded = Buffer.concat(group.chunks, group.bytes);
  const actualDigest = `sha256:${crypto.createHash('sha256').update(decoded).digest('hex')}`;
  if (actualDigest !== payloadDigest) {
    throw payloadError('chunked payload digest does not match its bytes');
  }
  try {
    JSON.parse(utf8Decoder.decode(decoded));
  } catch {
    throw payloadError('chunked payload is not valid UTF-8 JSON');
  }
  state.pending.delete(id);
  state.committedGroupCount += 1;
  state.pendingChunkCount -= group.chunks.length;
  state.pendingBytes -= group.bytes;
}

export function consumeAuditPayloadRecord(state, record) {
  if (!record || typeof record !== 'object' || Array.isArray(record)) {
    throw new TypeError('audit record is invalid');
  }
  if (record.eventType === AUDIT_PAYLOAD_CHUNK_EVENT_TYPE) {
    consumeChunk(state, record);
    return;
  }
  const payload = record.payload;
  const looksLikeCommit = Boolean(
    payload
    && typeof payload === 'object'
    && !Array.isArray(payload)
    && (
      payload.protocol === AUDIT_PAYLOAD_CHUNK_PROTOCOL
      || (
        payload.chunked === true
        && payload.committed === true
        && Object.hasOwn(payload, 'chunkGroupId')
      )
    )
  );
  if (looksLikeCommit) consumeCommit(state, record);
}

export function auditPayloadChunkSummary(state) {
  return {
    schemaVersion: 1,
    protocol: AUDIT_PAYLOAD_CHUNK_PROTOCOL,
    complete: state.pending.size === 0,
    committedGroupCount: state.committedGroupCount,
    pendingGroupCount: state.pending.size,
    pendingChunkCount: state.pendingChunkCount,
  };
}

export function verifyAuditPayloadChunks(records) {
  const state = createAuditPayloadChunkState();
  for (const record of records) consumeAuditPayloadRecord(state, record);
  return { state, summary: auditPayloadChunkSummary(state) };
}
