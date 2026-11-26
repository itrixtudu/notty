import crypto from 'node:crypto';

export const AUDIT_EVENT_SCHEMA_VERSION = 1;
export const AUDIT_EVENT_KIND = 'NoshAuditEvent';
export const AUDIT_CHECKPOINT_PAYLOAD_TYPE =
  'application/vnd.notty.audit-checkpoint.v1+json';
export const AUDIT_SEGMENT_SEAL_PAYLOAD_TYPE =
  'application/vnd.notty.audit-segment-seal.v1+json';
export const AUDIT_EXPORT_MANIFEST_KIND = 'NoshAuditExportManifest';
export const AUDIT_MAX_EVENT_BYTES = 768 * 1024;
export const AUDIT_PRODUCER_TRUST = Object.freeze({
  HOST_INTERNAL: 'host-internal',
  HOST_AUTHENTICATED: 'host-authenticated',
  RUNNER_UNTRUSTED: 'runner-untrusted',
});

const DIGEST_PATTERN = /^sha256:[a-f0-9]{64}$/;
const WORKSPACE_KEY_PATTERN = /^[a-f0-9]{64}$/;
const RUN_ID_PATTERN = /^(?!\.{1,2}$)[A-Za-z0-9_.-]{1,255}$/;
const NAME_PATTERN = /^[A-Za-z][A-Za-z0-9_.:-]{0,127}$/;
const DECIMAL_PATTERN = /^(?:0|[1-9][0-9]*)$/;
const PAYLOAD_STATES = new Set([
  'captured',
  'redacted',
  'omitted',
  'truncated',
]);
const PRODUCER_TRUST_VALUES = new Set(Object.values(AUDIT_PRODUCER_TRUST));

function assertUnicodeScalarString(value, label) {
  for (let index = 0; index < value.length; index += 1) {
    const code = value.charCodeAt(index);
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = value.charCodeAt(index + 1);
      if (!Number.isInteger(next) || next < 0xdc00 || next > 0xdfff) {
        throw new TypeError(`${label} contains an unpaired high surrogate`);
      }
      index += 1;
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      throw new TypeError(`${label} contains an unpaired low surrogate`);
    }
  }
}

function canonicalizeValue(value, label, ancestors) {
  if (value === null || typeof value === 'boolean') return JSON.stringify(value);
  if (typeof value === 'string') {
    assertUnicodeScalarString(value, label);
    if (Buffer.byteLength(value, 'utf8') > AUDIT_MAX_EVENT_BYTES) {
      throw new TypeError(`${label} exceeds the audit string byte limit`);
    }
    return JSON.stringify(value);
  }
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) throw new TypeError(`${label} must be finite`);
    return JSON.stringify(value);
  }
  if (typeof value !== 'object' || ArrayBuffer.isView(value)) {
    throw new TypeError(`${label} is not an I-JSON value`);
  }
  if (ancestors.has(value)) throw new TypeError(`${label} contains a cycle`);
  const prototype = Object.getPrototypeOf(value);
  if (prototype !== Object.prototype && prototype !== null && !Array.isArray(value)) {
    throw new TypeError(`${label} must contain only plain JSON objects`);
  }
  ancestors.add(value);
  let result;
  if (Array.isArray(value)) {
    result = `[${value.map((entry, index) => (
      canonicalizeValue(entry, `${label}[${index}]`, ancestors)
    )).join(',')}]`;
  } else {
    const keys = Object.keys(value).sort();
    result = `{${keys.map((key) => {
      assertUnicodeScalarString(key, `${label} key`);
      if (Buffer.byteLength(key, 'utf8') > 256) {
        throw new TypeError(`${label} contains an oversized object key`);
      }
      if (value[key] === undefined) {
        throw new TypeError(`${label}.${key} must not be undefined`);
      }
      return `${JSON.stringify(key)}:${canonicalizeValue(
        value[key],
        `${label}.${key}`,
        ancestors,
      )}`;
    }).join(',')}}`;
  }
  ancestors.delete(value);
  return result;
}

// RFC 8785 JSON canonicalization with an audit-specific bounded string limit.
export function auditCanonicalize(value) {
  return canonicalizeValue(value, '$', new Set());
}

function plainObject(value, label) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new TypeError(`${label} must be an object`);
  }
  return value;
}

function boundedString(value, label, maximum, pattern = null) {
  if (
    typeof value !== 'string'
    || !value
    || Buffer.byteLength(value, 'utf8') > maximum
    || /[\u0000-\u001f\u007f]/.test(value)
    || (pattern && !pattern.test(value))
  ) {
    throw new TypeError(`${label} is invalid`);
  }
  return value;
}

function optionalIdentifier(value, label) {
  if (value == null) return null;
  return boundedString(value, label, 255);
}

function producerTrust(value) {
  if (!PRODUCER_TRUST_VALUES.has(value)) {
    throw new TypeError('producerTrust is invalid');
  }
  return value;
}

function isoTimestamp(value, label) {
  const time = Date.parse(value);
  if (typeof value !== 'string' || !Number.isFinite(time)) {
    throw new TypeError(`${label} must be an ISO timestamp`);
  }
  return new Date(time).toISOString();
}

function normalizedWorkspace(run) {
  const workspaceKey = boundedString(
    run.workspaceKey,
    'workspace key',
    64,
    WORKSPACE_KEY_PATTERN,
  );
  const identity = plainObject(run.workspaceIdentity, 'workspace identity');
  return {
    workspaceKey,
    dev: boundedString(identity.dev, 'workspace device', 32, /^[0-9]+$/),
    ino: boundedString(identity.ino, 'workspace inode', 32, /^[0-9]+$/),
  };
}

function domainDigest(domain, value) {
  return `sha256:${crypto
    .createHash('sha256')
    .update(domain, 'utf8')
    .update('\0', 'utf8')
    .update(auditCanonicalize(value), 'utf8')
    .digest('hex')}`;
}

export function validateRunId(value) {
  return boundedString(value, 'runId', 255, RUN_ID_PATTERN);
}

export function validateWorkspaceKey(value) {
  return boundedString(value, 'workspaceKey', 64, WORKSPACE_KEY_PATTERN);
}

export function normalizeAuditInput(input, run) {
  plainObject(input, 'audit event');
  const allowed = new Set([
    'runId',
    'workspaceKey',
    'source',
    'eventType',
    'observedAt',
    'sessionId',
    'turnId',
    'agentId',
    'traceId',
    'payloadState',
    'payload',
    'producerTrust',
  ]);
  for (const key of Object.keys(input)) {
    if (!allowed.has(key)) {
      throw new TypeError(`audit event contains unsupported field ${key}`);
    }
  }
  const runId = validateRunId(input.runId);
  if (run.runId !== runId) {
    throw new Error('audit event run identity does not match Guard state');
  }
  const workspace = normalizedWorkspace(run);
  if (input.workspaceKey != null && input.workspaceKey !== workspace.workspaceKey) {
    const error = new Error('audit event workspace does not match Guard state');
    error.code = 'AUDIT_WORKSPACE_MISMATCH';
    error.statusCode = 403;
    throw error;
  }
  const payloadState = input.payloadState || 'redacted';
  if (!PAYLOAD_STATES.has(payloadState)) {
    throw new TypeError('payloadState is invalid');
  }
  const payload = input.payload === undefined ? null : input.payload;
  const canonicalPayload = auditCanonicalize(payload);
  if (Buffer.byteLength(canonicalPayload, 'utf8') > AUDIT_MAX_EVENT_BYTES) {
    const error = new Error(
      `audit event payload exceeds ${AUDIT_MAX_EVENT_BYTES} bytes`,
    );
    error.code = 'AUDIT_EVENT_TOO_LARGE';
    error.statusCode = 413;
    throw error;
  }
  return {
    runId,
    workspace,
    source: boundedString(input.source, 'source', 128, NAME_PATTERN),
    eventType: boundedString(input.eventType, 'eventType', 128, NAME_PATTERN),
    observedAt: input.observedAt == null
      ? null
      : isoTimestamp(input.observedAt, 'observedAt'),
    sessionId: optionalIdentifier(input.sessionId, 'sessionId'),
    turnId: optionalIdentifier(input.turnId, 'turnId'),
    agentId: optionalIdentifier(input.agentId, 'agentId'),
    traceId: optionalIdentifier(input.traceId, 'traceId'),
    payloadState,
    payload,
    producerTrust: producerTrust(
      input.producerTrust || AUDIT_PRODUCER_TRUST.HOST_INTERNAL,
    ),
  };
}

export function createAuditRecord(input) {
  const unsigned = {
    schemaVersion: AUDIT_EVENT_SCHEMA_VERSION,
    kind: AUDIT_EVENT_KIND,
    eventId: boundedString(input.eventId, 'eventId', 64, /^[a-f0-9-]+$/),
    sequence: boundedString(input.sequence, 'sequence', 32, DECIMAL_PATTERN),
    receivedAt: isoTimestamp(input.receivedAt, 'receivedAt'),
    observedAt: input.observedAt == null
      ? null
      : isoTimestamp(input.observedAt, 'observedAt'),
    project: {
      workspaceKey: validateWorkspaceKey(input.workspace.workspaceKey),
      dev: boundedString(input.workspace.dev, 'workspace device', 32, /^[0-9]+$/),
      ino: boundedString(input.workspace.ino, 'workspace inode', 32, /^[0-9]+$/),
    },
    runId: validateRunId(input.runId),
    source: boundedString(input.source, 'source', 128, NAME_PATTERN),
    eventType: boundedString(input.eventType, 'eventType', 128, NAME_PATTERN),
    sessionId: optionalIdentifier(input.sessionId, 'sessionId'),
    turnId: optionalIdentifier(input.turnId, 'turnId'),
    agentId: optionalIdentifier(input.agentId, 'agentId'),
    traceId: optionalIdentifier(input.traceId, 'traceId'),
    producerTrust: producerTrust(input.producerTrust),
    payloadState: PAYLOAD_STATES.has(input.payloadState)
      ? input.payloadState
      : (() => { throw new TypeError('payloadState is invalid'); })(),
    payload: input.payload,
    previousHash: input.previousHash == null
      ? null
      : boundedString(input.previousHash, 'previousHash', 71, DIGEST_PATTERN),
  };
  return {
    ...unsigned,
    recordHash: domainDigest('notty-audit-event-v1', unsigned),
  };
}

export function verifyAuditRecord(record, expected = {}) {
  plainObject(record, 'audit record');
  const { recordHash, ...unsigned } = record;
  if (typeof recordHash !== 'string' || !DIGEST_PATTERN.test(recordHash)) {
    throw new Error('audit record hash is invalid');
  }
  if (domainDigest('notty-audit-event-v1', unsigned) !== recordHash) {
    throw new Error('audit record hash does not match its contents');
  }
  if (record.kind !== AUDIT_EVENT_KIND || record.schemaVersion !== 1) {
    throw new Error('audit record schema is unsupported');
  }
  // Records written before producer authentication was introduced do not
  // contain this signed field. Preserve their verifiability while requiring
  // every newer record that carries it to use a known trust class.
  if (record.producerTrust !== undefined) producerTrust(record.producerTrust);
  if (!DECIMAL_PATTERN.test(record.sequence)) {
    throw new Error('audit record sequence is invalid');
  }
  if (expected.sequence != null && record.sequence !== String(expected.sequence)) {
    throw new Error('audit record sequence is discontinuous');
  }
  if (expected.previousHash !== undefined && record.previousHash !== expected.previousHash) {
    throw new Error('audit record hash chain is discontinuous');
  }
  if (expected.runId != null && record.runId !== expected.runId) {
    throw new Error('audit record run identity changed');
  }
  if (
    expected.workspaceKey != null
    && record.project?.workspaceKey !== expected.workspaceKey
  ) {
    throw new Error('audit record workspace identity changed');
  }
  return record;
}

export function auditCheckpointStatement(input) {
  return {
    apiVersion: 'notty.dev/v1alpha1',
    kind: 'NoshAuditCheckpoint',
    schemaVersion: 1,
    issuedAt: isoTimestamp(input.issuedAt, 'issuedAt'),
    workspaceKey: validateWorkspaceKey(input.workspaceKey),
    runId: validateRunId(input.runId),
    sequence: boundedString(input.sequence, 'sequence', 32, DECIMAL_PATTERN),
    recordHash: boundedString(input.recordHash, 'recordHash', 71, DIGEST_PATTERN),
    segment: boundedString(input.segment, 'segment', 64, /^[A-Za-z0-9_.-]+$/),
    segmentBytes: boundedString(
      String(input.segmentBytes),
      'segmentBytes',
      32,
      DECIMAL_PATTERN,
    ),
  };
}

export function auditSegmentSealStatement(input) {
  return {
    apiVersion: 'notty.dev/v1alpha1',
    kind: 'NoshAuditSegmentSeal',
    schemaVersion: 1,
    issuedAt: isoTimestamp(input.issuedAt, 'issuedAt'),
    workspaceKey: validateWorkspaceKey(input.workspaceKey),
    runId: validateRunId(input.runId),
    segment: boundedString(input.segment, 'segment', 64, /^[A-Za-z0-9_.-]+$/),
    firstSequence: boundedString(
      input.firstSequence,
      'firstSequence',
      32,
      DECIMAL_PATTERN,
    ),
    lastSequence: boundedString(
      input.lastSequence,
      'lastSequence',
      32,
      DECIMAL_PATTERN,
    ),
    recordCount: boundedString(
      String(input.recordCount),
      'recordCount',
      32,
      DECIMAL_PATTERN,
    ),
    lastRecordHash: boundedString(
      input.lastRecordHash,
      'lastRecordHash',
      71,
      DIGEST_PATTERN,
    ),
    segmentDigest: boundedString(
      input.segmentDigest,
      'segmentDigest',
      71,
      DIGEST_PATTERN,
    ),
    segmentBytes: boundedString(
      String(input.segmentBytes),
      'segmentBytes',
      32,
      DECIMAL_PATTERN,
    ),
  };
}

export function canonicalJsonLine(value) {
  return `${auditCanonicalize(value)}\n`;
}
