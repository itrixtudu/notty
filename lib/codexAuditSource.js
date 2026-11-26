import crypto from 'node:crypto';
import fs from 'node:fs';
import fsp from 'node:fs/promises';
import path from 'node:path';
import { TextDecoder } from 'node:util';

import { recordAuditEvent } from './auditClient.js';

const MAX_LINE_BYTES = 8 * 1024 * 1024;
const MAX_DISCOVERY_ENTRIES = 50_000;
const MAX_SCAN_BYTES = 512 * 1024 * 1024;
const TRANSCRIPT_DIRECTORIES = Object.freeze(['sessions', 'archived_sessions']);
const NEWLINE = Buffer.from('\n');
const SHA256_DIGEST_PATTERN = /^sha256:[0-9a-f]{64}$/;
const DECIMAL_PATTERN = /^(?:0|[1-9][0-9]*)$/;
const SIGNED_DECIMAL_PATTERN = /^-?(?:0|[1-9][0-9]*)$/;
const STRICT_UTF8_DECODER = new TextDecoder('utf-8', { fatal: true });

export const CODEX_AUDIT_MAX_CURSOR_BYTES = 32 * 1024 * 1024;
export const CODEX_AUDIT_MAX_CURSOR_ENTRY_BYTES = 9 * 1024;
export const CODEX_AUDIT_MAX_PERSISTED_PATH_BYTES = 4 * 1024;
export const CODEX_AUDIT_MAX_CURSOR_ENTRIES = Math.floor(
  (CODEX_AUDIT_MAX_CURSOR_BYTES - 2) / (CODEX_AUDIT_MAX_CURSOR_ENTRY_BYTES + 1),
);
const MAX_TRANSCRIPT_FILES = CODEX_AUDIT_MAX_CURSOR_ENTRIES;

function sourceLimitError(reason, message) {
  const error = new Error(message);
  error.code = 'CODEX_AUDIT_SOURCE_LIMIT';
  error.reason = reason;
  return error;
}

function positiveLimit(value, fallback, label) {
  const selected = value ?? fallback;
  if (!Number.isSafeInteger(selected) || selected < 1) {
    throw new TypeError(`${label} must be a positive integer`);
  }
  return selected;
}

function boundedPositiveLimit(value, fallback, maximum, label) {
  const selected = positiveLimit(value, fallback, label);
  if (selected > maximum) {
    throw new TypeError(`${label} must not exceed ${maximum}`);
  }
  return selected;
}

function digest(value) {
  return crypto.createHash('sha256')
    .update(Buffer.isBuffer(value) ? value : String(value))
    .digest('hex');
}

function isPlainObject(value) {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

function serializedStringBytes(value) {
  return Buffer.byteLength(JSON.stringify(value), 'utf8');
}

function recordedDirectory(value) {
  if (typeof value !== 'string' || !path.isAbsolute(value) || value.includes('\0')) {
    return null;
  }
  const resolved = path.resolve(value);
  return serializedStringBytes(resolved) <= CODEX_AUDIT_MAX_PERSISTED_PATH_BYTES
    ? resolved
    : null;
}

function recordedSourcePath(value) {
  if (
    typeof value !== 'string'
    || !value
    || path.isAbsolute(value)
    || value === '..'
    || value.startsWith(`..${path.sep}`)
    || value.includes('\0')
    || serializedStringBytes(value) > CODEX_AUDIT_MAX_PERSISTED_PATH_BYTES
  ) return null;
  return value;
}

function isWithinWorkspace(candidate, workspace) {
  if (!candidate) return false;
  const relative = path.relative(workspace, candidate);
  return relative === '' || (!relative.startsWith(`..${path.sep}`) && relative !== '..' && !path.isAbsolute(relative));
}

function sourceIdentity(stat) {
  return `${stat.dev}:${stat.ino}`;
}

function sourceVersion(stat) {
  return {
    size: String(stat.size),
    mtimeNs: String(stat.mtimeNs),
    ctimeNs: String(stat.ctimeNs),
  };
}

function cursorMatchesSource(cursor, stat) {
  if (!cursor || cursor.missing) return false;
  const version = sourceVersion(stat);
  return String(cursor.size) === version.size
    && cursor.mtimeNs === version.mtimeNs
    && cursor.ctimeNs === version.ctimeNs;
}

function cursorEntryBytes(identity, cursor) {
  const encodedKey = JSON.stringify(identity);
  const encodedValue = JSON.stringify(cursor);
  if (typeof encodedKey !== 'string' || typeof encodedValue !== 'string') return Infinity;
  return Buffer.byteLength(`${encodedKey}:${encodedValue}`, 'utf8');
}

function validCursorState(cursor, identity = null) {
  if (!isPlainObject(cursor)) return false;
  const allowed = new Set([
    'context',
    'ctimeNs',
    'dev',
    'discardingOversized',
    'ino',
    'missing',
    'mtimeNs',
    'offset',
    'oversizedBytes',
    'oversizedRecordOffset',
    'partialBytes',
    'path',
    'prefixDigest',
    'size',
  ]);
  if (Object.keys(cursor).some((key) => !allowed.has(key))) return false;
  if (!recordedSourcePath(cursor.path)) return false;
  if (
    typeof cursor.dev !== 'string'
    || typeof cursor.ino !== 'string'
    || !DECIMAL_PATTERN.test(cursor.dev)
    || !DECIMAL_PATTERN.test(cursor.ino)
  ) return false;
  if (identity != null && identity !== `${cursor.dev}:${cursor.ino}`) return false;
  if (typeof cursor.size !== 'string' || !DECIMAL_PATTERN.test(cursor.size)) return false;
  if (typeof cursor.mtimeNs !== 'string' || !SIGNED_DECIMAL_PATTERN.test(cursor.mtimeNs)) {
    return false;
  }
  if (typeof cursor.ctimeNs !== 'string' || !SIGNED_DECIMAL_PATTERN.test(cursor.ctimeNs)) {
    return false;
  }
  if (!Number.isSafeInteger(cursor.offset) || cursor.offset < 0) return false;
  if (!Number.isSafeInteger(cursor.partialBytes) || cursor.partialBytes < 0) return false;
  if (typeof cursor.prefixDigest !== 'string' || !SHA256_DIGEST_PATTERN.test(cursor.prefixDigest)) {
    return false;
  }
  if (!isPlainObject(cursor.context)) return false;
  if (Object.keys(cursor.context).some((key) => !['cwd', 'sessionId'].includes(key))) return false;
  if (
    cursor.context.sessionId != null
    && !/^codex-[a-f0-9]{32}$/.test(cursor.context.sessionId)
  ) return false;
  if (cursor.context.cwd != null && recordedDirectory(cursor.context.cwd) !== cursor.context.cwd) {
    return false;
  }
  if (cursor.missing !== undefined && cursor.missing !== true) return false;
  if (cursor.discardingOversized === true) {
    if (
      !Number.isSafeInteger(cursor.oversizedRecordOffset)
      || cursor.oversizedRecordOffset < 0
      || cursor.oversizedRecordOffset > cursor.offset
      || !Number.isSafeInteger(cursor.oversizedBytes)
      || cursor.oversizedBytes < 1
    ) return false;
  } else if (
    cursor.discardingOversized !== undefined
    || cursor.oversizedRecordOffset !== undefined
    || cursor.oversizedBytes !== undefined
  ) {
    return false;
  }
  return identity == null
    || cursorEntryBytes(identity, cursor) <= CODEX_AUDIT_MAX_CURSOR_ENTRY_BYTES;
}

function safeSessionId(value) {
  return typeof value === 'string' && value
    ? `codex-${digest(value).slice(0, 32)}`
    : null;
}

function responsePayload(row) {
  return ['response_item', 'event_msg'].includes(row?.type) && isPlainObject(row.payload)
    ? row.payload
    : row;
}

function requestLike(payload) {
  const type = payload?.type;
  return typeof type === 'string' && (
    type.endsWith('_call')
    || type === 'tool_use'
  );
}

function resultLike(payload) {
  const type = payload?.type;
  return typeof type === 'string' && (
    type.endsWith('_output')
    || type === 'tool_result'
  );
}

function messageLike(payload, row) {
  const type = payload?.type;
  if (type === 'message' || type === 'agent_message' || type === 'user_message') return true;
  return row?.type === 'event_msg' && ['agent_message', 'user_message'].includes(type);
}

function callIdentity(payload) {
  const value = payload?.call_id ?? payload?.id ?? payload?.tool_use_id;
  return typeof value === 'string' && value ? value : null;
}

export function normalizeCodexTranscriptRow(row, context = {}) {
  if (!isPlainObject(row)) return { context, event: null, error: 'non-object-record' };

  if (row.type === 'session_meta') {
    const payload = isPlainObject(row.payload) ? row.payload : {};
    const next = {
      ...context,
      sessionId: safeSessionId(payload.id),
      cwd: recordedDirectory(payload.cwd),
    };
    return {
      context: next,
      event: {
        source: 'codex.transcript',
        eventType: 'conversation.session',
        sessionId: next.sessionId,
        payloadState: 'captured',
        payload: {
          cwd: next.cwd,
          sourceTrust: context.sourceTrust || 'observed-mutable-source',
        },
      },
    };
  }

  if (row.type === 'turn_context') {
    const payload = isPlainObject(row.payload) ? row.payload : {};
    return {
      context: { ...context, cwd: recordedDirectory(payload.cwd) },
      event: null,
    };
  }

  const payload = responsePayload(row);
  if (!isPlainObject(payload)) return { context, event: null, error: 'invalid-payload' };
  const type = typeof payload.type === 'string' ? payload.type : String(row.type || 'unknown');

  if (type.includes('reasoning') || row.type === 'reasoning') {
    return {
      context,
      event: {
        source: 'codex.transcript',
        eventType: 'conversation.omitted',
        sessionId: context.sessionId || null,
        payloadState: 'omitted',
        payload: { recordType: type, reason: 'hidden-reasoning' },
      },
    };
  }

  if (requestLike(payload)) {
    return {
      context,
      event: {
        source: 'codex.transcript',
        eventType: 'tool.request',
        sessionId: context.sessionId || null,
        traceId: callIdentity(payload),
        payloadState: 'redacted',
        payload: {
          recordType: type,
          name: payload.name || type,
          arguments: payload.arguments ?? payload.input ?? payload.action ?? null,
          sourceTrust: context.sourceTrust || 'observed-mutable-source',
        },
      },
    };
  }

  if (resultLike(payload)) {
    return {
      context,
      event: {
        source: 'codex.transcript',
        eventType: 'tool.result',
        sessionId: context.sessionId || null,
        traceId: callIdentity(payload),
        payloadState: 'redacted',
        payload: {
          recordType: type,
          output: payload.output ?? payload.result ?? payload.content ?? null,
          sourceTrust: context.sourceTrust || 'observed-mutable-source',
        },
      },
    };
  }

  if (messageLike(payload, row)) {
    const role = payload.role
      || (type === 'user_message' ? 'user' : type === 'agent_message' ? 'assistant' : 'unknown');
    return {
      context,
      event: {
        source: 'codex.transcript',
        eventType: 'conversation.message',
        sessionId: context.sessionId || null,
        payloadState: 'redacted',
        payload: {
          role,
          content: payload.content ?? payload.message ?? payload.text ?? null,
          sourceTrust: context.sourceTrust || 'observed-mutable-source',
        },
      },
    };
  }

  return {
    context,
    event: {
      source: 'codex.transcript',
      eventType: 'conversation.unclassified',
      sessionId: context.sessionId || null,
      payloadState: 'omitted',
      payload: {
        recordType: type,
        reason: 'unmapped-transcript-schema',
        sourceTrust: context.sourceTrust || 'observed-mutable-source',
      },
    },
  };
}

async function listTranscriptFiles(codexHome, options = {}) {
  const maxFiles = boundedPositiveLimit(
    options.maxFiles,
    MAX_TRANSCRIPT_FILES,
    MAX_TRANSCRIPT_FILES,
    'maxFiles',
  );
  const maxEntries = positiveLimit(
    options.maxDiscoveryEntries,
    MAX_DISCOVERY_ENTRIES,
    'maxDiscoveryEntries',
  );
  const files = [];
  let discoveredEntries = 0;
  for (const directoryName of TRANSCRIPT_DIRECTORIES) {
    const root = path.join(codexHome, directoryName);
    let rootStat;
    try {
      rootStat = await fsp.lstat(root);
    } catch (error) {
      if (error.code === 'ENOENT') continue;
      throw error;
    }
    if (!rootStat.isDirectory() || rootStat.isSymbolicLink()) continue;
    const pending = [root];
    while (pending.length) {
      const current = pending.pop();
      const directory = await fsp.opendir(current);
      try {
        let entry;
        while ((entry = await directory.read()) !== null) {
          discoveredEntries += 1;
          if (discoveredEntries > maxEntries) {
            throw sourceLimitError(
              'discovery-entry-limit',
              `Codex transcript discovery exceeds ${maxEntries} entries`,
            );
          }
          const entryPath = path.join(current, entry.name);
          let isDirectory = entry.isDirectory();
          let isFile = entry.isFile();
          const isSymbolicLink = entry.isSymbolicLink();
          if (!isDirectory && !isFile && !isSymbolicLink) {
            const entryStat = await fsp.lstat(entryPath);
            isDirectory = entryStat.isDirectory();
            isFile = entryStat.isFile();
          }
          if (isDirectory && !isSymbolicLink) pending.push(entryPath);
          else if (isFile && entry.name.endsWith('.jsonl')) {
            files.push(entryPath);
            if (files.length > maxFiles) {
              throw sourceLimitError(
                'transcript-file-limit',
                `Codex transcript discovery exceeds ${maxFiles} JSON Lines files`,
              );
            }
          }
        }
      } finally {
        await directory.close().catch((error) => {
          if (error.code !== 'ERR_DIR_CLOSED') throw error;
        });
      }
    }
  }
  return files.sort();
}

async function secureOpen(filePath, expectedUid, sourceRoot) {
  const handle = await fsp.open(
    filePath,
    fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0),
  );
  try {
    const stat = await handle.stat({ bigint: true });
    if (!stat.isFile() || stat.nlink !== 1n) {
      throw new Error('transcript must be a singly-linked regular file');
    }
    if (expectedUid != null && stat.uid !== BigInt(expectedUid)) {
      throw new Error(`transcript must be owned by uid ${expectedUid}`);
    }
    if (stat.mode & 0o002n) throw new Error('world-writable transcript refused');
    if (process.platform === 'linux') {
      const openedPath = await fsp.realpath(`/proc/self/fd/${handle.fd}`);
      if (!isWithinWorkspace(openedPath, sourceRoot)) {
        throw new Error('transcript escaped the canonical Codex source root');
      }
    }
    return { handle, stat };
  } catch (error) {
    await handle.close();
    throw error;
  }
}

async function readLines(handle, start, end, onLine, options = {}) {
  const maxLineBytes = positiveLimit(options.maxLineBytes, MAX_LINE_BYTES, 'maxLineBytes');
  const committedPrefixHash = options.prefixHash || crypto.createHash('sha256');
  const initialOversized = options.discardingOversized === true;
  if (end <= start) {
    return {
      offset: start,
      partial: initialOversized,
      partialBytes: 0,
      partialOversized: initialOversized,
      partialOversizedReported: initialOversized,
      prefixDigest: `sha256:${committedPrefixHash.copy().digest('hex')}`,
      partialPrefixDigest: `sha256:${committedPrefixHash.copy().digest('hex')}`,
    };
  }
  const stream = handle.createReadStream({ start, end: end - 1, autoClose: false });
  let fragments = [];
  let lineBytes = 0;
  let lineHash = committedPrefixHash.copy();
  let committedHash = committedPrefixHash;
  let oversized = initialOversized;
  let oversizedReported = initialOversized;
  let offset = start;
  for await (const chunk of stream) {
    let cursor = 0;
    while (cursor < chunk.length) {
      const newline = chunk.indexOf(0x0a, cursor);
      const boundary = newline < 0 ? chunk.length : newline;
      const fragment = chunk.subarray(cursor, boundary);
      lineHash.update(fragment);
      lineBytes += fragment.length;
      if (!oversized && lineBytes > maxLineBytes) {
        oversized = true;
        fragments = [];
      } else if (!oversized && fragment.length) {
        fragments.push(fragment);
      }
      if (newline < 0) break;
      lineHash.update(NEWLINE);
      committedHash = lineHash;
      const bytes = lineBytes + 1;
      if (oversized) {
        await options.onOversized?.(offset, bytes, {
          previouslyReported: oversizedReported,
          prefixDigest: `sha256:${lineHash.copy().digest('hex')}`,
        });
      } else {
        const raw = fragments.length === 1
          ? fragments[0]
          : Buffer.concat(fragments, lineBytes);
        await onLine(raw, offset, bytes);
      }
      offset += bytes;
      fragments = [];
      lineBytes = 0;
      oversized = false;
      oversizedReported = false;
      lineHash = committedHash.copy();
      cursor = newline + 1;
    }
  }
  return {
    offset,
    partial: lineBytes > 0,
    partialBytes: lineBytes,
    partialOversized: oversized,
    partialOversizedReported: oversizedReported,
    prefixDigest: `sha256:${committedHash.copy().digest('hex')}`,
    partialPrefixDigest: `sha256:${lineHash.copy().digest('hex')}`,
  };
}

async function prefixHash(handle, end) {
  const hash = crypto.createHash('sha256');
  if (end > 0) {
    const stream = handle.createReadStream({ start: 0, end: end - 1, autoClose: false });
    for await (const chunk of stream) hash.update(chunk);
  }
  return {
    hash,
    digest: `sha256:${hash.copy().digest('hex')}`,
  };
}

async function emitSourceEvent(emit, eventType, payload, options = {}) {
  return emitDurably(emit, {
    source: 'codex.transcript',
    eventType,
    sessionId: options.sessionId || null,
    payloadState: options.payloadState || 'captured',
    payload,
  });
}

async function emitDurably(emit, event) {
  const receipt = await emit(event);
  if (receipt?.durable !== true) {
    const error = new Error('Codex audit event did not receive a durable acceptance receipt');
    error.code = 'CODEX_AUDIT_NOT_DURABLE';
    throw error;
  }
  return receipt;
}

export async function scanCodexTranscripts(options = {}) {
  const codexHome = await fsp.realpath(path.resolve(options.codexHome));
  const workspace = await fsp.realpath(path.resolve(options.workspace));
  const expectedUid = options.uid ?? (typeof process.getuid === 'function' ? process.getuid() : null);
  const emit = options.emit || recordAuditEvent;
  const cursors = options.cursors || {};
  const maxCursorEntries = boundedPositiveLimit(
    options.maxCursorEntries,
    CODEX_AUDIT_MAX_CURSOR_ENTRIES,
    CODEX_AUDIT_MAX_CURSOR_ENTRIES,
    'maxCursorEntries',
  );
  const maxScanBytes = positiveLimit(options.maxScanBytes, MAX_SCAN_BYTES, 'maxScanBytes');
  const maxLineBytes = positiveLimit(options.maxLineBytes, MAX_LINE_BYTES, 'maxLineBytes');
  let cursorCount = Object.keys(cursors).length;
  const stats = { files: 0, records: 0, emitted: 0, malformed: 0, gaps: 0 };
  if (cursorCount > maxCursorEntries) {
    stats.gaps += 1;
    await emitSourceEvent(emit, 'source.discontinuity', {
      reason: 'cursor-entry-limit',
      cursorEntries: String(cursorCount),
      maximum: String(maxCursorEntries),
    });
    throw sourceLimitError(
      'cursor-entry-limit',
      `Codex audit cursor exceeds ${maxCursorEntries} entries`,
    );
  }
  let files;
  try {
    files = await listTranscriptFiles(codexHome, options);
  } catch (error) {
    stats.gaps += 1;
    await emitSourceEvent(emit, 'source.discontinuity', {
      reason: error.code === 'CODEX_AUDIT_SOURCE_LIMIT'
        ? error.reason
        : 'transcript-discovery-failed',
      detail: error.message,
    });
    throw error;
  }
  stats.files = files.length;
  const seen = new Set();
  let scanBytes = 0n;
  const maximumScanBytes = BigInt(maxScanBytes);

  for (const filePath of files) {
    const relativeSourcePath = recordedSourcePath(path.relative(codexHome, filePath));
    if (!relativeSourcePath) {
      stats.gaps += 1;
      await emitSourceEvent(emit, 'source.discontinuity', {
        reason: 'source-path-limit',
        sourcePathDigest: `sha256:${digest(path.relative(codexHome, filePath))}`,
        maximum: String(CODEX_AUDIT_MAX_PERSISTED_PATH_BYTES),
      });
      throw sourceLimitError(
        'source-path-limit',
        `Codex transcript path exceeds ${CODEX_AUDIT_MAX_PERSISTED_PATH_BYTES} serialized bytes`,
      );
    }
    let opened;
    try {
      opened = await secureOpen(filePath, expectedUid, codexHome);
    } catch (error) {
      stats.gaps += 1;
      await emitSourceEvent(emit, 'source.discontinuity', {
        sourcePath: relativeSourcePath,
        reason: 'unsafe-or-unreadable-source',
        detail: error.message,
      });
      continue;
    }
    const { handle, stat } = opened;
    try {
      scanBytes += stat.size;
      if (scanBytes > maximumScanBytes) {
        stats.gaps += 1;
        await emitSourceEvent(emit, 'source.discontinuity', {
          sourcePath: relativeSourcePath,
          reason: 'scan-byte-limit',
          observedBytes: String(scanBytes),
          maximum: String(maxScanBytes),
        });
        throw sourceLimitError(
          'scan-byte-limit',
          `Codex transcript scan exceeds ${maxScanBytes} bytes`,
        );
      }
      const identity = sourceIdentity(stat);
      seen.add(identity);
      let prior = cursors[identity] || null;
      if (!prior && cursorCount >= maxCursorEntries) {
        stats.gaps += 1;
        await emitSourceEvent(emit, 'source.discontinuity', {
          sourcePath: relativeSourcePath,
          reason: 'cursor-entry-limit',
          cursorEntries: String(cursorCount),
          maximum: String(maxCursorEntries),
        });
        throw sourceLimitError(
          'cursor-entry-limit',
          `Codex audit cursor exceeds ${maxCursorEntries} entries`,
        );
      }
      if (!prior) cursorCount += 1;
      if (prior && !validCursorState(prior, identity)) {
        stats.gaps += 1;
        await emitSourceEvent(emit, 'source.discontinuity', {
          sourcePath: relativeSourcePath,
          reason: 'invalid-cursor-state',
          sourceIdentity: identity,
        });
        prior = null;
      }
      let start = prior?.offset || 0;
      let context = prior?.context || { sessionId: null, cwd: null };
      let discardingOversized = prior?.discardingOversized === true;
      let oversizedRecordOffset = prior?.oversizedRecordOffset ?? start;
      let oversizedBytes = prior?.oversizedBytes || 0;
      if (prior && stat.size < BigInt(start)) {
        stats.gaps += 1;
        await emitSourceEvent(emit, 'source.discontinuity', {
          sourcePath: relativeSourcePath,
          reason: 'source-truncated',
          previousOffset: String(start),
          currentBytes: String(stat.size),
        });
        start = 0;
        context = { sessionId: null, cwd: null };
        discardingOversized = false;
        oversizedRecordOffset = 0;
        oversizedBytes = 0;
      }
      if (cursorMatchesSource(prior, stat)) continue;
      let startingPrefix = await prefixHash(handle, start);
      if (prior?.prefixDigest && start > 0) {
        if (startingPrefix.digest !== prior.prefixDigest) {
          stats.gaps += 1;
          await emitSourceEvent(emit, 'source.discontinuity', {
            sourcePath: relativeSourcePath,
            reason: 'source-mutated-before-cursor',
            previousOffset: String(start),
            expectedPrefixDigest: prior.prefixDigest,
            observedPrefixDigest: startingPrefix.digest,
          }, { sessionId: context.sessionId });
          start = 0;
          context = { sessionId: null, cwd: null };
          discardingOversized = false;
          oversizedRecordOffset = 0;
          oversizedBytes = 0;
          startingPrefix = await prefixHash(handle, 0);
        }
      }
      const result = await readLines(handle, start, Number(stat.size), async (raw, offset, bytes) => {
        stats.records += 1;
        let row;
        try {
          row = JSON.parse(STRICT_UTF8_DECODER.decode(raw));
        } catch {
          stats.malformed += 1;
          await emitSourceEvent(emit, 'source.discontinuity', {
            sourcePath: relativeSourcePath,
            reason: 'malformed-record',
            offset: String(offset),
            bytes,
            rawDigest: `sha256:${digest(raw)}`,
          });
          return;
        }
        const normalized = normalizeCodexTranscriptRow(row, context);
        context = normalized.context;
        if (normalized.error) {
          stats.malformed += 1;
          await emitSourceEvent(emit, 'source.discontinuity', {
            sourcePath: relativeSourcePath,
            reason: normalized.error,
            offset: String(offset),
            bytes,
            rawDigest: `sha256:${digest(raw)}`,
          }, { sessionId: context.sessionId });
          return;
        }
        if (!normalized.event || !isWithinWorkspace(context.cwd, workspace)) return;
        normalized.event.payload = {
          ...normalized.event.payload,
          sourcePath: relativeSourcePath,
          sourceOffset: String(offset),
          rawDigest: `sha256:${digest(raw)}`,
        };
        if (typeof row.timestamp === 'string' && Number.isFinite(Date.parse(row.timestamp))) {
          normalized.event.observedAt = new Date(row.timestamp).toISOString();
        }
        await emitDurably(emit, normalized.event);
        stats.emitted += 1;
      }, {
        prefixHash: startingPrefix.hash,
        maxLineBytes,
        discardingOversized,
        onOversized: async (offset, bytes, details) => {
          if (!details.previouslyReported) stats.records += 1;
          stats.gaps += 1;
          await emitSourceEvent(emit, 'source.discontinuity', {
            sourcePath: relativeSourcePath,
            reason: details.previouslyReported
              ? 'oversized-record-completed'
              : 'oversized-record',
            offset: String(details.previouslyReported ? oversizedRecordOffset : offset),
            bytes: String(details.previouslyReported ? oversizedBytes + bytes : bytes),
            maximum: String(maxLineBytes),
            sourcePrefixDigest: details.prefixDigest,
          }, { sessionId: context.sessionId });
        },
      });
      if (result.partialOversized && !result.partialOversizedReported) {
        stats.records += 1;
        stats.gaps += 1;
        await emitSourceEvent(emit, 'source.discontinuity', {
          sourcePath: relativeSourcePath,
          reason: 'oversized-incomplete-record',
          offset: String(result.offset),
          bytes: String(result.partialBytes),
          maximum: String(maxLineBytes),
          sourcePrefixDigest: result.partialPrefixDigest,
        }, { sessionId: context.sessionId });
      }
      const observedBytes = result.offset + (result.partialBytes || 0);
      const afterStat = await handle.stat({ bigint: true });
      let concurrentChangeReason = null;
      if (BigInt(observedBytes) < stat.size || afterStat.size < stat.size) {
        concurrentChangeReason = 'source-truncated-during-scan';
      } else if (
        afterStat.size === stat.size
        && (afterStat.ctimeNs !== stat.ctimeNs || afterStat.mtimeNs !== stat.mtimeNs)
      ) {
        concurrentChangeReason = 'source-mutated-during-scan';
      }
      if (concurrentChangeReason) {
        stats.gaps += 1;
        await emitSourceEvent(emit, 'source.discontinuity', {
          sourcePath: relativeSourcePath,
          reason: concurrentChangeReason,
          initialBytes: String(stat.size),
          observedBytes: String(observedBytes),
          currentBytes: String(afterStat.size),
        }, { sessionId: context.sessionId });
      }
      const nextCursor = {
        path: relativeSourcePath,
        dev: String(stat.dev),
        ino: String(stat.ino),
        offset: result.partialOversized ? observedBytes : result.offset,
        prefixDigest: result.partialOversized
          ? result.partialPrefixDigest
          : result.prefixDigest,
        ...sourceVersion(stat),
        partialBytes: result.partialOversized ? 0 : (result.partialBytes || 0),
        context,
      };
      if (result.partialOversized) {
        nextCursor.discardingOversized = true;
        nextCursor.oversizedRecordOffset = result.partialOversizedReported
          ? oversizedRecordOffset
          : result.offset;
        nextCursor.oversizedBytes = result.partialOversizedReported
          ? oversizedBytes + result.partialBytes
          : result.partialBytes;
      }
      if (!validCursorState(nextCursor, identity)) {
        stats.gaps += 1;
        await emitSourceEvent(emit, 'source.discontinuity', {
          sourcePath: relativeSourcePath,
          reason: 'cursor-entry-size-limit',
          maximum: String(CODEX_AUDIT_MAX_CURSOR_ENTRY_BYTES),
        }, { sessionId: context.sessionId });
        throw sourceLimitError(
          'cursor-entry-size-limit',
          `Codex audit cursor entry exceeds ${CODEX_AUDIT_MAX_CURSOR_ENTRY_BYTES} bytes`,
        );
      }
      cursors[identity] = nextCursor;
    } finally {
      await handle.close();
    }
  }

  for (const [identity, cursor] of Object.entries(cursors)) {
    if (!validCursorState(cursor, identity)) {
      stats.gaps += 1;
      await emitSourceEvent(emit, 'source.discontinuity', {
        reason: 'invalid-cursor-state',
        sourceIdentity: identity,
      });
      delete cursors[identity];
      continue;
    }
    if (seen.has(identity) || cursor.missing) continue;
    stats.gaps += 1;
    await emitSourceEvent(emit, 'source.discontinuity', {
      sourcePath: cursor.path,
      reason: 'source-missing-or-replaced',
      previousOffset: String(cursor.offset || 0),
      sourceIdentity: identity,
    }, { sessionId: cursor.context?.sessionId });
    cursor.missing = true;
  }

  return { stats, cursors };
}

export async function watchCodexTranscripts(options = {}) {
  const intervalMs = options.intervalMs || 500;
  const signal = options.signal;
  let cursors = options.cursors || {};
  while (!signal?.aborted) {
    ({ cursors } = await scanCodexTranscripts({ ...options, cursors }));
    if (options.saveCursors) await options.saveCursors(cursors);
    await new Promise((resolve) => {
      let settled = false;
      const finish = () => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        signal?.removeEventListener('abort', finish);
        resolve();
      };
      const timer = setTimeout(finish, intervalMs);
      if (signal?.aborted) finish();
      else signal?.addEventListener('abort', finish, { once: true });
    });
  }
  // A graceful stop commonly arrives while the watcher is between polls. Scan
  // once more before returning so shutdown does not leave an unobserved tail.
  // The caller persists this cursor before the collector process exits.
  if (signal?.aborted) {
    ({ cursors } = await scanCodexTranscripts({ ...options, cursors }));
    if (options.saveCursors) await options.saveCursors(cursors);
  }
  return cursors;
}

