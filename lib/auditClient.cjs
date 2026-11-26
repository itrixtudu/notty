'use strict';

const crypto = require('node:crypto');
const http = require('node:http');

const DEFAULT_TIMEOUT_MS = 5000;
const DEFAULT_MAX_RESPONSE_BYTES = 16 * 1024 * 1024;
const MAX_INLINE_EVENT_BYTES = 640 * 1024;
const PAYLOAD_CHUNK_BYTES = 384 * 1024;
const MAX_CHUNKED_PAYLOAD_BYTES = 256 * 1024 * 1024;
const PAYLOAD_CHUNK_PROTOCOL = 'nosh-audit-payload-v1';
const PRODUCER_TOKEN_PATTERN = /^[A-Za-z0-9_-]{43}$/;
const PRODUCER_TOKEN_HEADER = 'X-Nosh-Audit-Producer-Token';
const RECEIPT_HASH_PATTERN = /^sha256:[a-f0-9]{64}$/;
const RECEIPT_SEQUENCE_PATTERN = /^(?:0|[1-9][0-9]*)$/;
const SECRET_KEY_PATTERN = /(?:authorization|cookie|password|passwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|credential|signature|otp)/i;
const AUTH_VALUE_PATTERN = /\b(?:bearer|basic)\s+[^\s,;]+/gi;

class AuditUnavailableError extends Error {
  constructor(message, options = {}) {
    super(message, options);
    this.name = 'AuditUnavailableError';
    this.code = 'AUDIT_UNAVAILABLE';
    this.statusCode = 503;
  }
}

function parseBoolean(value, fallback = false) {
  if (value === undefined || value === null || value === '') return fallback;
  return ['1', 'true', 'yes', 'on'].includes(String(value).trim().toLowerCase());
}

// Keep the identity of a declared HTTP target comparable after URL and
// argument redaction. Only structured tool requests supply this projection.
function declaredHttpIntent(payload) {
  let args = payload?.arguments;
  if (typeof args === 'string' && args.length <= 65536) {
    try { args = JSON.parse(args); } catch { return null; }
  }
  if (typeof args?.url !== 'string' || args.url.length > 8192 || /\[redacted\]|<redacted>/i.test(args.url)
      || typeof args.method !== 'string' || !/^[a-z]{1,32}$/i.test(args.method)) return null;
  let url;
  try { url = new URL(args.url); } catch { return null; }
  if (!['http:', 'https:'].includes(url.protocol)) return null;
  return { origin: url.origin, method: args.method.toUpperCase(),
    targetDigest: 'sha256:' + crypto.createHash('sha256').update(url.pathname + url.search).digest('hex'),
    ...(RECEIPT_HASH_PATTERN.test(args.requestBodyDigest || '') ? { bodyDigest: args.requestBodyDigest } : {}) };
}

function inspectionAuditPayload(payload) {
  const intent = declaredHttpIntent(payload);
  if (!intent) return payload;
  // Tool arguments can contain authorization headers, raw query values and
  // entire uploads. Their digest/origin projection is sufficient for matching.
  return { ...payload, arguments: { method: intent.method, origin: intent.origin,
    requestTargetDigest: intent.targetDigest }, httpIntent: intent };
}

function redactString(value) {
  return String(value)
    .replace(AUTH_VALUE_PATTERN, (match) => `${match.split(/\s+/, 1)[0]} [redacted]`)
    .replace(
      /((?:authorization|proxy-authorization|cookie|set-cookie)\s*:\s*)[^\r\n]*/gi,
      '$1[redacted]',
    )
    .replace(
      /((?:password|passwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|credential|signature|otp)\s*[=:]\s*)[^\s&,;]+/gi,
      '$1[redacted]',
    );
}

function redactAuditValue(value, options = {}, seen = new WeakSet(), depth = 0) {
  const maxDepth = Number.isInteger(options.maxDepth) ? options.maxDepth : 12;
  const maxStringBytes = Number.isInteger(options.maxStringBytes)
    ? options.maxStringBytes
    : 1024 * 1024;

  if (value === null || value === undefined || typeof value === 'boolean' || typeof value === 'number') {
    return value ?? null;
  }
  if (typeof value === 'bigint') return value.toString();
  if (typeof value === 'string') {
    const redacted = redactString(value);
    if (Buffer.byteLength(redacted, 'utf8') <= maxStringBytes) return redacted;
    return `${Buffer.from(redacted).subarray(0, maxStringBytes).toString('utf8')}[truncated]`;
  }
  if (typeof value !== 'object') return String(value);
  if (depth >= maxDepth) return '[depth-limit]';
  if (seen.has(value)) return '[circular]';
  seen.add(value);
  if (Buffer.isBuffer(value)) {
    seen.delete(value);
    return { encoding: 'base64', data: value.toString('base64'), bytes: value.length };
  }
  if (Array.isArray(value)) {
    const output = value.map((entry) => redactAuditValue(entry, options, seen, depth + 1));
    seen.delete(value);
    return output;
  }
  const output = {};
  for (const [key, entry] of Object.entries(value)) {
    output[key] = SECRET_KEY_PATTERN.test(key)
      ? '[redacted]'
      : redactAuditValue(entry, options, seen, depth + 1);
  }
  seen.delete(value);
  return output;
}

function resolveAuditConfig(env = process.env) {
  const socketPath = String(env.NOSH_AUDIT_SOCKET || '').trim();
  const runId = String(env.NOSH_AUDIT_RUN_ID || '').trim();
  const workspaceKey = String(env.NOSH_AUDIT_WORKSPACE_KEY || '').trim();
  const producerToken = String(env.NOSH_AUDIT_PRODUCER_TOKEN || '').trim();
  const required = parseBoolean(env.NOSH_AUDIT_REQUIRED, false);
  const timeoutValue = Number.parseInt(String(env.NOSH_AUDIT_TIMEOUT_MS || ''), 10);
  return {
    enabled: Boolean(socketPath),
    required,
    socketPath,
    runId,
    workspaceKey: workspaceKey || null,
    producerToken: producerToken || null,
    timeoutMs: Number.isSafeInteger(timeoutValue) && timeoutValue > 0
      ? timeoutValue
      : DEFAULT_TIMEOUT_MS,
  };
}

function requestOverUnix(config, pathname, options = {}) {
  const method = options.method || 'GET';
  const body = options.body === undefined ? null : Buffer.from(JSON.stringify(options.body));
  const maxResponseBytes = options.maxResponseBytes || DEFAULT_MAX_RESPONSE_BYTES;
  const timeoutMs = Number.isSafeInteger(options.timeoutMs) && options.timeoutMs > 0
    ? options.timeoutMs
    : config.timeoutMs;

  return new Promise((resolve, reject) => {
    const request = http.request({
      socketPath: config.socketPath,
      path: pathname,
      method,
      headers: {
        Accept: options.accept || 'application/json',
        ...(config.producerToken
          ? { [PRODUCER_TOKEN_HEADER]: config.producerToken }
          : {}),
        ...(body ? {
          'Content-Type': 'application/json',
          'Content-Length': String(body.length),
        } : {}),
      },
    });
    request.setTimeout(timeoutMs, () => {
      request.destroy(new AuditUnavailableError(`audit broker timed out after ${timeoutMs}ms`));
    });
    request.once('error', (error) => {
      reject(error instanceof AuditUnavailableError
        ? error
        : new AuditUnavailableError(`audit broker request failed: ${error.message}`, { cause: error }));
    });
    request.once('response', (response) => {
      const chunks = [];
      let size = 0;
      response.on('data', (chunk) => {
        size += chunk.length;
        if (size > maxResponseBytes) {
          request.destroy(new AuditUnavailableError('audit broker response exceeded its size limit'));
          return;
        }
        chunks.push(chunk);
      });
      response.once('error', reject);
      response.once('end', () => {
        const raw = Buffer.concat(chunks);
        const contentType = String(response.headers['content-type'] || '');
        let value = raw;
        const successful = (response.statusCode || 500) >= 200
          && (response.statusCode || 500) < 300;
        if (
          options.expectJson !== false
          || (!successful && contentType.includes('json'))
        ) {
          try {
            value = raw.length ? JSON.parse(raw.toString('utf8')) : null;
          } catch (error) {
            reject(new AuditUnavailableError('audit broker returned invalid JSON', { cause: error }));
            return;
          }
        }
        if ((response.statusCode || 500) < 200 || (response.statusCode || 500) >= 300) {
          const detail = value && typeof value === 'object'
            ? value.error?.message || value.message
            : raw.toString('utf8');
          const error = new AuditUnavailableError(
            `audit broker rejected ${method} ${pathname}${detail ? `: ${detail}` : ''}`,
          );
          error.upstreamStatus = response.statusCode || 500;
          reject(error);
          return;
        }
        resolve({
          status: response.statusCode,
          headers: response.headers,
          body: value,
          raw,
        });
      });
    });
    if (body) request.write(body);
    request.end();
  });
}

function createAuditClient(options = {}) {
  const env = options.env || process.env;
  const request = options.request || requestOverUnix;
  const warn = options.warn || ((message) => process.stderr.write(`[notty-audit] ${message}\n`));

  function config() {
    return resolveAuditConfig(env);
  }

  function assertConfigured(current) {
    if (!current.enabled) {
      if (current.required) throw new AuditUnavailableError('NOSH_AUDIT_SOCKET is required');
      return false;
    }
    if (!current.runId) {
      throw new AuditUnavailableError('NOSH_AUDIT_RUN_ID is required when auditing is enabled');
    }
    if (current.producerToken && !PRODUCER_TOKEN_PATTERN.test(current.producerToken)) {
      throw new AuditUnavailableError('NOSH_AUDIT_PRODUCER_TOKEN is invalid');
    }
    return true;
  }

  async function emit(event) {
    const current = config();
    if (!assertConfigured(current)) return { accepted: false, disabled: true };
    const payload = current.runId?.startsWith('inspection-') && event.eventType === 'tool.request'
      ? inspectionAuditPayload(event.payload) : event.payload;
    const envelope = redactAuditValue({
      runId: current.runId,
      ...(current.workspaceKey ? { workspaceKey: current.workspaceKey } : {}),
      source: String(event.source || 'notty'),
      eventType: String(event.eventType || 'event'),
      ...(event.observedAt ? { observedAt: String(event.observedAt) } : {}),
      ...(event.sessionId ? { sessionId: String(event.sessionId) } : {}),
      ...(event.turnId ? { turnId: String(event.turnId) } : {}),
      ...(event.agentId ? { agentId: String(event.agentId) } : {}),
      ...(event.traceId ? { traceId: String(event.traceId) } : {}),
      payloadState: ['omitted', 'truncated'].includes(event.payloadState)
        ? event.payloadState
        : 'redacted',
      payload: payload ?? {},
    });
    try {
      const send = async (body) => {
        const response = await request(current, '/v1/audit/events', {
          method: 'POST',
          body,
        });
        if (!response.body?.accepted || response.body?.durable !== true) {
          throw new AuditUnavailableError('audit broker did not return a durable acceptance receipt');
        }
        if (
          typeof response.body.sequence !== 'string'
          || !RECEIPT_SEQUENCE_PATTERN.test(response.body.sequence)
          || typeof response.body.recordHash !== 'string'
          || !RECEIPT_HASH_PATTERN.test(response.body.recordHash)
        ) {
          throw new AuditUnavailableError('audit broker returned an invalid durable receipt');
        }
        return response.body;
      };
      const encoded = Buffer.from(JSON.stringify(envelope), 'utf8');
      if (encoded.length <= MAX_INLINE_EVENT_BYTES) return await send(envelope);

      const payloadBytes = Buffer.from(JSON.stringify(envelope.payload), 'utf8');
      if (payloadBytes.length > MAX_CHUNKED_PAYLOAD_BYTES) {
        throw new AuditUnavailableError(
          `audit payload exceeds ${MAX_CHUNKED_PAYLOAD_BYTES} chunked bytes`,
        );
      }
      const chunkGroupId = crypto.randomUUID();
      const payloadDigest = `sha256:${crypto
        .createHash('sha256')
        .update(payloadBytes)
        .digest('hex')}`;
      const chunks = [];
      for (let offset = 0; offset < payloadBytes.length; offset += PAYLOAD_CHUNK_BYTES) {
        chunks.push(payloadBytes.subarray(offset, offset + PAYLOAD_CHUNK_BYTES));
      }
      const chunkReceipts = [];
      for (let index = 0; index < chunks.length; index += 1) {
        chunkReceipts.push(await send({
          ...envelope,
          eventType: 'audit.payload.chunk',
          payload: {
            protocol: PAYLOAD_CHUNK_PROTOCOL,
            chunkGroupId,
            parentEventType: envelope.eventType,
            payloadDigest,
            index,
            count: chunks.length,
            encoding: 'base64',
            data: chunks[index].toString('base64'),
          },
        }));
      }
      // Commit the logical event only after every chunk has a durable receipt.
      // A crash can leave recognizable orphan chunks, but can never leave a
      // committed parent that falsely claims its payload is reconstructable.
      const receipt = await send({
        ...envelope,
        payload: {
          protocol: PAYLOAD_CHUNK_PROTOCOL,
          chunked: true,
          committed: true,
          chunkGroupId,
          parentEventType: envelope.eventType,
          encoding: 'base64-json-utf8',
          payloadDigest,
          bytes: payloadBytes.length,
          chunks: chunks.length,
          chunkRecords: chunkReceipts.map((chunkReceipt) => ({
            sequence: chunkReceipt.sequence,
            recordHash: chunkReceipt.recordHash,
          })),
        },
      });
      return { ...receipt, chunks: chunkReceipts.length };
    } catch (error) {
      const wrapped = error instanceof AuditUnavailableError
        ? error
        : new AuditUnavailableError(error.message || String(error), { cause: error });
      if (current.required) throw wrapped;
      warn(wrapped.message);
      return { accepted: false, error: wrapped.message };
    }
  }

  async function query(pathname, query = {}, options = {}) {
    const current = config();
    if (!assertConfigured(current)) {
      throw new AuditUnavailableError('audit broker is not configured');
    }
    const search = new URLSearchParams({ runId: current.runId });
    for (const [key, value] of Object.entries(query)) {
      if (value !== undefined && value !== null && value !== '') search.set(key, String(value));
    }
    return request(current, `${pathname}?${search}`, options);
  }

  return {
    config,
    emit,
    query,
  };
}

const defaultAuditClient = createAuditClient();

module.exports = {
  AuditUnavailableError,
  declaredHttpIntent,
  inspectionAuditPayload,
  createAuditClient,
  defaultAuditClient,
  parseBoolean,
  redactAuditValue,
  resolveAuditConfig,
};
