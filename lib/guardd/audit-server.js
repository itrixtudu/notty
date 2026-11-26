import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import http from 'node:http';
import net from 'node:net';
import path from 'node:path';

import {
  AUDIT_PRODUCER_TRUST,
  validateRunId,
  validateWorkspaceKey,
} from '../audit/record.js';

const MAX_BODY_BYTES = 1024 * 1024;
const DEFAULT_SOCKET_PROBE_TIMEOUT_MS = 500;
const DEFAULT_MAX_RESPONSE_BYTES = 16 * 1024 * 1024;
const DEFAULT_MAX_EXPORT_BYTES = 384 * 1024 * 1024;
const DEFAULT_MAX_CONCURRENT_REQUESTS = 16;
const DEFAULT_MAX_CONCURRENT_QUERIES = 2;
const DEFAULT_REQUEST_RATE_CAPACITY = 512;
const DEFAULT_REQUEST_RATE_PER_SECOND = 256;
const DEFAULT_QUERY_RATE_CAPACITY = 8;
const DEFAULT_QUERY_RATE_PER_SECOND = 2;
const DEFAULT_MAX_HEADER_BYTES = 16 * 1024;
const DEFAULT_REQUEST_TIMEOUT_MS = 15_000;
const DEFAULT_HEADERS_TIMEOUT_MS = 5_000;
const DEFAULT_KEEP_ALIVE_TIMEOUT_MS = 2_000;
const DEFAULT_SOCKET_TIMEOUT_MS = 120_000;
const DEFAULT_MAX_CONNECTIONS = 32;
const DEFAULT_RESERVED_HOST_REQUESTS = 2;
const HOST_PRODUCER_HEADER = 'x-nosh-audit-producer-token';
const PRODUCER_TOKEN_PATTERN = /^[A-Za-z0-9_-]{43}$/;
const RESERVED_HOST_SOURCE = /^(?:audit\.broker|codex(?:\.|$)|guard(?:\.|$)|qemu(?:\.|$))/;
const RESERVED_HOST_EVENT = /^(?:guard|network|qemu|source)(?:\.|$)/;

function monotonicMilliseconds() {
  return Number(process.hrtime.bigint() / 1_000_000n);
}

function positiveInteger(value, fallback, label) {
  const selected = value ?? fallback;
  if (!Number.isSafeInteger(selected) || selected < 1) {
    throw new TypeError(`${label} must be a positive integer`);
  }
  return selected;
}

function positiveNumber(value, fallback, label) {
  const selected = value ?? fallback;
  if (!Number.isFinite(selected) || selected <= 0) {
    throw new TypeError(`${label} must be a positive number`);
  }
  return selected;
}

function nonNegativeInteger(value, fallback, label) {
  const selected = value ?? fallback;
  if (!Number.isSafeInteger(selected) || selected < 0) {
    throw new TypeError(`${label} must be a non-negative integer`);
  }
  return selected;
}

function nonNegativeNumber(value, fallback, label) {
  const selected = value ?? fallback;
  if (!Number.isFinite(selected) || selected < 0) {
    throw new TypeError(`${label} must be a non-negative number`);
  }
  return selected;
}

function tokenBucket(capacity, refillPerSecond, now) {
  let tokens = capacity;
  let updatedAt = now();
  return {
    consume() {
      const current = now();
      const elapsedMs = Math.max(0, current - updatedAt);
      updatedAt = current;
      tokens = Math.min(capacity, tokens + ((elapsedMs / 1000) * refillPerSecond));
      if (tokens < 1) return false;
      tokens -= 1;
      return true;
    },
  };
}

function optionalProducerToken(value) {
  if (value == null || value === '') return null;
  if (typeof value !== 'string' || !PRODUCER_TOKEN_PATTERN.test(value)) {
    throw new TypeError('hostProducerToken must be a 256-bit base64url secret');
  }
  return value;
}

function authenticateProducer(request, expectedToken) {
  const supplied = request.headers[HOST_PRODUCER_HEADER];
  if (supplied == null) return { supplied: false, authenticated: false };
  if (
    typeof supplied !== 'string'
    || !PRODUCER_TOKEN_PATTERN.test(supplied)
    || expectedToken === null
  ) {
    return { supplied: true, authenticated: false };
  }
  const suppliedBytes = Buffer.from(supplied, 'utf8');
  const expectedBytes = Buffer.from(expectedToken, 'utf8');
  return {
    supplied: true,
    authenticated: suppliedBytes.length === expectedBytes.length
      && crypto.timingSafeEqual(suppliedBytes, expectedBytes),
  };
}

function reservedHostClaim(input) {
  const source = typeof input?.source === 'string' ? input.source : '';
  const eventType = typeof input?.eventType === 'string' ? input.eventType : '';
  return RESERVED_HOST_SOURCE.test(source)
    || RESERVED_HOST_EVENT.test(eventType)
    || eventType === 'audit.binding'
    || eventType.startsWith('audit.broker.');
}

function producerTrust(input, authentication) {
  if (authentication.supplied && !authentication.authenticated) {
    throw limited(
      'AUDIT_PRODUCER_UNAUTHORIZED',
      'audit host producer authentication failed',
      403,
    );
  }
  if (!authentication.authenticated && reservedHostClaim(input)) {
    throw limited(
      'AUDIT_PRODUCER_FORBIDDEN',
      'runner audit producers cannot use host-reserved source or event namespaces',
      403,
    );
  }
  return authentication.authenticated
    ? AUDIT_PRODUCER_TRUST.HOST_AUTHENTICATED
    : AUDIT_PRODUCER_TRUST.RUNNER_UNTRUSTED;
}

function sendJson(response, statusCode, body, options = {}) {
  const bytes = Buffer.from(`${JSON.stringify(body)}\n`, 'utf8');
  if (bytes.length > options.maxBytes) {
    const error = new Error('audit JSON response exceeds its size limit');
    error.code = 'AUDIT_RESPONSE_TOO_LARGE';
    error.statusCode = 413;
    throw error;
  }
  response.writeHead(statusCode, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': bytes.length,
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
    ...(options.headers || {}),
  });
  response.end(bytes);
}

function waitForDrain(response) {
  if (response.destroyed || response.writableEnded) return Promise.resolve();
  return new Promise((resolve, reject) => {
    let settled = false;
    const finish = (callback, value) => {
      if (settled) return;
      settled = true;
      response.off('drain', onDrain);
      response.off('close', onClose);
      response.off('error', onError);
      callback(value);
    };
    const onDrain = () => {
      finish(resolve);
    };
    const onClose = () => {
      finish(resolve);
    };
    const onError = (error) => {
      finish(reject, error);
    };
    response.once('drain', onDrain);
    response.once('close', onClose);
    response.once('error', onError);
    if (response.destroyed || response.writableEnded) onClose();
  });
}

async function sendNdjson(response, prepared) {
  response.writeHead(200, {
    'content-type': 'application/x-ndjson; charset=utf-8',
    'content-length': prepared.byteLength,
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
    'content-disposition': 'attachment; filename="nosh-audit.jsonl"',
  });
  let writtenBytes = 0;
  for await (const chunk of prepared) {
    if (response.destroyed || response.writableEnded) return;
    if (typeof chunk !== 'string' && !Buffer.isBuffer(chunk)) {
      throw limited('AUDIT_EXPORT_INVALID', 'audit export yielded an invalid chunk', 500);
    }
    const chunkBytes = Buffer.byteLength(chunk);
    if (chunkBytes > prepared.byteLength - writtenBytes) {
      throw limited('AUDIT_EXPORT_TOO_LARGE', 'audit export exceeded its declared size', 500);
    }
    writtenBytes += chunkBytes;
    if (!response.write(chunk)) await waitForDrain(response);
  }
  if (!response.destroyed && writtenBytes !== prepared.byteLength) {
    throw limited('AUDIT_EXPORT_INVALID', 'audit export ended before its declared size', 500);
  }
  response.end();
}

async function readJson(request, maxBytes) {
  const declaredLength = request.headers['content-length'];
  if (
    declaredLength != null
    && (!/^(?:0|[1-9][0-9]*)$/.test(declaredLength)
      || Number(declaredLength) > maxBytes)
  ) {
    const error = new Error(`audit request body exceeds ${maxBytes} bytes`);
    error.code = 'AUDIT_EVENT_TOO_LARGE';
    error.statusCode = 413;
    throw error;
  }
  const chunks = [];
  let size = 0;
  for await (const chunk of request) {
    size += chunk.length;
    if (size > maxBytes) {
      const error = new Error(`audit request body exceeds ${maxBytes} bytes`);
      error.code = 'AUDIT_EVENT_TOO_LARGE';
      error.statusCode = 413;
      throw error;
    }
    chunks.push(chunk);
  }
  if (!chunks.length) return {};
  try {
    return JSON.parse(Buffer.concat(chunks).toString('utf8'));
  } catch (cause) {
    throw new TypeError('audit request body must be valid JSON', { cause });
  }
}

function boundRequestRun(url, boundRunId) {
  const runId = url.searchParams.get('runId');
  if (runId !== boundRunId) {
    const error = new Error('audit socket does not authorize the requested run');
    error.code = 'AUDIT_RUN_MISMATCH';
    error.statusCode = 403;
    throw error;
  }
  return runId;
}

function assertBoundEvent(input, runId, workspaceKey, trust) {
  if (input?.runId !== runId || (
    input.workspaceKey != null && input.workspaceKey !== workspaceKey
  )) {
    const error = new Error('audit event is outside this socket capability');
    error.code = 'AUDIT_RUN_MISMATCH';
    error.statusCode = 403;
    throw error;
  }
  return { ...input, workspaceKey, producerTrust: trust };
}

function publicError(error) {
  const code = String(error.code || '').startsWith('AUDIT_')
    ? error.code
    : 'AUDIT_REQUEST_FAILED';
  const hideDetail = code === 'AUDIT_INTEGRITY_FAILURE';
  return {
    error: {
      code,
      message: hideDetail
        ? 'audit ledger integrity verification failed'
        : error.message,
    },
  };
}

function publicStatus(status) {
  if (status?.healthy !== false || !status.integrity) return status;
  return {
    ...status,
    integrity: {
      ok: false,
      code: status.integrity.code,
      message: 'audit ledger integrity verification failed',
    },
  };
}

function routeClass(request, url) {
  const query = request.method === 'GET' && new Set([
    '/v1/audit/status',
    '/v1/audit/sessions',
    '/v1/audit/events',
    '/v1/audit/verify',
    '/v1/audit/export',
  ]).has(url.pathname);
  return { query };
}

function limited(errorCode, message, statusCode) {
  const error = new Error(message);
  error.code = errorCode;
  error.statusCode = statusCode;
  return error;
}

async function boundedExport(auditLedger, runId, maxBytes) {
  if (typeof auditLedger.prepareExport !== 'function') {
    throw limited(
      'AUDIT_UNAVAILABLE',
      'audit ledger does not support bounded streaming exports',
      503,
    );
  }
  const prepared = await auditLedger.prepareExport(runId, { maxBytes });
  if (
    !Number.isSafeInteger(prepared?.byteLength)
    || prepared.byteLength < 0
    || prepared.byteLength > maxBytes
    || typeof prepared[Symbol.asyncIterator] !== 'function'
  ) {
    throw limited(
      'AUDIT_EXPORT_TOO_LARGE',
      'audit ledger returned an invalid or oversized streaming export',
      413,
    );
  }
  return prepared;
}

export function createAuditServer(options = {}) {
  if (!options.auditLedger) throw new TypeError('auditLedger is required');
  const runId = validateRunId(options.runId);
  const workspaceKey = validateWorkspaceKey(options.workspaceKey);
  const { auditLedger } = options;
  const maxBodyBytes = positiveInteger(
    options.maxBodyBytes,
    MAX_BODY_BYTES,
    'maxBodyBytes',
  );
  const maxResponseBytes = positiveInteger(
    options.maxResponseBytes,
    DEFAULT_MAX_RESPONSE_BYTES,
    'maxResponseBytes',
  );
  const maxExportBytes = positiveInteger(
    options.maxExportBytes,
    DEFAULT_MAX_EXPORT_BYTES,
    'maxExportBytes',
  );
  const maxConcurrentRequests = positiveInteger(
    options.maxConcurrentRequests,
    DEFAULT_MAX_CONCURRENT_REQUESTS,
    'maxConcurrentRequests',
  );
  const maxConcurrentQueries = positiveInteger(
    options.maxConcurrentQueries,
    DEFAULT_MAX_CONCURRENT_QUERIES,
    'maxConcurrentQueries',
  );
  const reservedHostRequests = nonNegativeInteger(
    options.reservedHostRequests,
    Math.min(DEFAULT_RESERVED_HOST_REQUESTS, maxConcurrentRequests - 1),
    'reservedHostRequests',
  );
  if (reservedHostRequests >= maxConcurrentRequests) {
    throw new TypeError('reservedHostRequests must be less than maxConcurrentRequests');
  }
  const maxPublicConcurrentRequests = maxConcurrentRequests - reservedHostRequests;
  const hostProducerToken = optionalProducerToken(options.hostProducerToken);
  const now = options.rateLimitNow || monotonicMilliseconds;
  if (typeof now !== 'function' || !Number.isFinite(now())) {
    throw new TypeError('rateLimitNow must return a finite millisecond timestamp');
  }
  const requestRateCapacity = positiveInteger(
    options.requestRateCapacity,
    DEFAULT_REQUEST_RATE_CAPACITY,
    'requestRateCapacity',
  );
  const requestRatePerSecond = positiveNumber(
    options.requestRatePerSecond,
    DEFAULT_REQUEST_RATE_PER_SECOND,
    'requestRatePerSecond',
  );
  const hostRequestRateCapacity = nonNegativeInteger(
    options.hostRequestRateCapacity,
    requestRateCapacity > 1 ? Math.max(1, Math.floor(requestRateCapacity / 4)) : 0,
    'hostRequestRateCapacity',
  );
  const hostRequestRatePerSecond = nonNegativeNumber(
    options.hostRequestRatePerSecond,
    hostRequestRateCapacity > 0 ? requestRatePerSecond / 4 : 0,
    'hostRequestRatePerSecond',
  );
  if (
    hostRequestRateCapacity >= requestRateCapacity
    || hostRequestRatePerSecond >= requestRatePerSecond
  ) {
    throw new TypeError('host request reserve must be smaller than the total request rate limit');
  }
  const commonRequestRate = tokenBucket(
    requestRateCapacity - hostRequestRateCapacity,
    requestRatePerSecond - hostRequestRatePerSecond,
    now,
  );
  const hostRequestReserve = tokenBucket(
    hostRequestRateCapacity,
    hostRequestRatePerSecond,
    now,
  );
  const queryRate = tokenBucket(
    positiveInteger(
      options.queryRateCapacity,
      DEFAULT_QUERY_RATE_CAPACITY,
      'queryRateCapacity',
    ),
    positiveNumber(
      options.queryRatePerSecond,
      DEFAULT_QUERY_RATE_PER_SECOND,
      'queryRatePerSecond',
    ),
    now,
  );
  let activeRequests = 0;
  let activePublicRequests = 0;
  let activeQueries = 0;
  const server = http.createServer({
    maxHeaderSize: positiveInteger(
      options.maxHeaderBytes,
      DEFAULT_MAX_HEADER_BYTES,
      'maxHeaderBytes',
    ),
  }, async (request, response) => {
    let admitted = false;
    let publicRequest = true;
    let query = false;
    try {
      const url = new URL(request.url || '/', 'http://nosh-audit.local');
      ({ query } = routeClass(request, url));
      const eventAppend = request.method === 'POST' && url.pathname === '/v1/audit/events';
      const authentication = eventAppend
        ? authenticateProducer(request, hostProducerToken)
        : { supplied: false, authenticated: false };
      publicRequest = !authentication.authenticated;
      const commonRateAccepted = commonRequestRate.consume();
      if (!commonRateAccepted && !(authentication.authenticated && hostRequestReserve.consume())) {
        throw limited('AUDIT_RATE_LIMITED', 'audit socket request rate exceeded', 429);
      }
      if (activeRequests >= maxConcurrentRequests) {
        throw limited('AUDIT_BUSY', 'audit socket request capacity is exhausted', 503);
      }
      if (publicRequest && activePublicRequests >= maxPublicConcurrentRequests) {
        throw limited('AUDIT_BUSY', 'audit socket public request capacity is exhausted', 503);
      }
      if (query && !queryRate.consume()) {
        throw limited('AUDIT_RATE_LIMITED', 'audit socket query rate exceeded', 429);
      }
      if (query && activeQueries >= maxConcurrentQueries) {
        throw limited('AUDIT_BUSY', 'audit socket query capacity is exhausted', 503);
      }
      activeRequests += 1;
      if (publicRequest) activePublicRequests += 1;
      if (query) activeQueries += 1;
      admitted = true;
      if (eventAppend) {
        if (authentication.supplied && !authentication.authenticated) {
          producerTrust({}, authentication);
        }
        const body = await readJson(request, maxBodyBytes);
        const input = assertBoundEvent(
          body,
          runId,
          workspaceKey,
          producerTrust(body, authentication),
        );
        sendJson(response, 201, await auditLedger.append(input), {
          maxBytes: maxResponseBytes,
        });
        return;
      }
      if (request.method === 'GET' && url.pathname === '/v1/audit/health') {
        boundRequestRun(url, runId);
        sendJson(response, 200, {
          available: true,
          runId,
          workspaceKey,
        }, { maxBytes: maxResponseBytes });
        return;
      }
      if (request.method === 'GET' && url.pathname === '/v1/audit/status') {
        boundRequestRun(url, runId);
        sendJson(response, 200, publicStatus(await auditLedger.status(runId)), {
          maxBytes: maxResponseBytes,
        });
        return;
      }
      if (request.method === 'GET' && url.pathname === '/v1/audit/sessions') {
        boundRequestRun(url, runId);
        sendJson(response, 200, await auditLedger.sessions(runId), {
          maxBytes: maxResponseBytes,
        });
        return;
      }
      if (request.method === 'GET' && url.pathname === '/v1/audit/events') {
        boundRequestRun(url, runId);
        sendJson(response, 200, await auditLedger.events(runId, {
          after: url.searchParams.get('after') || undefined,
          limit: url.searchParams.get('limit') || undefined,
          sessionId: url.searchParams.get('sessionId') || undefined,
          source: url.searchParams.get('source') || undefined,
          eventType: url.searchParams.get('eventType') || undefined,
        }), { maxBytes: maxResponseBytes });
        return;
      }
      if (request.method === 'GET' && url.pathname === '/v1/audit/verify') {
        boundRequestRun(url, runId);
        sendJson(response, 200, await auditLedger.verify(runId), {
          maxBytes: maxResponseBytes,
        });
        return;
      }
      if (request.method === 'GET' && url.pathname === '/v1/audit/export') {
        boundRequestRun(url, runId);
        await sendNdjson(response, await boundedExport(auditLedger, runId, maxExportBytes));
        return;
      }
      sendJson(response, 404, {
        error: { code: 'AUDIT_NOT_FOUND', message: 'route not found' },
      }, { maxBytes: maxResponseBytes });
    } catch (error) {
      if (response.headersSent) {
        response.destroy(error);
        return;
      }
      request.resume();
      sendJson(response, error.statusCode || 400, publicError(error), {
        maxBytes: maxResponseBytes,
        ...(error.statusCode === 429 ? { headers: { 'retry-after': '1' } } : {}),
      });
    } finally {
      if (admitted) {
        activeRequests -= 1;
        if (publicRequest) activePublicRequests -= 1;
        if (query) activeQueries -= 1;
      }
    }
  });
  server.maxConnections = positiveInteger(
    options.maxConnections,
    DEFAULT_MAX_CONNECTIONS,
    'maxConnections',
  );
  server.maxHeadersCount = 64;
  server.requestTimeout = positiveInteger(
    options.requestTimeoutMs,
    DEFAULT_REQUEST_TIMEOUT_MS,
    'requestTimeoutMs',
  );
  server.headersTimeout = positiveInteger(
    options.headersTimeoutMs,
    DEFAULT_HEADERS_TIMEOUT_MS,
    'headersTimeoutMs',
  );
  if (server.headersTimeout > server.requestTimeout) {
    throw new TypeError('headersTimeoutMs must not exceed requestTimeoutMs');
  }
  server.keepAliveTimeout = positiveInteger(
    options.keepAliveTimeoutMs,
    DEFAULT_KEEP_ALIVE_TIMEOUT_MS,
    'keepAliveTimeoutMs',
  );
  server.maxRequestsPerSocket = 100;
  server.setTimeout(positiveInteger(
    options.socketTimeoutMs,
    DEFAULT_SOCKET_TIMEOUT_MS,
    'socketTimeoutMs',
  ), (socket) => socket.destroy());
  return { server, auditLedger, runId, workspaceKey };
}

function probeSocket(socketPath, timeoutMs) {
  return new Promise((resolve, reject) => {
    const socket = net.createConnection({ path: socketPath });
    let complete = false;
    const finish = (callback, value) => {
      if (complete) return;
      complete = true;
      clearTimeout(timer);
      socket.destroy();
      callback(value);
    };
    const timer = setTimeout(() => finish(reject, new Error(
      `timed out probing audit socket ${socketPath}`,
    )), timeoutMs);
    socket.once('connect', () => finish(resolve, true));
    socket.once('error', (error) => {
      if (error.code === 'ECONNREFUSED' || error.code === 'ENOENT') {
        finish(resolve, false);
      } else {
        finish(reject, error);
      }
    });
  });
}

async function prepareSocketPath(socketPath, expectedUid, timeoutMs) {
  try {
    const before = await fs.lstat(socketPath);
    if (!before.isSocket() || before.uid !== expectedUid) {
      throw new Error(`refusing to replace untrusted audit socket: ${socketPath}`);
    }
    if (await probeSocket(socketPath, timeoutMs)) {
      const error = new Error(`audit socket is already active: ${socketPath}`);
      error.code = 'AUDIT_ALREADY_RUNNING';
      throw error;
    }
    const after = await fs.lstat(socketPath);
    if (
      !after.isSocket()
      || after.uid !== before.uid
      || after.dev !== before.dev
      || after.ino !== before.ino
    ) {
      throw new Error(`audit socket changed during stale cleanup: ${socketPath}`);
    }
    await fs.unlink(socketPath);
  } catch (error) {
    if (error.code !== 'ENOENT') throw error;
  }
}

async function prepareSocketDirectory(directory) {
  await fs.mkdir(directory, { recursive: true, mode: 0o700 });
  const resolved = path.resolve(directory);
  if (await fs.realpath(resolved) !== resolved) {
    throw new Error(`audit socket directory must not contain symbolic links: ${resolved}`);
  }
  const stat = await fs.lstat(resolved);
  const uid = typeof process.geteuid === 'function' ? process.geteuid() : stat.uid;
  if (
    !stat.isDirectory()
    || stat.isSymbolicLink()
    || (stat.uid !== 0 && stat.uid !== uid)
    || (stat.mode & 0o022) !== 0
  ) {
    throw new Error(`audit socket directory is not trusted: ${resolved}`);
  }
}

function socketMode(value) {
  const mode = value ?? 0o600;
  if (![0o600, 0o660].includes(mode)) {
    throw new TypeError('audit socket mode must be 600 or 660');
  }
  return mode;
}

export async function listenAuditServer(options = {}) {
  if (typeof options.socketPath !== 'string' || !options.socketPath) {
    throw new TypeError('audit socket path is required');
  }
  const socketPath = path.resolve(options.socketPath);
  const mode = socketMode(options.socketMode);
  const daemonUid = typeof process.geteuid === 'function' ? process.geteuid() : null;
  const socketUid = options.socketUid ?? daemonUid;
  const socketGid = options.socketGid
    ?? (typeof process.getegid === 'function' ? process.getegid() : null);
  if (!Number.isSafeInteger(socketUid) || socketUid < 0) {
    throw new TypeError('audit socket UID must be a non-negative integer');
  }
  if (!Number.isSafeInteger(socketGid) || socketGid < 0) {
    throw new TypeError('audit socket GID must be a non-negative integer');
  }
  await prepareSocketDirectory(path.dirname(socketPath));
  await prepareSocketPath(
    socketPath,
    socketUid,
    options.socketProbeTimeoutMs ?? DEFAULT_SOCKET_PROBE_TIMEOUT_MS,
  );
  const result = createAuditServer(options);
  const previousUmask = process.umask(0o777 & ~mode);
  try {
    await new Promise((resolve, reject) => {
      const onError = (error) => {
        result.server.off('listening', onListening);
        reject(error);
      };
      const onListening = () => {
        result.server.off('error', onError);
        resolve();
      };
      result.server.once('error', onError);
      result.server.once('listening', onListening);
      result.server.listen(socketPath);
    });
  } finally {
    process.umask(previousUmask);
  }
  let identity;
  let createdIdentity;
  try {
    createdIdentity = await fs.lstat(socketPath);
    if (!createdIdentity.isSocket()) {
      throw new Error(`audit listener did not create a socket: ${socketPath}`);
    }
    await fs.chown(socketPath, socketUid, socketGid);
    await fs.chmod(socketPath, mode);
    identity = await fs.lstat(socketPath);
    if (
      !identity.isSocket()
      || identity.dev !== createdIdentity.dev
      || identity.ino !== createdIdentity.ino
      || identity.uid !== socketUid
      || identity.gid !== socketGid
      || (identity.mode & 0o7777) !== mode
    ) {
      throw new Error(`audit socket was not created securely: ${socketPath}`);
    }
  } catch (error) {
    await new Promise((resolve) => result.server.close(resolve));
    if (createdIdentity) {
      await fs.lstat(socketPath).then((current) => (
        current.isSocket()
        && current.dev === createdIdentity.dev
        && current.ino === createdIdentity.ino
          ? fs.unlink(socketPath)
          : undefined
      )).catch(() => {});
    }
    throw error;
  }
  result.server.on('close', () => {
    fs.lstat(socketPath).then((current) => {
      if (
        current.isSocket()
        && current.dev === identity.dev
        && current.ino === identity.ino
      ) {
        return fs.unlink(socketPath);
      }
      return undefined;
    }).catch(() => {});
  });
  return { ...result, socketPath, socketUid, socketGid, socketMode: mode };
}
