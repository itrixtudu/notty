import express from 'express';
import { defaultAuditClient } from './auditClient.js';
import {
  getHttpBasicAuthInfo,
  validateHttpBasicAuthRequest,
  writeHttpBasicAuthChallenge,
} from './httpBasicAuth.js';

const EVENT_FILTERS = ['after', 'limit', 'sessionId', 'source', 'eventType'];
const MAX_EVENT_LIMIT = 500;
const DEFAULT_EVENT_LIMIT = 100;
const AUDIT_QUERY_TIMEOUT_MS = 120_000;
const MAX_EXPORT_BYTES = 384 * 1024 * 1024;

function enabled(value) {
  return ['1', 'true', 'yes', 'on'].includes(String(value || '').trim().toLowerCase());
}

function hasGuardAuditBoundary(req, env) {
  const principal = req.nottyAuthPrincipal;
  const runId = String(env.NOSH_AUDIT_RUN_ID || '').trim();
  return principal?.kind === 'guard-mtls'
    && principal.runId === runId
    && enabled(env.NOTTY_GUARD_MTLS)
    && enabled(env.NOSH_AUDIT_REQUIRED)
    && Boolean(runId)
    && Boolean(String(env.NOSH_AUDIT_SOCKET || '').trim())
    && Boolean(String(env.NOSH_AUDIT_WORKSPACE_KEY || '').trim());
}

function scalar(value) {
  return Array.isArray(value) ? value[0] : value;
}

function boundedLimit(value) {
  const parsed = Number.parseInt(String(value || ''), 10);
  if (!Number.isSafeInteger(parsed) || parsed < 1) return DEFAULT_EVENT_LIMIT;
  return Math.min(parsed, MAX_EVENT_LIMIT);
}

function eventQuery(query = {}, afterOverride) {
  const output = {};
  for (const name of EVENT_FILTERS) {
    const value = scalar(query[name]);
    if (typeof value === 'string' && value.trim()) output[name] = value.trim();
  }
  output.limit = boundedLimit(output.limit);
  if (afterOverride !== undefined && afterOverride !== null && afterOverride !== '') {
    output.after = String(afterOverride);
  }
  return output;
}

function upstreamError(error) {
  return {
    status: Number.isInteger(error?.upstreamStatus) ? error.upstreamStatus : 503,
    body: {
      error: {
        code: error?.code || 'AUDIT_UNAVAILABLE',
        message: error?.message || 'Audit broker unavailable',
      },
    },
  };
}

function sendJson(res, response) {
  res.setHeader('Cache-Control', 'no-store');
  res.status(response.status || 200).json(response.body ?? {});
}

async function proxyJson(client, res, pathname, query = {}, options = {}) {
  try {
    const response = await client.query(pathname, query, {
      timeoutMs: AUDIT_QUERY_TIMEOUT_MS,
      ...options,
    });
    sendJson(res, response);
  } catch (error) {
    sendJson(res, upstreamError(error));
  }
}

function sequenceFor(event) {
  const value = event?.sequence ?? event?.seq ?? event?.id;
  return value === undefined || value === null ? '' : String(value);
}

function eventsFrom(response) {
  if (Array.isArray(response?.body)) return response.body;
  return Array.isArray(response?.body?.events) ? response.body.events : [];
}

function waitForResponseDrain(response) {
  if (response.destroyed || response.writableEnded) return Promise.resolve(false);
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
    const onDrain = () => finish(resolve, true);
    const onClose = () => finish(resolve, false);
    const onError = (error) => finish(reject, error);
    response.once('drain', onDrain);
    response.once('close', onClose);
    response.once('error', onError);
    if (response.destroyed || response.writableEnded) onClose();
  });
}

export async function writeAuditSseChunk(response, chunk) {
  if (response.destroyed || response.writableEnded) return false;
  if (response.write(chunk)) return true;
  return waitForResponseDrain(response);
}

export function createAuditHttpRouter(options = {}) {
  const client = options.client || defaultAuditClient;
  const env = options.env || process.env;
  const pollIntervalMs = Number.isSafeInteger(options.pollIntervalMs)
    ? options.pollIntervalMs
    : 1000;
  const router = express.Router();

  router.use((req, res, next) => {
    if (
      options.requireBasicAuth === false
      || req.nottyBasicAuth
      || hasGuardAuditBoundary(req, env)
    ) {
      next();
      return;
    }
    const info = getHttpBasicAuthInfo(options.basicAuth || {});
    if (!info.enabled || !info.configured) {
      res.status(503).type('text/plain').send('Audit viewing requires configured HTTP Basic authentication');
      return;
    }
    const result = validateHttpBasicAuthRequest(req, options.basicAuth || {});
    if (!result.ok) {
      writeHttpBasicAuthChallenge(res, { realm: info.realm });
      return;
    }
    req.nottyBasicAuth = { subject: result.subject, realm: info.realm };
    next();
  });

  router.use((_req, res, next) => {
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    next();
  });

  router.get('/status', async (_req, res) => {
    await proxyJson(client, res, '/v1/audit/status');
  });

  router.get('/sessions', async (_req, res) => {
    await proxyJson(client, res, '/v1/audit/sessions');
  });

  router.get('/events', async (req, res) => {
    await proxyJson(client, res, '/v1/audit/events', eventQuery(req.query));
  });

  router.get('/verify', async (req, res) => {
    const full = scalar(req.query.full);
    await proxyJson(client, res, '/v1/audit/verify', {
      ...(full === '1' || full === 'true' ? { full: 'true' } : {}),
    });
  });

  router.get('/export', async (_req, res) => {
    try {
      const response = await client.query('/v1/audit/export', {}, {
        accept: 'application/x-ndjson, application/json',
        expectJson: false,
        maxResponseBytes: MAX_EXPORT_BYTES,
        timeoutMs: AUDIT_QUERY_TIMEOUT_MS,
      });
      res.status(response.status || 200);
      res.setHeader('Content-Type', response.headers?.['content-type'] || 'application/x-ndjson');
      res.setHeader('Content-Disposition', 'attachment; filename="notty-audit.jsonl"');
      res.send(response.raw);
    } catch (error) {
      sendJson(res, upstreamError(error));
    }
  });

  router.get('/events/stream', async (req, res) => {
    let cursor = scalar(req.headers['last-event-id']) || scalar(req.query.after) || '';
    let closed = false;
    let timer = null;
    let inFlight = false;

    const close = () => {
      closed = true;
      if (timer) clearTimeout(timer);
    };
    req.once('aborted', close);
    req.once('error', close);
    res.once('close', close);
    res.once('error', close);

    res.status(200);
    res.setHeader('Content-Type', 'text/event-stream; charset=utf-8');
    res.setHeader('Cache-Control', 'no-store, no-transform');
    res.setHeader('Connection', 'keep-alive');
    res.setHeader('X-Accel-Buffering', 'no');
    res.flushHeaders?.();
    if (!await writeAuditSseChunk(res, ': audit stream connected\n\n')) return;

    const poll = async () => {
      if (closed || inFlight) return;
      inFlight = true;
      try {
        const response = await client.query(
          '/v1/audit/events',
          eventQuery(req.query, cursor),
          { timeoutMs: AUDIT_QUERY_TIMEOUT_MS },
        );
        for (const event of eventsFrom(response)) {
          const sequence = sequenceFor(event);
          const written = await writeAuditSseChunk(
            res,
            `${sequence ? `id: ${sequence}\n` : ''}event: audit.event\ndata: ${JSON.stringify(event)}\n\n`,
          );
          if (!written) {
            close();
            return;
          }
          if (sequence) cursor = sequence;
        }
        if (eventsFrom(response).length === 0) {
          const written = await writeAuditSseChunk(res, ': keepalive\n\n');
          if (!written) {
            close();
            return;
          }
        }
      } catch (error) {
        if (!closed) {
          try {
            const written = await writeAuditSseChunk(
              res,
              `event: audit.error\ndata: ${JSON.stringify(upstreamError(error).body)}\n\n`,
            );
            if (!written) close();
          } catch {
            close();
          }
        }
      } finally {
        inFlight = false;
        if (!closed) timer = setTimeout(poll, pollIntervalMs);
      }
    };
    await poll();
  });

  return router;
}

export function registerAuditHttpRoutes(app, options = {}) {
  const basePath = options.basePath || '/api/audit/v1';
  const router = createAuditHttpRouter(options);
  app.use(basePath, router);
  return router;
}
