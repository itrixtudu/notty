import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import express from 'express';
import { randomUUID } from 'node:crypto';
import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { SSEServerTransport } from '@modelcontextprotocol/sdk/server/sse.js';
import {
  CallToolRequestSchema,
  ListToolsRequestSchema,
  isInitializeRequest
} from '@modelcontextprotocol/sdk/types.js';
import { captureTerminalContext } from './agentManager.js';

const BROKER_HOST = '127.0.0.1';
const MAX_CONTEXT_CHARS = 20_000;

const TOOL_DEFINITIONS = Object.freeze([
  {
    name: 'read_bound_terminal',
    description: 'Read bounded, redacted context from the one source terminal bound to this copilot.',
    inputSchema: {
      type: 'object',
      properties: {
        max_chars: {
          type: 'integer',
          minimum: 1,
          maximum: MAX_CONTEXT_CHARS,
          default: MAX_CONTEXT_CHARS
        }
      },
      additionalProperties: false
    }
  },
  {
    name: 'read_copilot_events',
    description: 'Read recent command, mode, and lifecycle events for the bound copilot only.',
    inputSchema: {
      type: 'object',
      properties: {
        limit: { type: 'integer', minimum: 1, maximum: 100, default: 20 }
      },
      additionalProperties: false
    }
  },
  {
    name: 'post_feedback',
    description: 'Post concise analysis or a tip to the bound terminal copilot feed.',
    inputSchema: {
      type: 'object',
      properties: {
        body: { type: 'string', minLength: 1, maxLength: 20000 },
        kind: { type: 'string', maxLength: 80 }
      },
      required: ['body'],
      additionalProperties: false
    }
  },
  {
    name: 'submit_command',
    description: 'Submit one single-line command through the bound terminal control policy. The server decides whether it is only proposed, inserted, approved, or executed.',
    inputSchema: {
      type: 'object',
      properties: {
        command: { type: 'string', minLength: 1, maxLength: 4096 }
      },
      required: ['command'],
      additionalProperties: false
    }
  }
]);

function wrapJson(value) {
  return {
    content: [{ type: 'text', text: JSON.stringify(value, null, 2) }]
  };
}

function wrapError(error) {
  return {
    isError: true,
    content: [{
      type: 'text',
      text: JSON.stringify({
        error: {
          code: error?.code || 'COPILOT_TOOL_FAILED',
          message: error?.message || String(error)
        }
      })
    }]
  };
}

function normalizeRole(value) {
  const role = String(value || '').trim().toLowerCase();
  if (!['visible', 'analyzer'].includes(role)) {
    const error = new Error('copilot role must be visible or analyzer');
    error.statusCode = 404;
    throw error;
  }
  return role;
}

function assertRoleLease(copilot, role) {
  const lease = role === 'analyzer'
    ? copilot?.leases?.analyzer
    : copilot?.leases?.visible;
  if (!lease || lease.status !== 'active') {
    const error = new Error(`${role} copilot access lease has expired or is unavailable`);
    error.code = 'COPILOT_LEASE_EXPIRED';
    throw error;
  }
  return lease;
}

function createBoundMcpServer({ bindingId, role, getOperations }) {
  const server = new Server(
    { name: `notty-copilot-${role}`, version: '1.0.0' },
    { capabilities: { tools: {} } }
  );

  server.setRequestHandler(ListToolsRequestSchema, async () => ({
    tools: role === 'analyzer'
      ? TOOL_DEFINITIONS.filter((tool) => tool.name !== 'submit_command')
      : [...TOOL_DEFINITIONS]
  }));

  server.setRequestHandler(CallToolRequestSchema, async (request) => {
    try {
      const operations = getOperations();
      const copilot = operations.get(bindingId);
      assertRoleLease(copilot, role);
      const args = request.params.arguments || {};

      switch (request.params.name) {
        case 'read_bound_terminal': {
          const requested = Number(args.max_chars ?? MAX_CONTEXT_CHARS);
          const maxContextChars = Number.isInteger(requested)
            ? Math.min(MAX_CONTEXT_CHARS, Math.max(1, requested))
            : MAX_CONTEXT_CHARS;
          return wrapJson(captureTerminalContext({
            terminal_uuid: copilot.sourceTerminalUuid,
            scope: 'tail',
            maxContextChars
          }));
        }
        case 'read_copilot_events': {
          const requested = Number(args.limit ?? 20);
          const limit = Number.isInteger(requested)
            ? Math.min(100, Math.max(1, requested))
            : 20;
          return wrapJson({
            bindingId,
            events: operations.getEventSnapshot({ bindingId, limit })
          });
        }
        case 'post_feedback':
          return wrapJson(operations.postFeedback(bindingId, {
            body: args.body,
            kind: args.kind,
            source: role
          }));
        case 'submit_command':
          if (role !== 'visible') {
            throw Object.assign(new Error('background analyzers cannot submit commands'), {
              code: 'COPILOT_ANALYZER_READ_ONLY'
            });
          }
          return wrapJson(await operations.submitCommand(bindingId, {
            command: args.command,
            sourceTerminalUuid: copilot.sourceTerminalUuid,
            source: 'agent-mcp'
          }));
        default:
          throw Object.assign(new Error(`Unknown copilot tool: ${request.params.name}`), {
            code: 'COPILOT_TOOL_NOT_FOUND'
          });
      }
    } catch (error) {
      return wrapError(error);
    }
  });

  return server;
}

function extractSessionId(req) {
  const header = req.headers['mcp-session-id'];
  return typeof header === 'string' ? header.trim() : '';
}

function extractAccessToken(req) {
  const authorization = typeof req.headers.authorization === 'string'
    ? req.headers.authorization.trim()
    : '';
  const bearer = authorization.match(/^Bearer\s+(.+)$/i);
  if (bearer?.[1]) {
    return bearer[1].trim();
  }
  return typeof req.query?.access_token === 'string'
    ? req.query.access_token.trim()
    : '';
}

export async function startCopilotMcpBroker(options = {}) {
  const host = String(options.host || BROKER_HOST);
  if (!['127.0.0.1', '::1', 'localhost'].includes(host)) throw new Error('Copilot MCP requires loopback');
  const socketPath = options.socketPath || (process.env.NOTTY_ISOLATED_SERVICE === 'true'
    ? path.join(path.dirname(process.env.NOTTY_COLLAB_SOCKET || '/run/notty-collab/mcp.sock'), 'copilot.sock') : '');
  if (socketPath) {
    const parent = path.dirname(socketPath);
    const stat = fs.lstatSync(parent);
    if (!path.isAbsolute(socketPath) || !stat.isDirectory() || stat.isSymbolicLink()
      || stat.uid !== process.getuid() || (stat.mode & 0o022)
      || fs.realpathSync(parent) !== path.resolve(parent) || fs.existsSync(socketPath)) {
      throw new Error('Unsafe or occupied Copilot socket path');
    }
  }
  const getOperations = typeof options.getOperations === 'function'
    ? options.getOperations
    : () => options.operations;
  const app = express();
  const sessions = new Map();
  const activeRoles = new Map();
  const initializing = new Set();
  const roleKey = (bindingId, role) => JSON.stringify([bindingId, role]);
  const disconnect = async entry => {
    if (!entry) return;
    sessions.delete(entry.id);
    if (activeRoles.get(entry.key) === entry) activeRoles.delete(entry.key);
    await entry.transport.close();
  };
  const register = (req, transport, server, protocol) => {
    const entry = { id: transport.sessionId, key: roleKey(req.params.bindingId, req.copilotRole),
      bindingId: req.params.bindingId, role: req.copilotRole,
      token: extractAccessToken(req), transport, server, protocol };
    activeRoles.set(entry.key, entry);
    if (entry.id) sessions.set(entry.id, entry);
    transport.onclose = () => {
      sessions.delete(entry.id);
      if (activeRoles.get(entry.key) === entry) activeRoles.delete(entry.key);
    };
    return entry;
  };
  const revocationTimer = setInterval(() => {
    for (const entry of activeRoles.values()) {
      try {
        getOperations().authorizeBroker(entry.bindingId, { role: entry.role, token: entry.token });
      } catch {
        void disconnect(entry).catch(() => {});
      }
    }
  }, 1000);
  revocationTimer.unref();
  let authority;
  app.use((req, res, next) => {
    const expectedOrigin = `http://${authority}`;
    if (req.headers.host !== authority || (req.headers.origin && req.headers.origin !== expectedOrigin)) {
      res.status(403).json({ error: 'Invalid Copilot MCP Host or Origin' });
      return;
    }
    next();
  });
  app.use(express.json({ limit: '4mb' }));

  const requireBinding = (req, res, next) => {
    try {
      const operations = getOperations();
      if (!operations) {
        throw Object.assign(new Error('copilot manager is not ready'), { statusCode: 503 });
      }
      req.copilotRole = normalizeRole(req.params.role);
      operations.get(req.params.bindingId);
      if (typeof operations.authorizeBroker !== 'function') {
        throw Object.assign(new Error('copilot broker authorization is unavailable'), {
          statusCode: 503
        });
      }
      operations.authorizeBroker(req.params.bindingId, {
        role: req.copilotRole,
        token: extractAccessToken(req)
      });
      next();
    } catch (error) {
      res.status(Number.isInteger(error?.statusCode) ? error.statusCode : 404).json({
        error: error?.message || 'Copilot binding not found'
      });
    }
  };

  app.all('/bindings/:bindingId/:role/mcp', requireBinding, async (req, res) => {
    const sessionId = extractSessionId(req);
    const key = roleKey(req.params.bindingId, req.copilotRole);
    let opening = false;
    let session;
    try {
      if (sessionId) {
        session = sessions.get(sessionId);
        if (!session) throw Object.assign(new Error('MCP session is no longer active'), { statusCode: 400 });
        if (session.key !== key || session.protocol !== 'http') {
          throw Object.assign(new Error('MCP session belongs to another binding or role'), { statusCode: 403 });
        }
      } else {
        if (req.method !== 'POST' || !isInitializeRequest(req.body)) {
          throw Object.assign(new Error('MCP initialization is required'), { statusCode: 400 });
        }
        if (initializing.has(key)) throw Object.assign(new Error('Copilot role is already connecting'), { statusCode: 409 });
        initializing.add(key);
        opening = true;
        await disconnect(activeRoles.get(key));
        const transport = new StreamableHTTPServerTransport({
          sessionIdGenerator: () => randomUUID(), enableJsonResponse: true,
          onsessioninitialized: id => { session.id = id; sessions.set(id, session); },
        });
        const mcpServer = createBoundMcpServer({ bindingId: req.params.bindingId, role: req.copilotRole, getOperations });
        session = register(req, transport, mcpServer, 'http');
        await mcpServer.connect(transport);
      }
      await session.transport.handleRequest(req, res, req.body);
    } catch (error) {
      if (opening && session) await disconnect(session).catch(() => {});
      if (!res.headersSent) res.status(error.statusCode || 500).json({ error: error.message || 'Copilot MCP request failed' });
    } finally {
      if (opening) initializing.delete(key);
    }
  });

  app.get('/bindings/:bindingId/:role/sse', requireBinding, async (req, res) => {
    const key = roleKey(req.params.bindingId, req.copilotRole);
    let opening = false;
    let session;
    try {
      if (initializing.has(key)) throw Object.assign(new Error('Copilot role is already connecting'), { statusCode: 409 });
      initializing.add(key);
      opening = true;
      await disconnect(activeRoles.get(key));
      const messagePath = `/bindings/${encodeURIComponent(req.params.bindingId)}/${req.copilotRole}/message`;
      const transport = new SSEServerTransport(messagePath, res);
      const mcpServer = createBoundMcpServer({ bindingId: req.params.bindingId, role: req.copilotRole, getOperations });
      session = register(req, transport, mcpServer, 'sse');
      await mcpServer.connect(transport);
    } catch (error) {
      if (session) await disconnect(session).catch(() => {});
      if (!res.headersSent) res.status(error.statusCode || 500).end(error.message || 'Unable to open copilot SSE transport');
    } finally {
      if (opening) initializing.delete(key);
    }
  });

  app.post('/bindings/:bindingId/:role/message', requireBinding, async (req, res) => {
    try {
      const sessionId = typeof req.query.sessionId === 'string' ? req.query.sessionId : '';
      const session = sessions.get(sessionId);
      if (!session || session.protocol !== 'sse') {
        res.status(404).send('Copilot MCP session not found');
        return;
      }
      if (session.key !== roleKey(req.params.bindingId, req.copilotRole)) {
        res.status(403).send('MCP session belongs to another binding or role');
        return;
      }
      await session.transport.handlePostMessage(req, res, req.body);
    } catch (error) {
      if (!res.headersSent) res.status(error.statusCode || 500).send(error.message || 'Copilot MCP message failed');
    }
  });

  const httpServer = http.createServer(app);
  await new Promise((resolve, reject) => {
    httpServer.once('error', reject);
    const listening = () => {
      httpServer.off('error', reject);
      resolve();
    };
    if (socketPath) httpServer.listen(socketPath, listening);
    else httpServer.listen(0, host, listening);
  });
  if (socketPath) fs.chmodSync(socketPath, 0o600);
  const address = httpServer.address();
  const port = typeof address === 'object' && address ? address.port : 0;
  const baseUrl = socketPath ? 'http://127.0.0.1' : `http://${host === '::1' ? '[::1]' : host}:${port}`;
  authority = new URL(baseUrl).host;
  let closingPromise = null;

  return {
    host,
    port,
    baseUrl,
    socketPath,
    get sessionCount() { return activeRoles.size; },
    urlFor(bindingId, role, runtime, accessToken = '') {
      const encodedBinding = encodeURIComponent(String(bindingId));
      const encodedRole = encodeURIComponent(normalizeRole(role));
      const transport = runtime === 'agy' ? 'sse' : 'mcp';
      const url = `${baseUrl}/bindings/${encodedBinding}/${encodedRole}/${transport}`;
      return runtime === 'agy' && accessToken
        ? `${url}?access_token=${encodeURIComponent(String(accessToken))}`
        : url;
    },
    async close() {
      if (!closingPromise) {
        closingPromise = (async () => {
          clearInterval(revocationTimer);
          for (const session of activeRoles.values()) {
            try {
              await session.transport.close?.();
            } catch {
              // Best-effort process shutdown.
            }
          }
          sessions.clear();
          activeRoles.clear();
          if (!httpServer.listening) {
            return;
          }
          await new Promise((resolve) => httpServer.close(() => resolve()));
          if (socketPath) {
            try { fs.unlinkSync(socketPath); } catch (error) { if (error.code !== 'ENOENT') throw error; }
          }
        })();
        try {
          await closingPromise;
        } finally {
          closingPromise = Promise.resolve();
        }
        return;
      }
      await closingPromise;
    }
  };
}
