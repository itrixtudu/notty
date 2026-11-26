import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { SSEClientTransport } from '@modelcontextprotocol/sdk/client/sse.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';

export function consumeToken(args, env = process.env) {
  let token = env.MCP_BEARER_TOKEN || env.MCP_TOKEN || null;
  const separator = args.indexOf('--');
  const limit = separator < 0 ? args.length : separator;
  for (let index = 0; index < limit; index += 1) {
    if (args[index] === '--token') {
      if (!args[index + 1] || args[index + 1].startsWith('--')) {
        throw new Error('--token requires a value');
      }
      token = args.splice(index, 2)[1];
      break;
    }
    if (args[index].startsWith('--token=')) {
      token = args.splice(index, 1)[0].slice('--token='.length);
      break;
    }
  }
  return typeof token === 'string' ? token.trim() || null : null;
}

export function isHttpTarget(target) {
  return /^https?:\/\//i.test(target);
}

export function normalizeHttpUrl(rawUrl) {
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch (error) {
    throw new Error(`Invalid URL "${rawUrl}": ${error.message}`);
  }
  if (!['http:', 'https:'].includes(parsed.protocol)) {
    throw new Error(`Unsupported protocol "${parsed.protocol}". Use http:// or https://.`);
  }
  if (parsed.searchParams.has('access_token')) {
    throw new Error('Bearer tokens must use the Authorization header, not the URL query string.');
  }
  return parsed;
}

function sseUrl(baseUrl) {
  const url = new URL(baseUrl.href);
  if (url.pathname === '/') url.pathname = '/sse';
  return url;
}

// Both SSE's event stream and its POST channel need the same credentials.
// Keep this fetch local to the connection, so another client cannot inherit it.
function authOptions(token) {
  if (!token) return {};
  const baseFetch = globalThis.fetch;
  const authenticatedFetch = (input, init = {}) => {
    const headers = new Headers(input instanceof Request ? input.headers : undefined);
    new Headers(init.headers).forEach((value, name) => headers.set(name, value));
    if (!headers.has('authorization')) headers.set('authorization', `Bearer ${token}`);
    return baseFetch(input, { ...init, headers });
  };
  return {
    requestInit: { headers: { Authorization: `Bearer ${token}` } },
    fetch: authenticatedFetch,
    eventSourceInit: { fetch: authenticatedFetch }
  };
}

export async function closeMcp(connection, log = () => {}) {
  for (const [name, item] of [['client', connection?.client], ['transport', connection?.transport]]) {
    try {
      await item?.close();
    } catch (error) {
      log(`Error closing ${name}:`, error);
    }
  }
}

export async function connectMcp({
  target,
  targetArgs = [],
  transportMode = 'auto-http',
  clientInfo = { name: 'notty-tool-runner', version: '1.0.0' },
  token = null,
  debug = false,
  log = () => {}
}) {
  async function connect(transport) {
    const client = new Client(clientInfo, { capabilities: { tools: {} } });
    const connection = { client, transport };
    try {
      await client.connect(transport);
      return connection;
    } catch (error) {
      await closeMcp(connection, log);
      throw error;
    }
  }

  if (transportMode === 'stdio') {
    log('Spawning executable:', target, targetArgs.length ? `Args: ${targetArgs.join(' ')}` : '');
    const transport = new StdioClientTransport({
      command: target, args: targetArgs, env: process.env, stderr: 'pipe'
    });
    if (debug && transport.stderr) {
      transport.stderr.on('data', chunk => process.stderr.write(`[server stderr] ${chunk}`));
    }
    return connect(transport);
  }

  const url = normalizeHttpUrl(target);
  const options = authOptions(token);
  async function connectSse() {
    const endpoint = sseUrl(url);
    log('Connecting via HTTP SSE to', endpoint.href);
    const connection = await connect(new SSEClientTransport(endpoint, options));
    log('Connected via SSE transport');
    return connection;
  }
  if (transportMode === 'sse') return connectSse();
  if (transportMode !== 'auto-http') throw new Error(`Unknown MCP transport mode: ${transportMode}`);

  log('Attempting Streamable HTTP connection to', url.href);
  try {
    const connection = await connect(new StreamableHTTPClientTransport(url, options));
    log('Connected via Streamable HTTP');
    return connection;
  } catch (streamableError) {
    log('Streamable HTTP connection failed, falling back to SSE:', streamableError.message || streamableError);
    try {
      return await connectSse();
    } catch (sseError) {
      const combined = new Error(
        `Failed to connect via Streamable HTTP (${streamableError.message || streamableError}) and SSE (${sseError.message || sseError})`
      );
      combined.streamableError = streamableError;
      combined.sseError = sseError;
      throw combined;
    }
  }
}
