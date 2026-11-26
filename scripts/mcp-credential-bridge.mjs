#!/usr/bin/env node
// Runs in the workload container. The file contains a scoped client capability,
// never the service's Basic/OAuth credentials or its administrative capability.
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { CallToolRequestSchema, ListToolsRequestSchema } from '@modelcontextprotocol/sdk/types.js';
import credentials from '../lib/collab/credentials.cjs';

const [flag, filename, ...extra] = process.argv.slice(2);
let client;
let server;
try {
  if (flag !== '--credential-file' || !filename || extra.length) {
    throw new Error('Usage: mcp-credential-bridge --credential-file PATH');
  }
  const credential = credentials.readCredentialFile(filename);
  if (!credential.socketPath) throw new Error('A workload bridge requires a Unix socket');
  client = new Client({ name: 'nosh-workload-bridge', version: '1.0.0' });
  await client.connect(new StreamableHTTPClientTransport(new URL(credential.url), {
    fetch: credentials.createCredentialFetch(credential),
  }));
  server = new Server({ name: 'nosh-workload-bridge', version: '1.0.0' }, { capabilities: { tools: {} } });
  server.setRequestHandler(ListToolsRequestSchema, request => client.listTools(request.params));
  server.setRequestHandler(CallToolRequestSchema, request => client.callTool(request.params));
  server.onclose = () => { void client.close(); };
  await server.connect(new StdioServerTransport());
} catch (error) {
  console.error(`MCP bridge: ${error.message}`);
  await server?.close();
  await client?.close();
  process.exitCode = 1;
}
