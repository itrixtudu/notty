import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { CallToolRequestSchema, ListToolsRequestSchema } from '@modelcontextprotocol/sdk/types.js';

const server = new Server({ name: 'cli-stdio-fixture', version: '1.0.0' }, { capabilities: { tools: {} } });
server.setRequestHandler(ListToolsRequestSchema, async () => ({
  tools: [{ name: 'echo', description: 'Echo arguments', inputSchema: { type: 'object' } }]
}));
server.setRequestHandler(CallToolRequestSchema, async request => ({
  content: [{ type: 'text', text: JSON.stringify({ arguments: request.params.arguments, argv: process.argv.slice(2) }) }]
}));
console.error('fixture stderr');
await server.connect(new StdioServerTransport());
