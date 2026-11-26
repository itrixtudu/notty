import { closeMcp, connectMcp, consumeToken, isHttpTarget } from './connection.js';

function options(argv, allowAgent) {
  const args = [...argv];
  const token = consumeToken(args);
  const separator = args.indexOf('--');
  const targetArgs = separator < 0 ? [] : args.splice(separator + 1);
  if (separator >= 0) args.pop();
  let agent = '';
  if (allowAgent) {
    const index = args.indexOf('--agent');
    if (index >= 0) {
      if (!args[index + 1] || args[index + 1].startsWith('--')) throw new Error('--agent requires a value');
      agent = args.splice(index, 2)[1];
    }
  }
  return {
    token, agent, targetArgs, hasSeparator: separator >= 0,
    debug: process.env.DEBUG === '1' || args.includes('--debug'),
    json: args.includes('--json'),
    positional: args.filter(arg => arg !== '--debug' && arg !== '--json')
  };
}

async function registerCollabIdentity(client, { target, agent, toolName, toolArgs }) {
  const catalog = await client.listTools();
  const collab = catalog.tools?.some(tool => tool.name === 'claim_pending')
    && catalog.tools?.some(tool => tool.name === 'set_nickname');
  if (!collab) return;
  const sameService = isHttpTarget(target) && process.env.COLLAB_MCP_URL
    && new URL(process.env.COLLAB_MCP_URL).href.replace(/\/$/, '') === new URL(target).href.replace(/\/$/, '');
  const identity = agent || (sameService ? process.env.COLLAB_AGENT_ID : '')
    || (toolName === 'set_nickname' ? toolArgs?.nickname : '');
  if (!identity || !/^[a-zA-Z0-9_-]{1,128}$/.test(identity)) {
    throw new Error('Collab calls require --agent or a matching COLLAB_AGENT_ID/COLLAB_MCP_URL environment');
  }
  if (toolArgs?.agent && toolArgs.agent !== identity) throw new Error('Collab agent argument conflicts with connection identity');
  if (toolName === 'set_nickname' && toolArgs?.nickname !== identity) throw new Error('Nickname conflicts with connection identity');
  const registration = await client.callTool({ name: 'set_nickname', arguments: { nickname: identity } });
  if (registration.isError) throw new Error('Collab identity registration failed');
}

function printCallResponse(response, json, prefix) {
  if (json) {
    console.log(JSON.stringify(response, null, 2));
  } else if (response.isError) {
    console.error(`[${prefix}] Tool error: ${response.content?.[0]?.text ?? 'Unknown error'}`);
    process.exitCode = 1;
  } else if (response.structuredContent) {
    console.log(JSON.stringify(response.structuredContent, null, 2));
  } else if (response.content?.length) {
    for (const part of response.content) {
      console.log(part.type === 'text' ? part.text : JSON.stringify(part, null, 2));
    }
  } else {
    console.log(JSON.stringify(response, null, 2));
  }
}

export async function runCall({ argv = process.argv.slice(2), sseOnly = false } = {}) {
  const prefix = sseOnly ? 'call-tool-sse-only' : 'call-tool';
  let connection;
  let log = () => {};
  try {
    const parsed = options(argv, true);
    log = (...parts) => { if (parsed.debug) console.error(`[${prefix}]`, ...parts); };
    if (parsed.positional.length < 2 || (!sseOnly && parsed.hasSeparator)) {
      throw new Error(`Usage: node scripts/${prefix}.js ${sseOnly ? '<target>' : '<http://server:port/mcp>'} <toolName> [toolArgsJSON] [--token TOKEN] [--agent NAME] [--json] [--debug]${sseOnly ? ' [-- targetArgs...]' : ''}`);
    }
    const [target, toolName, rawToolArgs] = parsed.positional;
    let toolArgs;
    if (rawToolArgs !== undefined) {
      try {
        toolArgs = JSON.parse(rawToolArgs);
        if (toolArgs === null || typeof toolArgs !== 'object') throw new Error('Tool arguments JSON must evaluate to an object');
      } catch (error) {
        throw new Error(`Failed to parse tool arguments JSON: ${error.message}`);
      }
    }
    const transportMode = sseOnly ? (isHttpTarget(target) ? 'sse' : 'stdio') : 'auto-http';
    connection = await connectMcp({ ...parsed, target, transportMode, log });
    await registerCollabIdentity(connection.client, { target, agent: parsed.agent, toolName, toolArgs });
    const response = await connection.client.callTool({ name: toolName, arguments: toolArgs });
    printCallResponse(response, parsed.json, prefix);
  } catch (error) {
    console.error(`[${prefix}] Error:`, error.stack || error);
    process.exitCode = 1;
  } finally {
    await closeMcp(connection, log);
  }
}

export async function runList(argv = process.argv.slice(2)) {
  let connection;
  let log = () => {};
  try {
    const parsed = options(argv, false);
    log = (...parts) => { if (parsed.debug) console.error('[list-tools]', ...parts); };
    if (!parsed.positional.length) {
      throw new Error('Usage: node scripts/list-tools.js <executable | http://server:port/mcp> [args...] [--token TOKEN] [--json] [--debug]');
    }
    const [target, ...rest] = parsed.positional;
    connection = await connectMcp({
      ...parsed, target,
      targetArgs: parsed.hasSeparator ? parsed.targetArgs : rest,
      transportMode: isHttpTarget(target) ? 'auto-http' : 'stdio',
      clientInfo: { name: 'notty-tool-lister', version: '1.0.0' }, log
    });
    const { tools } = await connection.client.listTools({});
    if (parsed.json) {
      console.log(JSON.stringify(tools, null, 2));
    } else {
      console.log(`Found ${tools.length} tool${tools.length === 1 ? '' : 's'}:`);
      for (const tool of tools) console.log(`- ${tool.name}${tool.description ? ` - ${tool.description}` : ''}`);
    }
  } catch (error) {
    console.error('[list-tools] Error:', error.stack || error);
    process.exitCode = 1;
  } finally {
    await closeMcp(connection, log);
  }
}
