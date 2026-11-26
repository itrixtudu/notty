#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import capabilities from '../lib/collab/capabilities.cjs';

const { createCapabilityStore, privateDirectory } = capabilities;

function parse(argv) {
  const [command, ...rest] = argv;
  if (!['issue', 'revoke', 'list'].includes(command)) {
    throw new Error('Usage: collab-capability-cli issue --agent LABEL [--channel CHANNEL] [--session ID] | revoke --principal UUID | list');
  }
  const args = { command, channels: [] };
  for (let index = 0; index < rest.length; index += 2) {
    const flag = rest[index];
    const value = rest[index + 1];
    const permitted = command === 'issue' ? ['--agent', '--channel', '--session'] : command === 'revoke' ? ['--principal'] : [];
    if (!permitted.includes(flag) || !value || value.startsWith('--')) throw new Error('Invalid Collab capability option');
    if (flag === '--channel') args.channels.push(value);
    else {
      const key = flag.slice(2);
      if (args[key]) throw new Error(`Duplicate ${flag}`);
      args[key] = value;
    }
  }
  if (command === 'issue' && !args.agent) throw new Error('--agent is required');
  if (command === 'revoke' && !/^[a-f0-9-]{36}$/.test(args.principal || '')) throw new Error('--principal requires a principal UUID');
  return args;
}

function main() {
  const args = parse(process.argv.slice(2));
  if (!process.env.NOTTY_SERVICE_STATE_DIR || !process.env.NOTTY_WORKDIR) {
    throw new Error('Collab capability management must run in the provisioned service container');
  }
  process.umask(0o077);
  const store = createCapabilityStore({ stateDir: path.join(process.env.NOTTY_SERVICE_STATE_DIR, 'collab'),
    workspaceRoot: process.env.NOTTY_WORKDIR });
  try {
    if (args.command === 'list') return { principals: store.list() };
    const runtime = privateDirectory(process.env.NOTTY_CLIENT_RUNTIME_DIR || '/run/notty-client');
    const directory = privateDirectory(path.join(runtime, 'agents'));
    if (args.command === 'revoke') {
      const revoked = store.revoke(args.principal);
      try { fs.unlinkSync(path.join(directory, `${args.principal}.json`)); }
      catch (error) { if (error.code !== 'ENOENT') throw error; }
      return { principalId: args.principal, revoked };
    }
    const issued = store.issue({ label: args.agent, role: 'agent',
      channels: args.channels.length ? args.channels : ['lobby'], sessionId: args.session || null });
    const credentialFile = path.join(directory, `${issued.principal.id}.json`);
    try {
      fs.writeFileSync(credentialFile, JSON.stringify({ token: issued.token, principalId: issued.principal.id,
        url: process.env.NOTTY_COLLAB_URL ? new URL('/mcp', process.env.NOTTY_COLLAB_URL).toString() : 'http://127.0.0.1:1337/mcp',
        socketPath: process.env.NOTTY_COLLAB_SOCKET || '/run/notty-collab/mcp.sock' }), { flag: 'wx', mode: 0o600 });
    } catch (error) { store.revoke(issued.principal.id); throw error; }
    return { principalId: issued.principal.id, label: issued.principal.label,
      channels: issued.principal.channels, sessionId: issued.principal.sessionId,
      credentialFile, trustDomain: 'shared-workload' };
  } finally { store.close(); }
}

try { process.stdout.write(JSON.stringify(main()) + '\n'); }
catch (error) { process.stderr.write(`collab capability: ${error.message}\n`); process.exitCode = 1; }
