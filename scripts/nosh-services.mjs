#!/usr/bin/env node

import { spawn } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import path from 'node:path';
import { randomUUID } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { processIdentity, readBasicCredential, readServiceDocument, serviceAuthEnvironment,
  serviceStateDirectory, writeServiceDocument } from '../lib/serviceCredentials.js';

const scriptPath = fileURLToPath(import.meta.url);

function httpReady(options, expected = null) {
  return new Promise(resolve => {
    const request = http.get({ ...options, timeout: 500 }, response => {
      let body = '';
      response.on('data', chunk => { if (body.length < 65536) body += chunk; });
      response.on('end', () => {
        if (response.statusCode !== 200) return resolve(false);
        if (!expected) return resolve(true);
        try { resolve(expected(JSON.parse(body))); } catch { resolve(false); }
      });
    });
    request.on('timeout', () => request.destroy());
    request.on('error', () => resolve(false));
  });
}

function listening(port) {
  return new Promise(resolve => {
    const socket = net.connect({ host: '127.0.0.1', port });
    socket.setTimeout(500);
    socket.once('connect', () => { socket.destroy(); resolve(true); });
    socket.once('error', () => resolve(false));
    socket.once('timeout', () => { socket.destroy(); resolve(false); });
  });
}

export async function runServices(services, command = [], options = {}) {
  if (!services.length || services.some(name => !['collab', 'notty-mcp'].includes(name))
    || new Set(services).size !== services.length) throw new Error('Select collab and/or notty-mcp');
  if (command.length) throw new Error('Workload commands must run in the isolated workload container');
  const appRoot = options.appRoot || path.dirname(path.dirname(scriptPath));
  const environment = { ...process.env, ...options.env };
  if (environment.NOTTY_ISOLATED_SERVICE !== 'true' || !environment.NOSH_PAIR_ID) {
    throw new Error('Services require an isolated runtime pair');
  }
  const stateDirectory = serviceStateDirectory(environment, { create: true });
  const workspace = environment.NOTTY_WORKDIR || process.cwd();
  for (const key of ['NOTTY_BASIC_AUTH_PASSWORD', 'NOTTY_BASIC_AUTH_VERIFIER',
    'NOTTY_MCP_SPAWN_OTP', 'NOTTY_COLLAB_CREDENTIAL_FD', 'NOTTY_COLLAB_CREDENTIAL_FILE']) delete environment[key];
  Object.assign(environment, serviceAuthEnvironment(environment), {
    NOTTY_APP_WORKDIR: appRoot, NOTTY_WORKDIR: workspace,
    NOTTY_COLLAB_SOCKET: environment.NOTTY_COLLAB_SOCKET || '/run/notty-collab/mcp.sock',
  });
  for (const service of services) {
    const file = service === 'collab' ? 'collab.cjs' : 'server.js';
    if (!fs.existsSync(path.join(appRoot, file))) {
      throw new Error(`${service} requires a trusted Notty service image (${file} is missing)`);
    }
  }
  const log = options.log || (message => process.stderr.write(`${message}\n`));
  const guard = ['true', '1', 'yes', 'on'].includes(String(environment.NOTTY_GUARD_MTLS).toLowerCase());
  delete environment.NOTTY_GUARD_GATEWAY_TOKEN;
  delete environment.NOTTY_GUARD_GATEWAY_TOKEN_FD;
  let gatewayCredential;
  if (guard && services.includes('notty-mcp')) {
    gatewayCredential = readServiceDocument('gateway-bootstrap.json', environment);
    if (!/^[A-Za-z0-9_-]{43}$/.test(gatewayCredential?.token || '')) {
      throw new Error('Guard service gateway bootstrap is missing or invalid');
    }
    fs.unlinkSync(path.join(stateDirectory, 'gateway-bootstrap.json'));
  }
  const serverEnv = { ...environment, NOTTY_COLLAB_ENABLED: String(services.includes('collab')),
    NOTTY_MODE: 'next', MCP_TRANSPORT: 'sse', NOTTY_BASIC_AUTH_ENABLED: String(!guard),
    NOTTY_OAUTH_ENABLED: String(!guard), NOTTY_NOAUTH: 'false',
    NOTTY_NO_OAUTH: 'false', NOTTY_NO_OTP_AUTH: 'false' };
  const readyDirectory = environment.NOTTY_CLIENT_RUNTIME_DIR || '/run/notty-client';
  const readyPath = path.join(readyDirectory, 'ready.json');
  fs.mkdirSync(readyDirectory, { mode: 0o700, recursive: true });
  const readyStat = fs.lstatSync(readyDirectory);
  if (!readyStat.isDirectory() || readyStat.isSymbolicLink() || readyStat.uid !== process.getuid()
    || (readyStat.mode & 0o022)
    || fs.realpathSync(readyDirectory) !== path.resolve(readyDirectory)) {
    throw new Error('Client runtime directory must not be redirected');
  }
  try { fs.unlinkSync(readyPath); } catch (error) { if (error.code !== 'ENOENT') throw error; }
  const registry = { schemaVersion: 1, pairId: environment.NOSH_PAIR_ID, workspace,
    selectedServices: [...services],
    supervisor: processIdentity(process.pid, path.resolve(process.argv[1])), services: [] };
  writeServiceDocument('runtime.json', registry, environment);
  let capabilityStore;
  let proxyCredential;
  if (services.includes('collab')) {
    const { createCapabilityStore } = await import('../lib/collab/capabilities.cjs');
    capabilityStore = createCapabilityStore({ stateDir: path.join(stateDirectory, 'collab'), workspaceRoot: workspace });
    // A service replacement invalidates old principals before any new listener
    // becomes reachable. Workload clients must be enrolled for this instance.
    for (const principal of capabilityStore.list()) capabilityStore.revoke(principal.id);
    const issued = capabilityStore.issue({ label: 'internal-notty-proxy', role: 'proxy', channels: [] });
    proxyCredential = { token: issued.token, principalId: issued.principal.id,
      url: 'http://127.0.0.1:1337/mcp' };
    const workload = capabilityStore.issue({ label: 'workload', role: 'agent', channels: ['lobby'] });
    const credentialPath = path.join(readyDirectory, 'credential.json');
    const temporary = path.join(readyDirectory, `.credential-${randomUUID()}`);
    fs.writeFileSync(temporary, JSON.stringify({ token: workload.token, principalId: workload.principal.id,
      socketPath: environment.NOTTY_COLLAB_SOCKET, url: 'http://127.0.0.1:1337/mcp' }),
    { flag: 'wx', mode: 0o600 });
    fs.renameSync(temporary, credentialPath);
  }
  const children = new Set();
  let finish;
  let stopping = false;
  let exitCode = 0;
  let killTimer;
  let readinessTimer;
  const done = new Promise(resolve => { finish = resolve; });
  const signalChild = (child, signal) => {
    if (!child.pid) return;
    try { process.kill(-child.pid, signal); }
    catch (error) { if (error.code !== 'ESRCH') throw error; }
  };
  const stop = code => {
    if (stopping) return;
    stopping = true;
    exitCode = code;
    clearTimeout(readinessTimer);
    try { fs.unlinkSync(readyPath); } catch (error) { if (error.code !== 'ENOENT') log(`nosh: ${error.message}`); }
    for (const child of children) signalChild(child, 'SIGTERM');
    killTimer = setTimeout(() => {
      for (const child of children) signalChild(child, 'SIGKILL');
    }, 3000);
    killTimer.unref();
    if (!children.size) finish(exitCode);
  };
  const start = (service, args, env, credential = null) => {
    const gateway = service === 'notty-mcp' ? gatewayCredential : null;
    const childEnv = { ...env, ...(credential ? { NOTTY_COLLAB_CREDENTIAL_FD: '3' } : {}),
      ...(gateway ? { NOTTY_GUARD_GATEWAY_TOKEN_FD: '4' } : {}) };
    const child = spawn(process.execPath, args, {
      cwd: appRoot, env: childEnv, detached: true,
      stdio: gateway ? ['ignore', 'inherit', 'inherit', credential ? 'pipe' : 'ignore', 'pipe']
        : credential ? ['ignore', 'inherit', 'inherit', 'pipe'] : ['ignore', 'inherit', 'inherit'],
    });
    children.add(child);
    child.once('spawn', () => {
      try {
        registry.services.push({ service, ...processIdentity(child.pid, args[0]),
          bindHost: service === 'collab' ? '127.0.0.1' : env.NOTTY_BIND_HOST || '0.0.0.0',
          port: service === 'collab' ? '1337' : env.PORT || '3000' });
        writeServiceDocument('runtime.json', registry, environment);
        if (credential) {
          child.stdio[3].on('error', () => stop(1));
          child.stdio[3].end(JSON.stringify(credential));
        }
        if (gateway) {
          child.stdio[4].on('error', () => stop(1));
          child.stdio[4].end(JSON.stringify(gateway));
        }
      } catch (error) { log(`nosh: ${error.message}`); stop(1); }
    });
    child.once('error', error => { log(`nosh: ${error.message}`); stop(1); });
    child.once('close', code => {
      children.delete(child);
      if (!stopping) stop(code || 1);
      if (!children.size) finish(exitCode);
    });
  };
  const checkReady = async () => {
    if (stopping) return;
    try {
      const initialized = readServiceDocument('auth-initialized.json', environment, { optional: true });
      if (!initialized) {
        readinessTimer = setTimeout(checkReady, 100);
        return;
      }
      if (initialized.schemaVersion !== 1 || !Number.isSafeInteger(initialized.initializedAt)
        || typeof initialized.nottyInitialized !== 'boolean'
        || (services.includes('notty-mcp') && !initialized.nottyInitialized)
        || (!guard && services.includes('notty-mcp') && !readBasicCredential(environment))) {
        throw new Error('Service authentication initialization is incomplete or invalid');
      }
      const broker = environment.NOTTY_WORKLOAD_BROKER_SOCKET && await httpReady({
        socketPath: environment.NOTTY_WORKLOAD_BROKER_SOCKET, path: '/health',
      }, body => body.ready === true && body.protocol === 1);
      const collab = !services.includes('collab') || await httpReady({
        host: '127.0.0.1', port: 1337, path: '/admin/v1/bootstrap',
        headers: { Authorization: `Bearer ${proxyCredential.token}` },
      }, body => body.daemon?.marker === 'notty-collab-daemon');
      const notty = !services.includes('notty-mcp') || await listening(Number(serverEnv.PORT || 3000));
      if (initialized && broker && collab && notty && registry.services.length === services.length && !stopping) {
        const temporary = path.join(readyDirectory, `.ready-${randomUUID()}`);
        fs.writeFileSync(temporary, JSON.stringify({ pairId: environment.NOSH_PAIR_ID, ready: true }),
          { mode: 0o600, flag: 'wx' });
        fs.renameSync(temporary, readyPath);
        return;
      }
    } catch (error) { log(`nosh: readiness failed: ${error.message}`); stop(1); return; }
    readinessTimer = setTimeout(checkReady, 100);
  };
  const onTerm = () => stop(143);
  const onInt = () => stop(130);
  process.on('SIGTERM', onTerm);
  process.on('SIGINT', onInt);
  try {
    if (services.includes('collab')) start('collab', [path.join(appRoot, 'collab.cjs'), 'daemon',
      '--ip', '127.0.0.1', '--port', '1337', '--workdir', workspace], environment);
    if (services.includes('notty-mcp')) start('notty-mcp', [path.join(appRoot, 'server.js')], serverEnv, proxyCredential);
    checkReady();
    return await done;
  } finally {
    clearTimeout(killTimer);
    clearTimeout(readinessTimer);
    if (capabilityStore) {
      for (const principal of capabilityStore.list()) capabilityStore.revoke(principal.id);
      capabilityStore.close();
    }
    process.removeListener('SIGTERM', onTerm);
    process.removeListener('SIGINT', onInt);
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === scriptPath) {
  const [flag, selection, separator, ...command] = process.argv.slice(2);
  try {
    if (flag !== '--services' || separator !== '--') {
      throw new Error('Usage: nosh-services --services collab,notty-mcp --');
    }
    process.exitCode = await runServices(selection.split(','), command);
  } catch (error) {
    console.error(`nosh: ${error.message}`);
    process.exitCode = 1;
  }
}
