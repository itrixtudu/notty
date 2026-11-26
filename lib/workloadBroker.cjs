'use strict';

// This server runs only in the workload container. Its entire authority is the
// workload UID: neither requests nor replies carry service credentials.
const fs = require('node:fs');
const http = require('node:http');
const path = require('node:path');
const crypto = require('node:crypto');
const childProcess = require('node:child_process');
const { sanitizeChildEnvironment } = require('./childEnvironment.cjs');

const MAX_BODY = 1024 * 1024;
const MAX_OUTPUT = 8 * 1024 * 1024;
const MAX_SESSIONS = 128;

function text(value, label) {
  if (typeof value !== 'string' || value.includes('\0')) throw new Error(`invalid ${label}`);
  return value;
}

function execution(input) {
  const command = text(input.command, 'command');
  if (!command || !Array.isArray(input.args) || input.args.length > 1024) throw new Error('invalid command arguments');
  const args = input.args.map(value => text(value, 'argument'));
  const options = input.options || {};
  const overrides = sanitizeChildEnvironment(options.env || {});
  // The service's filesystem and runtime environment are not the workload's.
  for (const key of Object.keys(overrides)) {
    if (['HOME', 'PATH', 'USER', 'LOGNAME', 'SHELL', 'NOTTY_WORKDIR'].includes(key)
      || key.startsWith('XDG_')) delete overrides[key];
  }
  return { command, args, options: {
    cwd: options.cwd ? text(options.cwd, 'cwd') : process.cwd(),
    env: { ...sanitizeChildEnvironment(process.env), ...overrides },
    shell: options.shell === true,
  } };
}

function fileOperation(input) {
  const filename = text(input.path, 'path');
  switch (input.action) {
    case 'stat':
    case 'lstat': {
      const stat = fs[input.action === 'stat' ? 'statSync' : 'lstatSync'](filename);
      return { mode: stat.mode, uid: stat.uid, gid: stat.gid, size: stat.size, nlink: stat.nlink,
        mtimeMs: stat.mtimeMs, directory: stat.isDirectory(), file: stat.isFile(), symlink: stat.isSymbolicLink() };
    }
    case 'access': fs.accessSync(filename, Number(input.mode) || 0); return true;
    case 'realpath': return fs.realpathSync(filename);
    case 'read': {
      if (fs.statSync(filename).size > MAX_OUTPUT) throw new Error('file exceeds broker read limit');
      return fs.readFileSync(filename).toString('base64');
    }
    case 'write':
      fs.writeFileSync(filename, Buffer.from(text(input.data, 'file data'), 'base64'),
        { mode: 0o600, flag: input.exclusive ? 'wx' : 'w' }); return true;
    case 'mkdir': fs.mkdirSync(filename, { recursive: input.recursive === true, mode: 0o700 }); return true;
    case 'chmod':
      if (!Number.isInteger(input.mode) || input.mode < 0 || input.mode > 0o777) throw new Error('invalid file mode');
      fs.chmodSync(filename, input.mode); return true;
    case 'rename': fs.renameSync(filename, text(input.destination, 'destination')); return true;
    case 'unlink': fs.unlinkSync(filename); return true;
    default: throw new Error('unsupported workload file operation');
  }
}

async function createWorkloadBroker({ socketPath, ptyImpl } = {}) {
  if (!path.isAbsolute(socketPath || '')) throw new Error('broker socket must be absolute');
  const parent = path.dirname(socketPath);
  const stat = fs.lstatSync(parent);
  if (!stat.isDirectory() || stat.isSymbolicLink() || stat.uid !== process.getuid()
    || (stat.mode & 0o022)) throw new Error('unsafe broker socket directory');
  if (fs.existsSync(socketPath)) throw new Error('broker socket already exists');
  const sessions = new Map();
  const executions = new Set();
  const terminate = session => {
    if (session.done || session.terminationTimer) return;
    session.abandoned = true;
    session.process.kill('SIGTERM');
    session.terminationTimer = setTimeout(() => {
      if (!session.done) session.process.kill('SIGKILL');
    }, 2000);
    session.terminationTimer.unref();
  };
  const publish = (session, message) => {
    if (session.overflow && message.type !== 'exit') return;
    const line = JSON.stringify(message) + '\n';
    if (session.response) {
      if (!session.response.write(line) && session.response.writableLength > MAX_OUTPUT) {
        session.process.kill('SIGKILL');
        session.response.destroy();
      }
    } else {
      session.bytes += Buffer.byteLength(line);
      if (session.bytes > MAX_OUTPUT) {
        session.process.kill('SIGKILL');
        session.events = [];
        session.bytes = 0;
        session.overflow = true;
      } else session.events.push(line);
    }
  };
  const complete = (session, event) => {
    if (session.done) return;
    session.done = true;
    clearTimeout(session.subscriptionTimer);
    clearTimeout(session.terminationTimer);
    publish(session, event);
    session.response?.end();
    if (session.response || session.abandoned) sessions.delete(session.id);
    else {
      session.expiry = setTimeout(() => sessions.delete(session.id), 30000);
      session.expiry.unref();
    }
  };
  const open = (input, terminal) => {
    if (sessions.size >= MAX_SESSIONS) throw new Error('workload session limit reached');
    const exec = execution(input);
    let processHandle;
    if (terminal) {
      const { cols = 80, rows = 30, name = 'xterm' } = input.options || {};
      if (![cols, rows].every(value => Number.isInteger(value) && value > 0 && value <= 1000)) throw new Error('invalid terminal dimensions');
      processHandle = (ptyImpl || require('node-pty')).spawn(exec.command, exec.args, {
        ...exec.options, cols, rows, name: text(name, 'terminal type'),
      });
    } else {
      processHandle = childProcess.spawn(exec.command, exec.args, { ...exec.options, stdio: 'pipe' });
    }
    const session = { id: crypto.randomUUID(), process: processHandle, terminal, events: [], bytes: 0, done: false };
    sessions.set(session.id, session);
    session.subscriptionTimer = setTimeout(() => terminate(session), 30000);
    session.subscriptionTimer.unref();
    if (terminal) {
      processHandle.onData(data => publish(session, { type: 'data', data }));
      processHandle.onExit(info => complete(session, { type: 'exit', code: info.exitCode, signal: info.signal }));
    } else {
      processHandle.stdout.on('data', data => publish(session, { type: 'stdout', data: data.toString('base64') }));
      processHandle.stderr.on('data', data => publish(session, { type: 'stderr', data: data.toString('base64') }));
      processHandle.stdin.on('error', error => {
        publish(session, { type: 'error', message: error.message, code: error.code });
        terminate(session);
      });
      processHandle.once('error', error => publish(session, { type: 'error', message: error.message, code: error.code }));
      processHandle.once('close', (code, signal) => complete(session, { type: 'exit', code, signal }));
    }
    return { id: session.id, pid: processHandle.pid };
  };
  const dispatch = input => {
    if (!input || typeof input !== 'object' || Array.isArray(input)) throw new Error('invalid broker request');
    switch (input.operation) {
      case 'health': return { ready: true, protocol: 1, uid: process.getuid(), cwd: process.cwd(), home: process.env.HOME,
        runtimeDir: process.env.XDG_RUNTIME_DIR || '/tmp' };
      case 'fs': return fileOperation(input);
      case 'exec': {
        if (executions.size >= MAX_SESSIONS) throw new Error('workload command limit reached');
        const exec = execution(input);
        const timeout = Math.min(60000, Math.max(1, Number(input.options?.timeout) || 10000));
        // Slow probes must not block PTY input and output for other sessions.
        return new Promise(resolve => {
          const child = childProcess.spawn(exec.command, exec.args, { ...exec.options, stdio: 'pipe' });
          executions.add(child);
          const chunks = { stdout: [], stderr: [] };
          let size = 0, error = null;
          const timer = setTimeout(() => {
            error = { code: 'ETIMEDOUT', message: 'workload command timed out' };
            child.kill('SIGKILL');
          }, timeout);
          for (const stream of ['stdout', 'stderr']) child[stream].on('data', data => {
            size += data.length;
            if (size <= MAX_OUTPUT) chunks[stream].push(data);
            else { error = { code: 'ENOBUFS', message: 'workload output exceeds limit' }; child.kill('SIGKILL'); }
          });
          child.once('error', value => { error = { code: value.code, message: value.message }; });
          child.stdin.on('error', () => {});
          child.stdin.end(input.input ? Buffer.from(input.input, 'base64') : undefined);
          child.once('close', (status, signal) => {
            executions.delete(child);
            clearTimeout(timer);
            resolve({ status, signal, pid: child.pid, error,
              stdout: Buffer.concat(chunks.stdout).toString('base64'),
              stderr: Buffer.concat(chunks.stderr).toString('base64') });
          });
        });
      }
      case 'spawn': return open(input, false);
      case 'pty.open': return open(input, true);
      case 'write':
      case 'end':
      case 'resize':
      case 'kill': {
        const session = sessions.get(text(input.id, 'session id'));
        if (!session || session.done) throw new Error('unknown or exited workload session');
        if (input.operation === 'write') {
          const value = text(input.data, 'input');
          if (session.terminal) session.process.write(value);
          else session.process.stdin.write(Buffer.from(value, 'base64'));
        } else if (input.operation === 'end') {
          if (!session.terminal) session.process.stdin.end();
        } else if (input.operation === 'resize') {
          if (!session.terminal || ![input.cols, input.rows].every(value => Number.isInteger(value) && value > 0 && value <= 1000)) throw new Error('invalid terminal resize');
          session.process.resize(input.cols, input.rows);
        } else {
          const signal = input.signal || 'SIGTERM';
          if (!['SIGTERM', 'SIGKILL', 'SIGINT', 'SIGHUP'].includes(signal)) throw new Error('invalid signal');
          session.process.kill(signal);
        }
        return true;
      }
      default: throw new Error('unsupported broker operation');
    }
  };
  const server = http.createServer(async (req, res) => {
    try {
      if (req.method === 'GET' && req.url === '/health') {
        res.setHeader('Content-Type', 'application/json');
        res.end(JSON.stringify(dispatch({ operation: 'health' })));
        return;
      }
      if (req.method === 'GET' && req.url.startsWith('/events/')) {
        const session = sessions.get(req.url.slice('/events/'.length));
        if (!session || session.response) throw new Error('unknown or subscribed workload session');
        clearTimeout(session.expiry);
        clearTimeout(session.subscriptionTimer);
        session.response = res;
        res.setHeader('Content-Type', 'application/x-ndjson');
        res.flushHeaders();
        if (session.overflow) res.write(JSON.stringify({ type: 'error', message: 'workload output limit exceeded' }) + '\n');
        for (const line of session.events) res.write(line);
        session.events = [];
        session.bytes = 0;
        if (session.done) { res.end(); sessions.delete(session.id); }
        res.once('close', () => {
          session.response = null;
          if (!session.done) terminate(session);
          else sessions.delete(session.id);
        });
        return;
      }
      if (req.method !== 'POST' || req.url !== '/rpc') throw new Error('unsupported broker endpoint');
      let body = '';
      for await (const chunk of req) {
        body += chunk;
        if (Buffer.byteLength(body) > MAX_BODY) throw new Error('broker request too large');
      }
      const result = await dispatch(JSON.parse(body));
      res.setHeader('Content-Type', 'application/json');
      res.end(JSON.stringify({ result }));
    } catch (error) {
      if (res.headersSent) { res.destroy(); return; }
      res.writeHead(400, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: { message: error.message, code: error.code } }));
    }
  });
  server.requestTimeout = 65000;
  await new Promise((resolve, reject) => { server.once('error', reject); server.listen(socketPath, resolve); });
  fs.chmodSync(socketPath, 0o600);
  return { server, async close() {
    for (const child of executions) child.kill('SIGKILL');
    for (const session of sessions.values()) {
      clearTimeout(session.expiry);
      clearTimeout(session.subscriptionTimer);
      clearTimeout(session.terminationTimer);
      if (!session.done) session.process.kill('SIGKILL');
      session.response?.destroy();
    }
    sessions.clear();
    server.closeAllConnections();
    await new Promise(resolve => server.close(resolve));
    try { fs.unlinkSync(socketPath); } catch (error) { if (error.code !== 'ENOENT') throw error; }
  } };
}

module.exports = { createWorkloadBroker };
