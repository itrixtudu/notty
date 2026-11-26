'use strict';

const http = require('node:http');
const path = require('node:path');
const fs = require('node:fs');
const childProcess = require('node:child_process');
const { EventEmitter } = require('node:events');
const { PassThrough, Writable } = require('node:stream');
const { sanitizeChildEnvironment } = require('./childEnvironment.cjs');

function enabled() { return Boolean(process.env.NOTTY_WORKLOAD_BROKER_SOCKET); }
function required() { return process.env.NOTTY_ISOLATED_SERVICE === 'true'; }
function socketPath() {
  const value = process.env.NOTTY_WORKLOAD_BROKER_SOCKET;
  if (!value || !path.isAbsolute(value)) throw new Error('isolated service requires a workload broker socket');
  return value;
}
function request(operation, input = {}) {
  const body = JSON.stringify({ ...input, operation });
  return new Promise((resolve, reject) => {
    const req = http.request({ socketPath: socketPath(), path: '/rpc', method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body) } }, res => {
      let response = '';
      res.setEncoding('utf8');
      res.on('data', chunk => {
        response += chunk;
        if (response.length > 24 * 1024 * 1024) req.destroy(new Error('broker response exceeds limit'));
      });
      res.once('error', reject);
      res.once('end', () => {
        try {
          const result = JSON.parse(response);
          if (result.error || res.statusCode !== 200) {
            reject(Object.assign(new Error(result.error?.message || 'workload broker rejected request'), { code: result.error?.code }));
          } else resolve(result.result);
        } catch (error) { reject(error); }
      });
    });
    req.setTimeout(65000, () => req.destroy(new Error('workload broker timeout')));
    req.once('error', reject);
    req.end(body);
  });
}
function requestSync(operation, input = {}) {
  const result = childProcess.spawnSync(process.execPath, [__filename, '--request'], {
    input: JSON.stringify({ operation, input }), encoding: 'utf8', timeout: 70000,
    maxBuffer: 24 * 1024 * 1024,
    env: { PATH: process.env.PATH, NOTTY_WORKLOAD_BROKER_SOCKET: socketPath() },
  });
  if (result.error) throw result.error;
  let response;
  try { response = JSON.parse(result.stdout); }
  catch { throw new Error('workload broker returned an invalid response'); }
  if (response.error) throw Object.assign(new Error(response.error.message), { code: response.error.code });
  if (result.status !== 0) throw new Error('workload broker request failed');
  return response.result;
}
function commandInput(command, args, options = {}) {
  return { command, args: args || [], options: {
    cwd: options.cwd, env: sanitizeChildEnvironment(options.env || {}), timeout: options.timeout,
    shell: options.shell === true,
    cols: options.cols, rows: options.rows, name: options.name,
  }, input: options.input === undefined ? undefined : Buffer.from(options.input).toString('base64') };
}
function spawnSync(command, args, options = {}) {
  if (!enabled() && !required()) return childProcess.spawnSync(command, args,
    { ...options, env: sanitizeChildEnvironment(options.env || process.env) });
  try {
    const result = requestSync('exec', commandInput(command, args, options));
    for (const key of ['stdout', 'stderr']) {
      const value = Buffer.from(result[key] || '', 'base64');
      result[key] = options.encoding && options.encoding !== 'buffer' ? value.toString(options.encoding) : value;
    }
    if (result.error) result.error = Object.assign(new Error(result.error.message), { code: result.error.code });
    return result;
  } catch (error) { return { status: null, signal: null, error, stdout: '', stderr: '' }; }
}
function execFileSync(command, args, options = {}) {
  const result = spawnSync(command, args, options);
  if (result.error) throw result.error;
  if (result.status !== 0) throw Object.assign(new Error(`workload command failed: ${command}`), result);
  return result.stdout;
}
function subscribe(id, callback, onError) {
  let ended = false;
  let req;
  const fail = error => {
    if (!ended) { ended = true; req?.destroy(); onError(error); }
  };
  req = http.get({ socketPath: socketPath(), path: `/events/${encodeURIComponent(id)}` }, res => {
    if (res.statusCode !== 200) { res.resume(); fail(new Error('unable to subscribe to workload process')); return; }
    let pending = '';
    res.setEncoding('utf8');
    res.on('data', data => {
      pending += data;
      if (pending.length > 12 * 1024 * 1024) { req.destroy(new Error('workload event exceeds limit')); return; }
      let newline;
      while ((newline = pending.indexOf('\n')) >= 0) {
        const line = pending.slice(0, newline);
        pending = pending.slice(newline + 1);
        try {
          const event = JSON.parse(line);
          if (event.type === 'exit') ended = true;
          callback(event);
        } catch (error) { fail(error); }
      }
    });
    res.once('error', fail);
    res.once('end', () => fail(new Error('workload process event stream ended before exit')));
  });
  req.once('error', fail);
  return req;
}
function spawn(command, args, options = {}) {
  if (!enabled() && !required()) return childProcess.spawn(command, args,
    { ...options, env: sanitizeChildEnvironment(options.env || process.env) });
  const child = new EventEmitter();
  child.stdout = new PassThrough();
  child.stderr = new PassThrough();
  child.pid = undefined;
  child.exitCode = null;
  child.killed = false;
  let ended = false;
  let subscription;
  const finish = (code, signal) => {
    if (ended) return;
    ended = true;
    child.exitCode = code;
    subscription?.destroy();
    child.stdout.end(); child.stderr.end();
    child.emit('exit', code, signal);
    child.emit('close', code, signal);
  };
  const fail = error => {
    if (ended) return;
    child.emit('error', error);
    finish(null, null);
  };
  const opened = request('spawn', commandInput(command, args, options));
  child.stdin = new Writable({
    write(data, encoding, callback) {
      opened.then(info => request('write', { id: info.id, data: data.toString('base64') })).then(() => callback(), callback);
    },
    final(callback) { opened.then(info => request('end', { id: info.id })).then(() => callback(), callback); },
  });
  child.kill = (signal = 'SIGTERM') => {
    child.killed = true;
    opened.then(info => request('kill', { id: info.id, signal })).catch(error => {
      if (!ended) child.emit('error', error);
    });
    return true;
  };
  opened.then(info => {
    child.pid = info.pid;
    child.emit('spawn');
    subscription = subscribe(info.id, event => {
      if (event.type === 'stdout' || event.type === 'stderr') {
        if (ended) return;
        child[event.type].write(Buffer.from(event.data, 'base64'));
        const buffered = child.stdout.readableLength + child.stdout.writableLength
          + child.stderr.readableLength + child.stderr.writableLength;
        if (buffered > 8 * 1024 * 1024) {
          void request('kill', { id: info.id, signal: 'SIGKILL' }).catch(() => {});
          fail(Object.assign(new Error('workload process output was not consumed before its buffer limit'), { code: 'ENOBUFS' }));
        }
      }
      else if (event.type === 'error') child.emit('error', Object.assign(new Error(event.message), { code: event.code }));
      else if (event.type === 'exit') {
        finish(event.code, event.signal);
      }
    }, fail);
  }).catch(fail);
  return child;
}
function spawnPty(command, args, options) {
  const info = requestSync('pty.open', commandInput(command, args, options));
  const events = new EventEmitter();
  let ended = false;
  let pending = Promise.resolve();
  // PTY writes are buffered just like node-pty writes. Keep them in order without
  // starting a synchronous helper process for every terminal keystroke.
  const enqueue = (operation, input) => {
    pending = pending.then(() => ended ? undefined : request(operation, { id: info.id, ...input }))
      .catch(() => finish(1, 0));
  };
  const proc = { pid: info.pid, killed: false,
    onData(callback) { events.on('data', callback); return { dispose() { events.off('data', callback); } }; },
    onExit(callback) { events.on('exit', callback); return { dispose() { events.off('exit', callback); } }; },
    write(data) { enqueue('write', { data }); },
    resize(cols, rows) { enqueue('resize', { cols, rows }); },
    kill(signal = 'SIGHUP') {
      if (!ended) enqueue('kill', { signal });
      proc.killed = true;
    },
  };
  const finish = (code, signal) => {
    if (ended) return;
    ended = true;
    proc.killed = true;
    events.emit('exit', { exitCode: code, signal });
  };
  subscribe(info.id, event => {
    if (event.type === 'data') events.emit('data', event.data);
    else if (event.type === 'exit') finish(event.code, event.signal);
    else if (event.type === 'error') finish(1, 0);
  }, () => finish(1, 0));
  return proc;
}

// Used for workload paths only. Service-owned registries continue using node:fs.
const workloadFs = {
  constants: fs.constants,
  statSync(filename) {
    if (!enabled() && !required()) return fs.statSync(filename);
    const stat = requestSync('fs', { action: 'stat', path: filename });
    return { ...stat, isDirectory: () => stat.directory, isFile: () => stat.file, isSymbolicLink: () => stat.symlink };
  },
  existsSync(filename) { try { workloadFs.statSync(filename); return true; } catch { return false; } },
  accessSync(filename, mode) {
    if (!enabled() && !required()) return fs.accessSync(filename, mode);
    return requestSync('fs', { action: 'access', path: filename, mode });
  },
  realpathSync(filename) {
    if (!enabled() && !required()) return fs.realpathSync(filename);
    return requestSync('fs', { action: 'realpath', path: filename });
  },
  readFileSync(filename, encoding) {
    if (!enabled() && !required()) return fs.readFileSync(filename, encoding);
    const data = Buffer.from(requestSync('fs', { action: 'read', path: filename }), 'base64');
    return encoding ? data.toString(typeof encoding === 'string' ? encoding : encoding.encoding) : data;
  },
  lstatSync(filename) {
    if (!enabled() && !required()) return fs.lstatSync(filename);
    const stat = requestSync('fs', { action: 'lstat', path: filename });
    return { ...stat, isDirectory: () => stat.directory, isFile: () => stat.file, isSymbolicLink: () => stat.symlink };
  },
  mkdirSync(filename, options = {}) {
    if (!enabled() && !required()) return fs.mkdirSync(filename, options);
    return requestSync('fs', { action: 'mkdir', path: filename, recursive: options.recursive });
  },
  chmodSync(filename, mode) {
    if (!enabled() && !required()) return fs.chmodSync(filename, mode);
    return requestSync('fs', { action: 'chmod', path: filename, mode });
  },
  renameSync(filename, destination) {
    if (!enabled() && !required()) return fs.renameSync(filename, destination);
    return requestSync('fs', { action: 'rename', path: filename, destination });
  },
  writeFileSync(filename, value, options) {
    if (!enabled() && !required()) return fs.writeFileSync(filename, value, options);
    return requestSync('fs', { action: 'write', path: filename, data: Buffer.from(value).toString('base64'), exclusive: options?.flag === 'wx' });
  },
  unlinkSync(filename) {
    if (!enabled() && !required()) return fs.unlinkSync(filename);
    return requestSync('fs', { action: 'unlink', path: filename });
  },
};
workloadFs.realpathSync.native = workloadFs.realpathSync;

module.exports = { enabled, required, request, requestSync, spawnSync, execFileSync, spawn, spawnPty, workloadFs };

if (require.main === module && process.argv[2] === '--request') {
  let input = '';
  process.stdin.setEncoding('utf8');
  process.stdin.on('data', chunk => { input += chunk; });
  process.stdin.on('end', async () => {
    try {
      const data = JSON.parse(input);
      process.stdout.write(JSON.stringify({ result: await request(data.operation, data.input) }));
    } catch (error) {
      process.stdout.write(JSON.stringify({ error: { message: error.message, code: error.code } }));
      process.exitCode = 1;
    }
  });
}
