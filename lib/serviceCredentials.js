import fs from 'node:fs';
import path from 'node:path';
import { randomBytes, randomUUID, scryptSync } from 'node:crypto';

export const BASIC_VERIFIER_PATTERN = /^scrypt-v1:([a-f0-9]{32}):([a-f0-9]{64})$/;

export function serviceStateDirectory(env = process.env, { create = false } = {}) {
  const configured = env.NOTTY_SERVICE_STATE_DIR;
  if (!configured || !path.isAbsolute(configured)) {
    throw new Error('NOTTY_SERVICE_STATE_DIR must be an absolute service-only state directory');
  }
  const directory = path.resolve(configured);
  let cursor = path.parse(directory).root;
  for (const part of directory.slice(cursor.length).split(path.sep).filter(Boolean)) {
    cursor = path.join(cursor, part);
    try {
      if (fs.lstatSync(cursor).isSymbolicLink()) throw new Error('Service state must not contain symlinks');
    } catch (error) {
      if (error.code !== 'ENOENT' || !create) throw error;
      fs.mkdirSync(cursor, { mode: 0o700 });
    }
  }
  const stat = fs.lstatSync(directory);
  if (!stat.isDirectory() || stat.uid !== process.getuid() || (stat.mode & 0o777) !== 0o700) {
    throw new Error('Service state must be a private, service-owned directory (0700)');
  }
  return directory;
}

export function readServiceDocument(name, env = process.env, { optional = false } = {}) {
  const directory = serviceStateDirectory(env);
  const filename = path.join(directory, name);
  let descriptor;
  try {
    descriptor = fs.openSync(filename, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW);
    const stat = fs.fstatSync(descriptor);
    if (!stat.isFile() || stat.uid !== process.getuid() || stat.nlink !== 1 || (stat.mode & 0o777) !== 0o600) {
      throw new Error('Service state files must be private, service-owned regular files (0600)');
    }
    if (stat.size > 1024 * 1024) throw new Error('Service state document is too large');
    return JSON.parse(fs.readFileSync(descriptor, 'utf8'));
  } catch (error) {
    if (optional && error.code === 'ENOENT') return null;
    throw error;
  } finally {
    if (descriptor !== undefined) fs.closeSync(descriptor);
  }
}

export function writeServiceDocument(name, document, env = process.env) {
  const directory = serviceStateDirectory(env, { create: true });
  const filename = path.join(directory, name);
  // Do not replace a redirected or hard-linked destination, including during
  // credential rotation. The temporary file is private from its first write.
  readServiceDocument(name, env, { optional: true });
  const temporary = path.join(directory, `.${name}.${randomUUID()}`);
  let descriptor;
  try {
    descriptor = fs.openSync(temporary, fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_WRONLY, 0o600);
    fs.writeFileSync(descriptor, `${JSON.stringify(document)}\n`);
    fs.fsyncSync(descriptor);
    fs.closeSync(descriptor);
    descriptor = undefined;
    fs.renameSync(temporary, filename);
  } finally {
    if (descriptor !== undefined) fs.closeSync(descriptor);
    try { fs.unlinkSync(temporary); } catch (error) { if (error.code !== 'ENOENT') throw error; }
  }
}

export function readBasicCredential(env = process.env) {
  const record = readServiceDocument('basic.json', env, { optional: true });
  if (!record) return null;
  if (record.schemaVersion !== 1 || typeof record.username !== 'string'
    || !record.username || /[:\x00-\x1f\x7f]/.test(record.username)
    || !BASIC_VERIFIER_PATTERN.test(record.verifier) || !Number.isSafeInteger(record.updatedAt)) {
    throw new Error('Invalid service Basic credential state');
  }
  return { username: record.username, verifier: record.verifier, updatedAt: record.updatedAt };
}

export function rotateBasicCredential(env = process.env) {
  serviceStateDirectory(env, { create: true });
  const previous = readBasicCredential(env);
  const username = previous?.username || 'notty';
  const password = randomBytes(24).toString('base64url');
  const salt = randomBytes(16);
  const digest = scryptSync(password, salt, 32, { N: 16384, r: 8, p: 1 });
  const verifier = `scrypt-v1:${salt.toString('hex')}:${digest.toString('hex')}`;
  const updatedAt = Date.now();
  writeServiceDocument('basic.json', { schemaVersion: 1, username, verifier, updatedAt }, env);
  return { username, password, updatedAt };
}

export function serviceAuthEnvironment(env = process.env, { create = true } = {}) {
  const state = serviceStateDirectory(env, { create });
  return { ...env, NOTTY_AUTH_STATE_DIR: path.join(state, 'auth'),
    NOTTY_MCP_SPAWN_OTP_ENABLED: 'true', NOTTY_MCP_SPAWN_OTP_TTL_SECONDS: '3600' };
}

export function processIdentity(pid, script, procRoot = '/proc') {
  if (!Number.isSafeInteger(pid) || pid < 1) throw new Error('Invalid registered service PID');
  const directory = path.join(procRoot, String(pid));
  const stat = fs.readFileSync(path.join(directory, 'stat'), 'utf8');
  const fields = stat.slice(stat.lastIndexOf(')') + 2).trim().split(/\s+/);
  const argv = fs.readFileSync(path.join(directory, 'cmdline')).toString().split('\0').filter(Boolean);
  const executable = fs.readlinkSync(path.join(directory, 'exe'));
  if (argv[1] !== script || executable !== fs.realpathSync(process.execPath)) {
    throw new Error('Registered service executable does not match');
  }
  return { pid, startTime: fields[19], executable, script };
}

export function readServiceRuntime(env = process.env, options = {}) {
  const runtime = readServiceDocument('runtime.json', env);
  if (runtime.schemaVersion !== 1 || runtime.pairId !== env.NOSH_PAIR_ID
    || !Array.isArray(runtime.services) || !runtime.services.length) {
    throw new Error('Service registry does not match this runtime pair');
  }
  const supervisor = processIdentity(runtime.supervisor.pid, runtime.supervisor.script, options.procRoot);
  if (supervisor.startTime !== runtime.supervisor.startTime) throw new Error('Service supervisor identity is stale');
  const seen = new Set();
  const services = runtime.services.map(record => {
    if (!['notty-mcp', 'collab'].includes(record.service) || seen.has(record.service)) {
      throw new Error('Service registry is ambiguous');
    }
    seen.add(record.service);
    let status = 'running';
    try {
      const current = processIdentity(record.pid, record.script, options.procRoot);
      if (current.startTime !== record.startTime) status = 'stale';
    } catch { status = 'stale'; }
    return { service: record.service, pid: record.pid, startTime: record.startTime,
      status, bindHost: record.bindHost, port: record.port };
  });
  return { schemaVersion: 1, pairId: runtime.pairId, workspace: runtime.workspace, services };
}
