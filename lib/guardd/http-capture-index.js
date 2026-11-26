import fs from 'node:fs/promises';
import { constants } from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { resolveInvokingUser } from './net-profile-mirror.js';

function captureId(value) {
  if (typeof value !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/.test(value)) {
    throw new TypeError('capture run ID is invalid');
  }
  return value;
}

async function indexDirectory(home, create = false) {
  const root = await fs.realpath(home);
  let current = root;
  for (const name of ['.nosh', 'http-captures']) {
    current = path.join(current, name);
    if (create) await fs.mkdir(current, { mode: 0o700 }).catch((error) => {
      if (error.code !== 'EEXIST') throw error;
    });
    const stat = await fs.lstat(current);
    if (!stat.isDirectory() || stat.isSymbolicLink()
        || (stat.mode & (name === 'http-captures' ? 0o077 : 0o022)) !== 0) {
      throw new Error('capture index must be a private directory without symlinks');
    }
    if (create && stat.uid !== process.getuid()) throw new Error('capture index owner mismatch');
  }
  return current;
}

async function writeIndex(capture, home) {
  const id = captureId(capture.runId);
  if (!['build', 'dev', 'run'].includes(capture.phase)
      || !path.isAbsolute(capture.flowPath || '')
      || !path.isAbsolute(capture.metadataPath || '')) {
    throw new TypeError('capture descriptor is invalid');
  }
  const directory = await indexDirectory(home, true);
  const handle = await fs.open(path.join(directory, `${id}.json`),
    constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600);
  try {
    await handle.writeFile(`${JSON.stringify({ schemaVersion: 1, ...capture })}\n`);
  } finally { await handle.close(); }
  return capture;
}

// A root lifecycle process writes the index only after dropping to the owner.
// The index contains paths and status, never headers, payloads, or CA material.
export async function registerHttpCapture(capture, options = {}) {
  const user = options.user || resolveInvokingUser();
  if (user.uid === process.getuid()) return writeIndex(capture, options.home || user.home);
  const result = (options.spawnSyncImpl || spawnSync)(process.execPath,
    [fileURLToPath(import.meta.url), '--register'], {
      uid: user.uid, gid: user.gid, encoding: 'utf8', timeout: 10000,
      input: JSON.stringify({ capture, home: user.home }),
      env: { PATH: process.env.PATH || '/usr/bin:/bin' },
      stdio: ['pipe', 'pipe', 'pipe'],
    });
  if (result.status !== 0) throw new Error(`capture index could not be saved: ${result.stderr || result.error || result.status}`);
  return capture;
}

export async function readHttpCapture(id, options = {}) {
  const user = options.user || resolveInvokingUser();
  const directory = await indexDirectory(options.home || user.home);
  const handle = await fs.open(path.join(directory, `${captureId(id)}.json`),
    constants.O_RDONLY | constants.O_NOFOLLOW);
  try {
    const stat = await handle.stat();
    if (!stat.isFile() || stat.nlink !== 1 || stat.uid !== user.uid
        || (stat.mode & 0o077) !== 0 || stat.size > 65536) throw new Error('capture index record is unsafe');
    const value = JSON.parse(await handle.readFile('utf8'));
    if (value.schemaVersion !== 1 || value.runId !== id
        || !['build', 'dev', 'run'].includes(value.phase)
        || !path.isAbsolute(value.flowPath || '')
        || !/\/http-capture\/(?:cold\/|warm\/)?flows\.mitm$/.test(value.flowPath)) {
      throw new Error('capture index identity is invalid');
    }
    return value;
  } finally { await handle.close(); }
}

export async function authorizeRuntimeCapture(capture, options = {}) {
  const user = options.user || resolveInvokingUser();
  const root = path.dirname(capture.flowPath);
  if (path.basename(root) !== 'http-capture'
      || path.basename(path.dirname(root)) !== captureId(capture.runId)
      || path.basename(path.dirname(path.dirname(root))) !== 'evidence'
      || await fs.realpath(root) !== root
      || capture.metadataPath !== path.join(root, 'debug.ndjson')) {
    throw new Error('runtime capture path does not bind its evidence run');
  }
  const handle = await fs.open(path.join(root, 'capture-owner.json'), constants.O_RDONLY | constants.O_NOFOLLOW);
  try {
    const stat = await handle.stat();
    if (!stat.isFile() || stat.nlink !== 1 || stat.uid !== 0
        || (stat.mode & 0o777) !== 0o600 || stat.size > 65536) {
      throw new Error('runtime capture owner receipt is not a private daemon artifact');
    }
    const owner = JSON.parse(await handle.readFile('utf8'));
    if (owner.schemaVersion !== 1 || owner.runId !== capture.runId
        || owner.phase !== capture.phase || owner.ownerUid !== user.uid
        || owner.flowPath !== capture.flowPath
        || owner.metadataPath !== capture.metadataPath) {
      throw new Error('runtime capture does not belong to the invoking user');
    }
  } finally { await handle.close(); }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)
    && process.argv[2] === '--register') {
  try {
    let input = '';
    for await (const chunk of process.stdin) {
      input += chunk;
      if (input.length > 65536) throw new Error('capture index input exceeds limit');
    }
    const { capture, home } = JSON.parse(input);
    if (path.resolve(home) !== path.resolve(os.userInfo().homedir)) throw new Error('capture index home mismatch');
    await writeIndex(capture, home);
  } catch (error) { process.stderr.write(`${error.message}\n`); process.exitCode = 1; }
}
