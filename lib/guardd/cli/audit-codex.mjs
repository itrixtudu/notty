#!/usr/bin/env node
import crypto from 'node:crypto';
import fs from 'node:fs';
import fsp from 'node:fs/promises';
import path from 'node:path';
import { TextDecoder } from 'node:util';

import {
  CODEX_AUDIT_MAX_CURSOR_BYTES,
  CODEX_AUDIT_MAX_CURSOR_ENTRIES,
  CODEX_AUDIT_MAX_CURSOR_ENTRY_BYTES,
  scanCodexTranscripts,
  watchCodexTranscripts,
} from '../../codexAuditSource.js';

export {
  CODEX_AUDIT_MAX_CURSOR_BYTES,
  CODEX_AUDIT_MAX_CURSOR_ENTRIES,
  CODEX_AUDIT_MAX_CURSOR_ENTRY_BYTES,
};

export const CODEX_AUDIT_READY_KIND = 'NoshCodexAuditCollectorReady';
const STRICT_UTF8_DECODER = new TextDecoder('utf-8', { fatal: true });

function usage() {
  return [
    'Usage: nosh-audit-codex --codex-home PATH --workspace PATH --cursor PATH [--uid UID] [--follow --parent-pid PID]',
    '',
    'The broker connection is read from NOSH_AUDIT_SOCKET, NOSH_AUDIT_RUN_ID,',
    'NOSH_AUDIT_WORKSPACE_KEY, and NOSH_AUDIT_REQUIRED.',
  ].join('\n');
}

export function parseArgs(argv) {
  const options = { follow: false, intervalMs: 500 };
  for (let index = 0; index < argv.length; index += 1) {
    const argument = argv[index];
    if (argument === '--follow') options.follow = true;
    else if (argument === '--help' || argument === '-h') options.help = true;
    else if (['--codex-home', '--workspace', '--cursor', '--interval-ms', '--uid', '--parent-pid'].includes(argument)) {
      const value = argv[index + 1];
      if (!value || value.startsWith('-')) throw new Error(`${argument} requires a value`);
      index += 1;
      if (argument === '--codex-home') options.codexHome = value;
      else if (argument === '--workspace') options.workspace = value;
      else if (argument === '--cursor') options.cursorPath = value;
      else if (argument === '--uid') options.uid = Number.parseInt(value, 10);
      else if (argument === '--parent-pid') {
        if (!/^[1-9][0-9]*$/.test(value)) throw new Error('--parent-pid must be a positive integer');
        options.parentPid = Number.parseInt(value, 10);
      }
      else options.intervalMs = Number.parseInt(value, 10);
    } else throw new Error(`unknown option: ${argument}`);
  }
  if (!options.help && (!options.codexHome || !options.workspace || !options.cursorPath)) {
    throw new Error('--codex-home, --workspace, and --cursor are required');
  }
  if (!Number.isSafeInteger(options.intervalMs) || options.intervalMs < 100) {
    throw new Error('--interval-ms must be an integer of at least 100');
  }
  if (options.uid !== undefined && (!Number.isSafeInteger(options.uid) || options.uid < 0)) {
    throw new Error('--uid must be a non-negative integer');
  }
  if (
    options.parentPid !== undefined
    && (!Number.isSafeInteger(options.parentPid) || options.parentPid <= 0)
  ) {
    throw new Error('--parent-pid must be a positive integer');
  }
  if (options.follow && options.parentPid === undefined) {
    throw new Error('--follow requires --parent-pid');
  }
  return options;
}

export function parentProcessAlive(parentPid) {
  if (!Number.isSafeInteger(parentPid) || parentPid <= 0) return false;
  if (process.ppid !== parentPid) return false;
  try {
    process.kill(parentPid, 0);
    return true;
  } catch (error) {
    if (error.code === 'ESRCH') return false;
    if (error.code === 'EPERM') return true;
    throw error;
  }
}

async function writeReadiness(stats) {
  const line = `${JSON.stringify({
    schemaVersion: 1,
    kind: CODEX_AUDIT_READY_KIND,
    ready: true,
    cursorDurable: true,
    stats,
  })}\n`;
  await new Promise((resolve, reject) => {
    process.stdout.write(line, (error) => {
      if (error) reject(error);
      else resolve();
    });
  });
}

export async function readCursor(filePath) {
  try {
    const handle = await fsp.open(filePath, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0));
    try {
      const stat = await handle.stat({ bigint: true });
      if (
        !stat.isFile()
        || stat.nlink !== 1n
        || stat.uid !== BigInt(process.getuid())
        || stat.mode & 0o077n
      ) {
        throw new Error('cursor must be a private singly-linked file owned by the collector');
      }
      if (
        stat.size < 0n
        || stat.size > BigInt(CODEX_AUDIT_MAX_CURSOR_BYTES)
      ) {
        throw new Error(`cursor exceeds the ${CODEX_AUDIT_MAX_CURSOR_BYTES} byte limit`);
      }
      const expectedBytes = Number(stat.size);
      const bytes = Buffer.allocUnsafe(expectedBytes + 1);
      let byteOffset = 0;
      while (byteOffset < bytes.length) {
        const { bytesRead } = await handle.read(
          bytes,
          byteOffset,
          bytes.length - byteOffset,
          byteOffset,
        );
        if (bytesRead === 0) break;
        byteOffset += bytesRead;
      }
      if (byteOffset !== expectedBytes) {
        throw new Error('cursor changed while it was being read');
      }
      const finalStat = await handle.stat({ bigint: true });
      if (
        finalStat.size !== stat.size
        || finalStat.dev !== stat.dev
        || finalStat.ino !== stat.ino
        || finalStat.mtimeNs !== stat.mtimeNs
        || finalStat.ctimeNs !== stat.ctimeNs
        || finalStat.nlink !== stat.nlink
        || finalStat.uid !== stat.uid
        || finalStat.mode !== stat.mode
      ) {
        throw new Error('cursor changed while it was being read');
      }
      const value = JSON.parse(STRICT_UTF8_DECODER.decode(bytes.subarray(0, byteOffset)));
      return value && typeof value === 'object' && !Array.isArray(value) ? value : {};
    } finally {
      await handle.close();
    }
  } catch (error) {
    if (error.code === 'ENOENT') return {};
    throw error;
  }
}

function cursorDocumentLimit(value) {
  const selected = value ?? CODEX_AUDIT_MAX_CURSOR_BYTES;
  if (
    !Number.isSafeInteger(selected)
    || selected < 3
    || selected > CODEX_AUDIT_MAX_CURSOR_BYTES
  ) {
    throw new TypeError(
      `cursor byte limit must be an integer from 3 through ${CODEX_AUDIT_MAX_CURSOR_BYTES}`,
    );
  }
  return selected;
}

function serializeCursorDocument(cursors, maximumBytes) {
  if (!cursors || typeof cursors !== 'object' || Array.isArray(cursors)) {
    throw new TypeError('cursor state must be an object');
  }
  const entries = Object.entries(cursors);
  if (entries.length > CODEX_AUDIT_MAX_CURSOR_ENTRIES) {
    throw new Error(`cursor exceeds the ${CODEX_AUDIT_MAX_CURSOR_ENTRIES} entry limit`);
  }
  const parts = [Buffer.from('{')];
  let byteLength = 1;
  for (let index = 0; index < entries.length; index += 1) {
    const [identity, cursor] = entries[index];
    const encodedKey = JSON.stringify(identity);
    const encodedValue = JSON.stringify(cursor);
    if (typeof encodedValue !== 'string') {
      throw new TypeError(`cursor entry ${identity} is not JSON serializable`);
    }
    const entry = Buffer.from(`${encodedKey}:${encodedValue}`, 'utf8');
    if (entry.length > CODEX_AUDIT_MAX_CURSOR_ENTRY_BYTES) {
      throw new Error(
        `cursor entry ${identity} exceeds the ${CODEX_AUDIT_MAX_CURSOR_ENTRY_BYTES} byte limit`,
      );
    }
    const separatorBytes = index === 0 ? 0 : 1;
    if (byteLength + separatorBytes + entry.length + 2 > maximumBytes) {
      throw new Error(`cursor exceeds the ${maximumBytes} byte limit`);
    }
    if (separatorBytes) parts.push(Buffer.from(','));
    parts.push(entry);
    byteLength += separatorBytes + entry.length;
  }
  parts.push(Buffer.from('}\n'));
  return Buffer.concat(parts, byteLength + 2);
}

export async function writeCursor(filePath, cursors, options = {}) {
  const maximumBytes = cursorDocumentLimit(options.maxBytes);
  const encoded = serializeCursorDocument(cursors, maximumBytes);
  const directory = path.dirname(path.resolve(filePath));
  await fsp.mkdir(directory, { recursive: true, mode: 0o700 });
  const directoryStat = await fsp.stat(directory);
  if (!directoryStat.isDirectory() || directoryStat.uid !== process.getuid() || directoryStat.mode & 0o077) {
    throw new Error('cursor directory must be private and owned by the collector');
  }
  const temporary = path.join(
    directory,
    `.cursor-${process.pid}-${Date.now()}-${crypto.randomBytes(8).toString('hex')}`,
  );
  let handle;
  let renamed = false;
  try {
    handle = await fsp.open(
      temporary,
      fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | (fs.constants.O_NOFOLLOW || 0),
      0o600,
    );
    await handle.writeFile(encoded);
    await handle.sync();
    await handle.close();
    handle = null;
    await fsp.rename(temporary, filePath);
    renamed = true;
    const directoryHandle = await fsp.open(
      directory,
      fs.constants.O_RDONLY | (fs.constants.O_DIRECTORY || 0),
    );
    try { await directoryHandle.sync(); } finally { await directoryHandle.close(); }
  } catch (error) {
    await handle?.close().catch(() => {});
    if (!renamed) {
      await fsp.unlink(temporary).catch((unlinkError) => {
        if (unlinkError.code !== 'ENOENT') throw unlinkError;
      });
    }
    throw error;
  }
}

export async function main() {
  const options = parseArgs(process.argv.slice(2));
  if (options.help) {
    process.stdout.write(`${usage()}\n`);
    return;
  }
  let cursors = await readCursor(options.cursorPath);
  if (!options.follow) {
    const result = await scanCodexTranscripts({ ...options, cursors });
    await writeCursor(options.cursorPath, result.cursors);
    process.stdout.write(`${JSON.stringify(result.stats)}\n`);
    return;
  }
  const controller = new AbortController();
  for (const name of ['SIGINT', 'SIGTERM']) process.once(name, () => controller.abort());
  if (!parentProcessAlive(options.parentPid)) {
    throw new Error('--parent-pid does not identify the collector parent');
  }
  const parentTimer = setInterval(() => {
    if (!parentProcessAlive(options.parentPid)) controller.abort();
  }, Math.min(options.intervalMs, 500));
  try {
    const initial = await scanCodexTranscripts({ ...options, cursors });
    cursors = initial.cursors;
    if (controller.signal.aborted || !parentProcessAlive(options.parentPid)) {
      throw new Error('collector parent exited during initial scan');
    }
    await writeCursor(options.cursorPath, cursors);
    if (controller.signal.aborted || !parentProcessAlive(options.parentPid)) {
      throw new Error('collector parent exited before readiness');
    }
    await writeReadiness(initial.stats);
    await watchCodexTranscripts({
      ...options,
      cursors,
      signal: controller.signal,
      saveCursors: async (value) => {
        cursors = value;
        await writeCursor(options.cursorPath, value);
      },
    });
  } finally {
    clearInterval(parentTimer);
  }
}

