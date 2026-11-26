#!/usr/bin/env node
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';

import { AuditLedger } from '../audit-ledger.js';
import { listenAuditServer } from '../audit-server.js';

const PRODUCER_TOKEN_PATTERN = /^[A-Za-z0-9_-]{43}$/;

function usage() {
  return [
    'Usage: nosh-audit-broker --state-dir PATH --socket PATH --run-id ID --workspace PATH --parent-pid PID',
    '',
    'Runs a project-bound audit-only Unix socket. The ledger and signing key stay',
    'in the host filesystem; socket reads and writes are bound to this one run.',
  ].join('\n');
}

function parseArgs(argv) {
  const options = {};
  for (let index = 0; index < argv.length; index += 1) {
    const argument = argv[index];
    if (argument === '--help' || argument === '-h') {
      options.help = true;
      continue;
    }
    if (!['--state-dir', '--socket', '--run-id', '--workspace', '--parent-pid'].includes(argument)) {
      throw new TypeError(`unknown option: ${argument}`);
    }
    const value = argv[index + 1];
    if (!value || value.startsWith('-')) throw new TypeError(`${argument} requires a value`);
    if (argument === '--parent-pid') {
      if (!/^[1-9][0-9]*$/.test(value)) throw new TypeError('--parent-pid must be a positive integer');
      options.parentPid = Number(value);
    } else {
      options[argument.slice(2).replace(/-([a-z])/g, (_, letter) => letter.toUpperCase())] = value;
    }
    index += 1;
  }
  if (!options.help) {
    for (const name of ['stateDir', 'socket', 'runId', 'workspace', 'parentPid']) {
      if (!options[name]) throw new TypeError(`--${name.replace(/[A-Z]/g, (letter) => `-${letter.toLowerCase()}`)} is required`);
    }
  }
  return options;
}

function parentProcessAlive(parentPid) {
  if (!Number.isSafeInteger(parentPid) || parentPid < 1 || process.ppid !== parentPid) return false;
  try {
    process.kill(parentPid, 0);
    return true;
  } catch (error) {
    return error?.code === 'EPERM';
  }
}

function hostProducerToken(environment = process.env) {
  const token = String(environment.NOSH_AUDIT_PRODUCER_TOKEN || '');
  if (!PRODUCER_TOKEN_PATTERN.test(token)) {
    throw new Error('NOSH_AUDIT_PRODUCER_TOKEN must contain a 256-bit base64url secret');
  }
  return token;
}

async function trustedDirectory(directory) {
  const selected = path.resolve(directory);
  await fs.mkdir(selected, { recursive: true, mode: 0o700 });
  if (await fs.realpath(selected) !== selected) {
    throw new Error(`audit state directory must be canonical: ${selected}`);
  }
  const stat = await fs.lstat(selected);
  const uid = typeof process.getuid === 'function' ? process.getuid() : stat.uid;
  if (
    !stat.isDirectory()
    || stat.isSymbolicLink()
    || stat.uid !== uid
    || (stat.mode & 0o077) !== 0
  ) {
    throw new Error(`audit state directory must be caller-owned and private: ${selected}`);
  }
  return selected;
}

async function workspaceBinding(workspace, runId) {
  const workdir = await fs.realpath(path.resolve(workspace));
  const stat = await fs.stat(workdir, { bigint: true });
  if (!stat.isDirectory()) throw new Error(`audit workspace is not a directory: ${workdir}`);
  return {
    runId,
    createdAt: new Date().toISOString(),
    workdir,
    workspaceKey: crypto.createHash('sha256').update(workdir).digest('hex'),
    workspaceIdentity: {
      dev: String(stat.dev),
      ino: String(stat.ino),
    },
    agentId: 'qemu-host',
  };
}

export async function main() {
  const options = parseArgs(process.argv.slice(2));
  if (options.help) {
    process.stdout.write(`${usage()}\n`);
    return;
  }
  if (!parentProcessAlive(options.parentPid)) {
    throw new Error('--parent-pid does not identify the broker parent');
  }
  if (!/^[A-Za-z0-9_.-]{1,255}$/.test(options.runId) || ['.', '..'].includes(options.runId)) {
    throw new Error('--run-id is invalid');
  }

  const producerToken = hostProducerToken();
  const stateDir = await trustedDirectory(options.stateDir);
  const run = await workspaceBinding(options.workspace, options.runId);
  const auditLedger = new AuditLedger({
    stateDir,
    runResolver: async (runId) => (runId === run.runId ? run : null),
  });
  await auditLedger.initialize();
  await auditLedger.append({
    runId: run.runId,
    workspaceKey: run.workspaceKey,
    source: 'qemu.supervisor',
    eventType: 'audit.broker.started',
    payloadState: 'captured',
    payload: {
      transport: 'ssh-streamlocal-v1',
      ledgerLocation: 'host-only',
      sourceTrust: 'host-witnessed',
    },
  });

  const listener = await listenAuditServer({
    auditLedger,
    runId: run.runId,
    workspaceKey: run.workspaceKey,
    socketPath: path.resolve(options.socket),
    socketUid: typeof process.getuid === 'function' ? process.getuid() : undefined,
    socketGid: typeof process.getgid === 'function' ? process.getgid() : undefined,
    socketMode: 0o600,
    hostProducerToken: producerToken,
  });

  process.stdout.write(`${JSON.stringify({
    ready: true,
    runId: run.runId,
    workspaceKey: run.workspaceKey,
    socket: listener.socketPath,
  })}\n`);

  let stopping = false;
  let parentTimer;
  const stop = async (reason) => {
    if (stopping) return;
    stopping = true;
    if (parentTimer) clearInterval(parentTimer);
    try {
      await auditLedger.append({
        runId: run.runId,
        workspaceKey: run.workspaceKey,
        source: 'qemu.supervisor',
        eventType: 'audit.broker.stopping',
        payloadState: 'captured',
        payload: { reason, sourceTrust: 'host-witnessed' },
      });
    } catch (error) {
      process.stderr.write(`nosh-audit-broker: unable to record shutdown: ${error.message}\n`);
      process.exitCode = 1;
    }
    const closed = new Promise((resolve) => listener.server.close(resolve));
    listener.server.closeAllConnections?.();
    await closed;
  };

  listener.server.on('error', (error) => {
    process.stderr.write(`nosh-audit-broker: listener failed: ${error.message}\n`);
    process.exitCode = 1;
    stop('listener-error').catch(() => {});
  });
  for (const signal of ['SIGINT', 'SIGTERM', 'SIGHUP']) {
    process.once(signal, () => {
      stop(signal.toLowerCase()).catch((error) => {
        process.stderr.write(`nosh-audit-broker: shutdown failed: ${error.message}\n`);
        process.exitCode = 1;
      });
    });
  }
  parentTimer = setInterval(() => {
    if (!parentProcessAlive(options.parentPid)) {
      stop('parent-exit').catch((error) => {
        process.stderr.write(`nosh-audit-broker: parent shutdown failed: ${error.message}\n`);
        process.exitCode = 1;
      });
    }
  }, 500);
  parentTimer.unref();
  await new Promise((resolve) => listener.server.once('close', resolve));
}

