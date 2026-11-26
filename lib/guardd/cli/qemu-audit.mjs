#!/usr/bin/env node
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';

import { AuditLedger } from '../audit-ledger.js';
import { GuardClient } from '../client.js';
import { commandAudit } from './guard.mjs';

function parseInvocation(argv) {
  const separator = argv.indexOf('--');
  if (separator < 0) throw new TypeError('internal QEMU audit invocation is missing --');
  const owned = argv.slice(0, separator);
  const auditArgs = argv.slice(separator + 1);
  const options = {};
  for (let index = 0; index < owned.length; index += 2) {
    const name = owned[index];
    const value = owned[index + 1];
    if (!['--state-dir', '--workspace', '--run-id', '--workspace-key', '--socket'].includes(name)) {
      throw new TypeError(`unknown internal option: ${name || '(empty)'}`);
    }
    if (!value) throw new TypeError(`${name} requires a value`);
    options[name.slice(2).replace(/-([a-z])/g, (_, letter) => letter.toUpperCase())] = value;
  }
  for (const name of ['stateDir', 'workspace', 'runId', 'workspaceKey']) {
    if (!options[name]) throw new TypeError(`internal ${name} is required`);
  }
  if (!/^[A-Za-z0-9_.-]{1,255}$/.test(options.runId) || ['.', '..'].includes(options.runId)) {
    throw new TypeError('internal runId is invalid');
  }
  if (!auditArgs.length) throw new TypeError('audit command is required');
  if (auditArgs.some((entry) => entry === '--socket' || entry.startsWith('--socket='))) {
    throw new TypeError('QEMU audit socket selection is managed by the session supervisor');
  }
  return { options, auditArgs };
}

async function workspaceRun(options) {
  const workdir = await fs.realpath(path.resolve(options.workspace));
  const stat = await fs.stat(workdir, { bigint: true });
  if (!stat.isDirectory()) throw new Error('QEMU audit workspace is not a directory');
  const workspaceKey = crypto.createHash('sha256').update(workdir).digest('hex');
  if (workspaceKey !== options.workspaceKey) {
    throw new Error('QEMU audit registry belongs to another workspace');
  }
  return {
    runId: options.runId,
    createdAt: new Date().toISOString(),
    workdir,
    workspaceKey,
    workspaceIdentity: { dev: String(stat.dev), ino: String(stat.ino) },
    agentId: 'qemu-host',
  };
}

async function trustedStateDirectory(directory) {
  const selected = path.resolve(directory);
  const stat = await fs.lstat(selected);
  const uid = typeof process.getuid === 'function' ? process.getuid() : stat.uid;
  if (
    await fs.realpath(selected) !== selected
    || !stat.isDirectory()
    || stat.isSymbolicLink()
    || stat.uid !== uid
    || (stat.mode & 0o077) !== 0
  ) {
    throw new Error('QEMU audit state directory is not private or caller-owned');
  }
  for (const key of ['audit-signing-private.pem', 'audit-signing-public.pem']) {
    const keyStat = await fs.lstat(path.join(selected, 'audit', key));
    if (!keyStat.isFile() || keyStat.isSymbolicLink() || keyStat.uid !== uid
        || keyStat.nlink !== 1 || (keyStat.mode & 0o7777) !== 0o600) {
      throw new Error('QEMU audit signing material is missing or unsafe');
    }
  }
  return selected;
}

async function trustedSocket(socketPath) {
  const selected = path.resolve(socketPath);
  const stat = await fs.lstat(selected);
  const uid = typeof process.getuid === 'function' ? process.getuid() : stat.uid;
  if (
    await fs.realpath(selected) !== selected
    || !stat.isSocket()
    || stat.isSymbolicLink()
    || stat.uid !== uid
    || (stat.mode & 0o7777) !== 0o600
  ) {
    throw new Error('QEMU audit socket is not a private caller-owned capability');
  }
  return selected;
}

async function offlineClient(options, run) {
  const stateDir = await trustedStateDirectory(options.stateDir);
  const ledger = new AuditLedger({
    stateDir,
    runResolver: async (runId) => (runId === run.runId ? run : null),
  });
  await ledger.initialize();
  // readIndex prevents ensureRun from creating evidence for an invented run;
  // ensureRun then checks the retained binding against the current dev/inode.
  await ledger.readIndex(run.runId);
  await ledger.ensureRun(run);
  const verification = await ledger.verify(run.runId);
  if (verification.workspaceKey !== run.workspaceKey) {
    throw new Error('QEMU audit run belongs to another workspace');
  }
  const boundRun = (runId) => {
    if (runId !== run.runId) {
      throw new Error('QEMU audit access is bound to one selected project run');
    }
    return runId;
  };
  return {
    auditStatus: (runId) => ledger.status(boundRun(runId)),
    auditSessions: (runId) => ledger.sessions(boundRun(runId)),
    auditEvents: (runId, filters) => ledger.events(boundRun(runId), filters),
    verifyAudit: (runId) => ledger.verify(boundRun(runId)),
    exportAudit: (runId) => ledger.export(boundRun(runId)),
  };
}

export async function main() {
  const { options, auditArgs } = parseInvocation(process.argv.slice(2));
  const run = await workspaceRun(options);
  let client;
  let live = false;
  if (options.socket) {
    const socketPath = await trustedSocket(options.socket);
    client = new GuardClient({ socketPath });
    const status = await client.auditStatus(run.runId);
    if (status.runId !== run.runId || status.workspaceKey !== run.workspaceKey) {
      throw new Error('live QEMU audit socket returned another project or run');
    }
    live = true;
  } else {
    client = await offlineClient(options, run);
  }
  const selectedArgs = auditArgs.some((entry) => (
    entry === '--run' || entry.startsWith('--run=')
  )) ? auditArgs : [...auditArgs, '--run', run.runId];
  return commandAudit(selectedArgs, {
    client,
    geteuid: () => 0,
    ...(live || auditArgs[0] !== 'follow' ? {} : { stopWhenCaughtUp: true }),
  });
}

