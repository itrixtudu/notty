#!/usr/bin/env node
// Host-only append adapter. No listener or socket is exposed to builders.
import fs from 'node:fs/promises';
import path from 'node:path';
import { AuditLedger } from '../lib/guardd/audit-ledger.js';

const [directory, eventType] = process.argv.slice(2);
try {
  if (!directory || !/^image\.build\.[a-z.-]+$/.test(eventType || '')) throw new Error('invalid image-build audit event');
  const root = path.resolve(directory);
  const info = await fs.lstat(root);
  if (await fs.realpath(root) !== root || !info.isDirectory()
    || info.uid !== process.getuid() || (info.mode & 0o077)) throw new Error('unsafe image-build audit directory');
  const manifest = JSON.parse(await fs.readFile(path.join(root, 'manifest.json'), 'utf8'));
  if (!/^[a-f0-9]{32}$/.test(manifest.buildId || '')) throw new Error('invalid build identity');
  let input = '';
  for await (const chunk of process.stdin) {
    input += chunk;
    if (Buffer.byteLength(input) > 65536) throw new Error('audit payload too large');
  }
  const run = { runId: manifest.buildId, workdir: manifest.workdir,
    workspaceKey: manifest.workspaceKey, workspaceIdentity: manifest.workspaceIdentity,
    createdAt: manifest.timestamp, agentId: 'image-build-operator' };
  const ledger = new AuditLedger({ stateDir: root, runResolver: async id => id === run.runId ? run : null });
  await ledger.initialize();
  await ledger.append({ runId: run.runId, workspaceKey: run.workspaceKey,
    source: 'image.build.operator', eventType, payloadState: 'captured',
    payload: JSON.parse(input || '{}') });
} catch (error) {
  console.error(`nosh image audit: ${error.message}`);
  process.exitCode = 1;
}
