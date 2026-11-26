#!/usr/bin/env node
// Owner-user BUILD captures outlive their profiling CLI. This process has no
// listener and exits when the exact durable session is closed or removed.
import { readManagedBurpCapture, checkManagedBurpCaptures } from '../lib/guardd/burp-capture-manager.js';
import { stopAttachedBurpBuild } from '../lib/guardd/burp-build-owner.js';

import { fileURLToPath } from 'node:url';

export async function monitorCapture(captureId, deps = {}) {
  if (!/^[a-f0-9-]{36}$/.test(captureId || '') || process.getuid() === 0) throw new Error('invalid owner-user capture monitor');
  const input = { ownerUid: process.getuid(), captureId };
  while (true) {
    let session;
    try { session = await (deps.read || readManagedBurpCapture)(captureId, input); } catch { break; }
    if (session.stopped || session.phase !== 'build') break;
    try {
      await (deps.check || checkManagedBurpCaptures)(input, { stopProfile: stopAttachedBurpBuild });
    } catch { /* Never remove resources without verified ownership; retry. */ }
    await (deps.sleep || (ms => new Promise(resolve => setTimeout(resolve, ms))))(2000);
  }
}
if (process.argv[1] === fileURLToPath(import.meta.url)) {
  await monitorCapture(process.argv[2]);
}
