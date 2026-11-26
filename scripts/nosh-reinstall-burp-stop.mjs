#!/usr/bin/env node
// Invoked only from the manifest-verified replacement bundle during reinstall.
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { readManagedBurpCapture, stopManagedBurpCapture } from '../lib/guardd/burp-capture-manager.js';
import { stopAttachedBurpBuild } from '../lib/guardd/burp-build-owner.js';
import { GuardClient } from '../lib/guardd/client.js';

export async function stopCaptureForReinstall({ captureId, root, ownerUid }, deps = {}) {
  const uid = (deps.getuid || process.getuid)();
  if (!/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(captureId)
      || !Number.isSafeInteger(ownerUid) || ownerUid < 0 || !path.isAbsolute(root)
      || (uid === 0 ? root !== '/var/lib/nosh-guard/burp' : ownerUid !== uid)) {
    throw new Error('invalid reinstall capture ownership');
  }
  const context = { root, ownerUid };
  const session = await (deps.readCapture || readManagedBurpCapture)(captureId, context);
  if (session.ownerUid !== ownerUid) throw new Error('capture owner changed before reinstall cleanup');
  return (deps.stopCapture || stopManagedBurpCapture)(captureId, context, {
    stopProfile: async current => {
      if (uid !== 0) return (deps.stopBuild || stopAttachedBurpBuild)(current);
      if (!['dev', 'run'].includes(current.phase) || !current.profileRunId) throw new Error('capture has no verified attached Guard run');
      // The established run-stop API works even when the installed CLI predates capture.
      return (deps.client || new GuardClient()).action(current.profileRunId, 'stop');
    },
  });
}
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const [captureId, ownerUid, root, ...extra] = process.argv.slice(2);
  if (extra.length || !/^\d+$/.test(ownerUid || '')) throw new Error('usage: reinstall-burp-stop ID OWNER STATE_ROOT');
  await stopCaptureForReinstall({ captureId, ownerUid: Number(ownerUid), root });
}
