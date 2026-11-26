import crypto from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { managedHttpViewerOptions } from './http-capture-manager.js';

const ID = /^[a-f0-9]{64}$/;
function docker(args, deps, allowFailure = false) {
  const result = (deps.spawnSyncImpl || spawnSync)('docker', args, {
    encoding: 'utf8', timeout: 20000, maxBuffer: 1024 * 1024,
  });
  if (!allowFailure && (result.error || result.status !== 0)) throw new Error(`Burp archive viewer Docker ${args[0]} failed`);
  return result;
}
function inspect(viewer, deps) {
  if (viewer.containerId === null && viewer.archiveAttemptId) {
    const listing = docker(['ps', '-aq', '--no-trunc', '--filter', 'label=io.notty.burp.viewer=' + viewer.captureId,
      '--filter', 'label=io.notty.burp.attempt=' + viewer.attemptId,
      '--filter', 'label=io.notty.guard.archive-attempt=' + viewer.archiveAttemptId], deps);
    const ids = String(listing.stdout || '').trim().split(/\s+/).filter(Boolean);
    if (!ids.length) return null;
    if (ids.length !== 1 || !ID.test(ids[0])) throw new Error('archive viewer creation outcome is ambiguous');
    viewer.containerId = ids[0];
  }
  if (!ID.test(viewer.containerId || '')) throw new Error('invalid archive viewer identity');
  const result = docker(['inspect', viewer.containerId], deps, true);
  if (result.status !== 0) {
    if (/no such (object|container)/i.test(result.stderr || '')) return null;
    throw new Error('cannot inspect archive viewer ownership');
  }
  const items = JSON.parse(result.stdout);
  const item = items.length === 1 && items[0];
  if (!item || item.Id !== viewer.containerId
      || item.Config?.Labels?.['io.notty.burp.viewer'] !== viewer.captureId
      || item.Config?.Labels?.['io.notty.burp.attempt'] !== viewer.attemptId
      || (viewer.archiveAttemptId && item.Config?.Labels?.['io.notty.guard.archive-attempt'] !== viewer.archiveAttemptId)) {
    throw new Error('archive viewer ownership changed');
  }
  return item;
}
export async function stopBurpArchiveViewer(session, deps = {}) {
  if (!session.viewer) return;
  const item = inspect(session.viewer, deps);
  if (item) docker(['rm', '--force', session.viewer.containerId], deps);
  if (inspect(session.viewer, deps)) throw new Error('archive viewer removal was not confirmed');
}
export async function startBurpArchiveViewer(session, deps = {}) {
  let viewer = session.viewer;
  try {
    if (!viewer || !inspect(viewer, deps)) {
      const options = await (deps.managedHttpViewerOptions || managedHttpViewerOptions)({ flowPath: session.flowPath }, deps);
      viewer = { captureId: session.captureId, attemptId: crypto.randomUUID(), containerId: null,
        ...(session.archiveAttemptId && { archiveAttemptId: session.archiveAttemptId }) };
      const args = [...options.args];
      const publish = args.indexOf('--publish');
      if (publish < 0) throw new Error('archive viewer requires loopback publishing');
      args[publish + 1] = '127.0.0.1::8081';
      args.splice(1, 0, '--detach', '--label', `io.notty.burp.viewer=${viewer.captureId}`,
        '--label', `io.notty.burp.attempt=${viewer.attemptId}`);
      if (viewer.archiveAttemptId) args.splice(1, 0, '--label', 'io.notty.guard.archive-attempt=' + viewer.archiveAttemptId);
      if (deps.onViewerPreparing) await deps.onViewerPreparing(viewer);
      const created = docker(args, deps, true);
      const identity = String(created.stdout || '').trim();
      if (ID.test(identity)) viewer.containerId = identity;
      else {
        const result = docker(['ps', '-aq', '--no-trunc', '--filter', `label=io.notty.burp.viewer=${viewer.captureId}`,
          '--filter', `label=io.notty.burp.attempt=${viewer.attemptId}`], deps);
        const ids = String(result.stdout || '').trim().split(/\s+/).filter(Boolean);
        if (ids.length === 1 && ID.test(ids[0])) viewer.containerId = ids[0];
        throw new Error('archive viewer creation was not acknowledged; retained ownership receipt');
      }
      if (deps.onViewerAllocated) await deps.onViewerAllocated(viewer);
    }
    const deadline = Date.now() + 20000;
    while (Date.now() < deadline) {
      const item = inspect(viewer, deps);
      if (!item?.State?.Running) throw new Error('archive viewer exited before readiness');
      const binding = item.NetworkSettings?.Ports?.['8081/tcp'];
      if (!Array.isArray(binding) || binding.length !== 1 || binding[0].HostIp !== '127.0.0.1'
          || !/^\d{1,5}$/.test(binding[0].HostPort)) throw new Error('archive viewer is not published exclusively on loopback');
      const logs = docker(['logs', '--tail', '30', viewer.containerId], deps);
      const token = `${logs.stdout || ''}\n${logs.stderr || ''}`.slice(-16384).match(/\?token=([a-f0-9]{32})/)?.[1];
      if (token) return { viewer, url: `http://127.0.0.1:${binding[0].HostPort}/?token=${token}` };
      await new Promise(resolve => setTimeout(resolve, 100));
    }
    throw new Error('archive viewer readiness timed out');
  } catch (error) {
    error.viewer = viewer;
    throw error;
  }
}
