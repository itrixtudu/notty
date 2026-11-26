import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import { constants } from 'node:fs';
import path from 'node:path';
import { normalizeServicePairPolicy, servicePairDigest } from '../guard/service-pair.js';
import { flattenedAgentMounts } from './workload.js';

// A JSON request cannot supply this key. Only the daemon transaction may grant
// private service mounts or change a runner into the trusted service role.
export const GUARD_PAIR_ROLE = Symbol('Guard admitted pair role');
export const GUARD_PAIR_ACTION = Symbol('Guard pair lifecycle operation');

function mismatch(message) {
  const error = new Error(message);
  error.code = 'GUARD_SERVICE_PAIR_MISMATCH';
  return error;
}

export function pairRuntimeBinding(runtime) {
  return { role: runtime.role, pairDigest: servicePairDigest(runtime.policy) };
}

export function pairRuntimeRecord(runtime) {
  return {
    pairId: runtime.pairId, role: runtime.role, peerRunId: runtime.peerRunId,
    roleBinding: pairRuntimeBinding(runtime), policy: runtime.policy,
    readyFile: path.join(runtime.paths.client, 'ready.json'), status: 'preparing',
    ...(runtime.role === 'workload' ? { mounts: {
      '/run/notty-workload': { source: runtime.paths.broker, writable: true },
      '/run/notty-client': { source: runtime.paths.client, writable: false },
      '/run/notty-collab': { source: runtime.paths.collab, writable: false },
    } } : {}),
  };
}

export function assertPairNamespaces(workload, service) {
  for (const namespace of ['mnt', 'net', 'pid', 'cgroup']) {
    const left = workload.namespaces?.[namespace];
    const right = service.namespaces?.[namespace];
    if (!left || !right || left === right) throw mismatch(`service pair must have separate ${namespace} namespaces`);
  }
  if (workload.containerId === service.containerId || workload.cgroup?.id === service.cgroup?.id) {
    throw mismatch('service pair must have distinct container and cgroup identities');
  }
}

async function createPairDirectories(stateRoot, pairId, identity, workdir) {
  const parent = path.join(path.resolve(stateRoot), 'service-pairs');
  const relative = path.relative(workdir, parent);
  if (!relative.startsWith('..') && !path.isAbsolute(relative)) {
    throw mismatch('Guard service state must be outside the workload tree');
  }
  await fs.mkdir(parent, { recursive: true, mode: 0o700 });
  if (await fs.realpath(parent) !== parent) throw mismatch('Guard service state path contains a symlink');
  const stat = await fs.lstat(parent);
  if (stat.uid !== process.getuid() || (stat.mode & 0o777) !== 0o700) {
    throw mismatch('Guard service-pair directory must be daemon-owned mode 0700');
  }
  const directory = path.join(parent, pairId);
  await fs.mkdir(directory, { mode: 0o700 });
  const paths = {};
  for (const name of ['state', 'broker', 'collab', 'client']) {
    paths[name] = path.join(directory, name);
    await fs.mkdir(paths[name], { mode: 0o700 });
    await fs.chown(paths[name], identity.uid, identity.gid);
  }
  return paths;
}

async function waitForPairReady(filename, pairId, uid, timeoutMs = 30_000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    let handle;
    try {
      handle = await fs.open(filename, constants.O_RDONLY | constants.O_NOFOLLOW);
      const stat = await handle.stat();
      if (!stat.isFile() || stat.nlink !== 1 || stat.uid !== uid || (stat.mode & 0o077)
          || stat.size > 4096) throw mismatch('service readiness record is unsafe');
      const ready = JSON.parse(await handle.readFile('utf8'));
      if (ready.pairId !== pairId || ready.ready !== true) throw mismatch('service readiness record does not bind the admitted pair');
      return;
    } catch (error) {
      if (error.code !== 'ENOENT') throw error;
    } finally {
      await handle?.close();
    }
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  throw mismatch('service pair did not become ready before the startup deadline');
}

export async function startServicePair(service, request) {
  const supplied = request.servicePair;
  if (!supplied || typeof supplied !== 'object' || Array.isArray(supplied)
      || Object.keys(supplied).some((key) => !['policy', 'selection', 'profiles', 'deployments'].includes(key))
      || Boolean(supplied.policy) === Boolean(supplied.selection)) {
    throw new TypeError('servicePair requires policy and optional per-role profiles/deployments');
  }
  if (request.mode === 'enforce') {
    const error = new Error('standalone enforcement is unavailable until an ingress backend can enforce the compiled network policy');
    error.code = 'GUARD_STANDALONE_INGRESS_UNAVAILABLE';
    throw error;
  }
  if (!['learn', 'audit', 'egress-learn', 'egress-audit', 'egress-enforce'].includes(request.mode)) {
    throw mismatch('service pairs require an independently admitted supported mode');
  }
  if (['audit', 'egress-audit'].includes(request.mode)
      && (!supplied.profiles?.workload || !supplied.profiles?.service)) {
    throw mismatch('paired audit requires independently compiled workload and service profile directories');
  }
  const workdir = await fs.realpath(request.workdir);
  const stateRoot = path.resolve(service.store.root);
  const overlaps = (left, right) => left === right || left.startsWith(`${right}${path.sep}`)
    || right.startsWith(`${left}${path.sep}`);
  if (overlaps(workdir, stateRoot)) {
    throw mismatch('Guard service state must not overlap the workload tree');
  }
  for (const mount of flattenedAgentMounts(request.agentMounts || [])) {
    const source = await fs.realpath(mount.source);
    if (overlaps(source, stateRoot)) {
      throw mismatch('agent mounts must not expose private Guard service state');
    }
  }
  const identity = await fs.stat(workdir);
  const key = crypto.createHash('sha256').update(workdir).digest('hex');
  let selectedPolicy = supplied.policy;
  if (supplied.selection) {
    const selection = supplied.selection;
    if (!selection || typeof selection !== 'object' || Array.isArray(selection)
        || Object.keys(selection).sort().join(',') !== 'image,services'
        || typeof selection.image !== 'string' || !selection.image) {
      throw new TypeError('servicePair.selection requires an existing service image and service list');
    }
    const workloadImage = await service.docker.inspectImage(request.image);
    const serviceImage = await service.docker.inspectImage(selection.image);
    const { resolveApplicationLaunch } = await import('./runner-spec.js');
    const application = resolveApplicationLaunch(request.applicationLaunch, workloadImage.Config,
      workdir, request.workload || 'dev');
    let command = application?.command || request.command || [];
    if (command[0] === 'node' && command[1] === '/app/scripts/nosh-services.mjs'
        && command[2] === '--services' && command[4] === '--') {
      const wrapped = String(command[3]).split(',').sort();
      if (JSON.stringify(wrapped) !== JSON.stringify([...selection.services].sort())) {
        throw mismatch('image service wrapper differs from the selected isolated services');
      }
      command = command.slice(5);
    }
    selectedPolicy = {
      schemaVersion: 1, boundary: 'nosh-unix-pair-v1', workload: request.workload || 'dev',
      workspace: { key, dev: String(identity.dev), ino: String(identity.ino) },
      roles: {
        workload: { imageDigest: workloadImage.Id,
          command,
          workingDirectory: application?.workingDirectory || workdir,
          resources: { memoryBytes: 3221225472, nanoCpus: 1500000000, pids: 384, tmpBytes: 402653184 } },
        service: { imageDigest: serviceImage.Id, services: selection.services,
          resources: { memoryBytes: 1073741824, nanoCpus: 500000000, pids: 128, tmpBytes: 134217728 } },
      },
    };
  }
  const policy = normalizeServicePairPolicy(selectedPolicy);
  if (identity.uid === 0 || identity.gid === 0 || key !== policy.workspace.key
      || String(identity.dev) !== policy.workspace.dev || String(identity.ino) !== policy.workspace.ino
      || (request.workload || 'dev') !== policy.workload) {
    throw mismatch('service pair policy does not bind the non-root workload and workspace identity');
  }
  const pairId = crypto.randomUUID();
  const ids = { workload: request.runId || crypto.randomUUID(), service: crypto.randomUUID() };
  const reserved = [`pair-name:${request.name}`, `pair-name:${request.name}-services`, `pair-run:${ids.workload}`];
  if (reserved.some(key => service.pendingRunIdentities.has(key))) {
    throw mismatch('Guard service-pair identity is already being prepared');
  }
  reserved.forEach(key => service.pendingRunIdentities.add(key));
  let paths;
  const roles = {};
  const pendingIdentity = `pair-start:${pairId}`;
  service.pendingRunIdentities.add(pendingIdentity);
  try {
    paths = await createPairDirectories(service.store.root, pairId, identity, workdir);
    for (const role of ['workload', 'service']) {
      const image = policy.roles[role].imageDigest;
      const imageInfo = await service.docker.inspectImage(image);
      if (imageInfo.Id !== image) throw mismatch(`${role} image is not the exact reviewed digest`);
      if (role === 'service' && imageInfo.Config?.Labels?.['io.notty.service-abi'] !== '1') {
        throw mismatch('service role requires the trusted service image ABI');
      }
      const runtime = { pairId, role, peerRunId: ids[role === 'service' ? 'workload' : 'service'], policy, paths };
      if (role === 'service' && policy.roles.service.services.includes('notty-mcp')) {
        const filename = path.join(paths.state, 'gateway-bootstrap.json');
        await fs.writeFile(filename, JSON.stringify({ token: service.guardGatewayToken(ids.service) }),
          { flag: 'wx', mode: 0o600 });
        await fs.chown(filename, identity.uid, identity.gid);
      }
      roles[role] = await service.startRun({
        ...request, servicePair: undefined, workdir, runId: ids[role], image,
        name: role === 'service' ? `${request.name}-services` : request.name,
        profileDir: supplied.profiles?.[role] || null,
        expectedDeploymentDigest: supplied.deployments?.[role] || null,
        ...(role === 'service' ? {
          agentMounts: [], toolMode: undefined, startApp: false, applicationLaunch: null,
          command: ['node', '/app/scripts/nosh-services.mjs', '--services', policy.roles.service.services.join(','), '--'],
          environment: {}, httpCapture: 'none', expectedNetworkInputDigest: null,
        } : { startApp: false, command: undefined }),
        [GUARD_PAIR_ROLE]: runtime,
      });
    }
    assertPairNamespaces(roles.workload, roles.service);
    // Initialization only marks Guard auth ready; Guard still uses mTLS and
    // issues no local Basic password or initial OTP.
    const execId = await service.docker.exec(roles.service.containerId,
      ['node', '/app/scripts/auth-state-cli.mjs', 'init'],
      { user: `${identity.uid}:${identity.gid}`, workdir: '/app' });
    await service.docker.waitForExec(execId);
    await waitForPairReady(path.join(paths.client, 'ready.json'), pairId, identity.uid);
    for (const role of ['service', 'workload']) {
      const current = await service.store.readRun(ids[role]);
      if (current.status !== 'running') throw mismatch(`${role} became unavailable during pair startup`);
      roles[role] = await service.store.writeRun({ ...current, pair: { ...current.pair, status: 'ready' } });
    }
    return { ...roles.workload, pairService: roles.service };
  } catch (error) {
    const containmentFailures = [];
    for (const role of ['workload', 'service']) {
      const run = await service.store.readRun(ids[role]).catch(() => null);
      if (!run?.containerId || ['stopped', 'removed'].includes(run.status)
          || run.pair?.pairId !== pairId || run.pair.role !== role
          || run.pair.peerRunId !== ids[role === 'service' ? 'workload' : 'service']) continue;
      try {
        await service.quarantineRun(run, [{ name: 'service-pair-startup', required: true,
          ok: false, code: error.code || null, error: error.message }], GUARD_PAIR_ACTION);
      } catch (failure) { containmentFailures.push({ role, error: failure.message }); }
    }
    error.pairId = pairId;
    if (containmentFailures.length) error.pairContainmentFailures = containmentFailures;
    throw error;
  } finally {
    service.pendingRunIdentities.delete(pendingIdentity);
    reserved.forEach(key => service.pendingRunIdentities.delete(key));
    if (paths) await fs.unlink(path.join(paths.state, 'gateway-bootstrap.json')).catch((error) => {
      if (error.code !== 'ENOENT') throw error;
    });
  }
}
