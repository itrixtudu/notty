import fs from 'node:fs/promises';
import { assertPairNamespaces } from './service-pair-runtime.js';

const PRINCIPAL = /^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/;
const select = (value, keys) => Object.fromEntries(keys.map(key => [key, value?.[key]]));

export async function pairControl(service, input) {
  if (!['detail', 'collab-issue', 'collab-revoke', 'collab-list', 'bridge-descriptor'].includes(input.action)) {
    throw new Error('Unsupported Guard pair operation');
  }
  const workspace = await fs.realpath(input.workdir);
  const candidates = (await service.store.listRuns()).filter(run => run.pair?.role === 'workload'
    && run.workdir === workspace && run.status === 'running' && (!input.name || input.name === run.name));
  if (candidates.length !== 1) throw new Error('Guard pair selection is missing or ambiguous');
  const workload = candidates[0];
  // This revalidates both exact runtime identities, policies, required adapters,
  // audit capabilities and workload tool policy before any service operation.
  await service.runAction(workload.runId, 'attach');
  const currentWorkload = await service.store.readRun(workload.runId);
  const server = await service.store.readRun(workload.pair.peerRunId);
  if (currentWorkload.status !== 'running' || server.status !== 'running'
      || currentWorkload.pair?.status !== 'ready' || server.pair?.status !== 'ready'
      || server.pair.pairId !== workload.pair.pairId || server.pair.peerRunId !== workload.runId) {
    throw new Error('Guard pair changed during operator verification');
  }
  assertPairNamespaces(currentWorkload, server);
  if (!/^[1-9][0-9]*:[1-9][0-9]*$/.test(server.summary?.user || '')) {
    throw new Error('Guard service helper requires the admitted non-root identity');
  }
  const metadata = { pairId: workload.pair.pairId, workspace, container: workload.name,
    serviceContainer: server.name, containerId: workload.containerId, serviceContainerId: server.containerId };
  if (input.action !== 'detail' && !server.pair.policy.roles.service.services.includes('collab')) {
    throw new Error('Collab is not selected for this Guard pair');
  }
  if (input.principal != null && !PRINCIPAL.test(input.principal)) throw new Error('Invalid Collab principal UUID');
  if (input.action === 'bridge-descriptor') {
    return { ...metadata, command: ['node', '/app/collab.cjs', 'mcp', '--credential-file',
      input.principal ? `/run/notty-client/agents/${input.principal}.json` : '/run/notty-client/credential.json',
      '--socket', '/run/notty-collab/mcp.sock'] };
  }
  let argv;
  if (input.action === 'detail') argv = ['node', '/app/scripts/auth-state-cli.mjs', 'status', '--json'];
  else {
    argv = ['node', '/app/scripts/collab-capability-cli.mjs', input.action.slice('collab-'.length)];
    if (input.action === 'collab-issue') {
      if (typeof input.agent !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/.test(input.agent)) throw new Error('Invalid Collab agent label');
      argv.push('--agent', input.agent);
      if (input.channels != null && (!Array.isArray(input.channels) || input.channels.length > 64)) throw new Error('Invalid Collab channels');
      for (const channel of input.channels || []) {
        if (typeof channel !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/.test(channel)) throw new Error('Invalid Collab channel');
        argv.push('--channel', channel);
      }
      if (input.session != null) {
        if (typeof input.session !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$/.test(input.session)) throw new Error('Invalid Collab session');
        argv.push('--session', input.session);
      }
    } else if (input.action === 'collab-revoke') {
      if (!input.principal) throw new Error('Collab revoke requires a principal UUID');
      argv.push('--principal', input.principal);
    }
  }
  const result = await service.docker.execJson(server.containerId, argv,
    { user: server.summary.user, allowStatusOne: input.action === 'detail' });
  if (input.action === 'detail') {
    if (result.pairId !== metadata.pairId || result.workspace !== workspace) throw new Error('Guard helper status belongs to another pair');
    return { ...metadata, schemaVersion: 1,
      services: (result.services || []).map(value => select(value, ['service', 'pid', 'startTime', 'status', 'bindHost', 'port'])),
      auth: { initialized: result.auth?.initialized, guardMtls: true, oauthEnabled: false,
        basic: { enabled: false, configured: false, username: null },
        spawnOtp: select(result.auth?.spawnOtp, ['enabled', 'totalCount', 'availableCount', 'usedCount', 'expiredCount', 'revokedCount', 'defaultTtlSeconds']) } };
  }
  if (input.action === 'collab-list') return { principals: (result.principals || []).map(value =>
    select(value, ['id', 'label', 'role', 'channels', 'sessionId', 'tmuxRead', 'tmuxWrite', 'expiresAt', 'revokedAt'])) };
  return select(result, ['principalId', 'label', 'channels', 'sessionId', 'credentialFile', 'trustDomain', 'revoked']);
}
