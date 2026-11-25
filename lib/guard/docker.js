import { API_VERSION } from './constants.js';
import {
  asEvidence,
  profileName,
  validationResult,
} from './artifact-utils.js';
import {
  canonicalize,
  isPlainObject,
  sanitizeDnsLabel,
  sortedUniqueStrings,
  stableStringify,
} from './stable.js';
import { normalizeRoleBinding, normalizeServicePairPolicy, servicePairDigest, assertRoleBinding } from './service-pair.js';
import { RUNNER_RUNTIME_HOME } from '../guardd/constants.js';
import path from 'node:path';

export function normalizeDockerAgentMounts(value = [], role = 'workload', workload = 'dev') {
  if (!Array.isArray(value) || value.length > 64 || ((role === 'service' || workload === 'run') && value.length)) {
    throw new TypeError('Docker role agent mounts require an explicitly reviewed DEV workload list');
  }
  const homes = { codex: '.codex', claude: '.claude', gemini: '.gemini', antigravity: '.gemini/antigravity-cli' };
  const safe = value => typeof value === 'string' && path.posix.isAbsolute(value)
    && path.posix.normalize(value) === value && !/[:,\r\n\0]/.test(value);
  const numberString = value => /^(?:0|[1-9][0-9]*)$/.test(value || '');
  const generation = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
  const resourceFields = ['category', 'hostSource', 'requiredMode', 'resourceClass', 'owner',
    'creationAuthority', 'enforcement', 'identity'];
  const policyFields = ['version', 'home', 'codex', 'workspace', 'target_home', 'modes', 'resources',
    'profile_identity', 'generation'];
  const normalize = (mount, resource = false) => {
    const fields = ['agent', 'source', 'target', 'kind', 'mode', 'uid', 'dev', 'ino',
      ...(resource ? resourceFields : ['policy', 'originalProfile'])];
    if (!isPlainObject(mount) || Object.keys(mount).some(key => !fields.includes(key))
        || !homes[mount.agent] || !safe(mount.source) || !safe(mount.target)
        || !['file', 'directory'].includes(mount.kind) || !['ro', 'rw'].includes(mount.mode)
        || !Number.isSafeInteger(mount.uid) || mount.uid <= 0
        || ((mount.kind === 'directory' || resource) && (!numberString(mount.dev) || !numberString(mount.ino)))) {
      throw new TypeError('Docker role agent mount descriptor is invalid');
    }
    if (!resource && (mount.mode !== 'rw' || (mount.kind === 'file' && mount.agent !== 'claude')
        || mount.target !== `${RUNNER_RUNTIME_HOME}/${homes[mount.agent]}${mount.kind === 'file' ? '.json' : ''}`)) {
      throw new TypeError('Docker role agent home destination is invalid');
    }
    if (resource && (mount.agent !== 'codex'
        || !['profile', 'skills'].includes(mount.category)
        || (mount.category === 'profile' && mount.mode !== 'rw')
        || mount.requiredMode !== mount.mode || mount.resourceClass !== mount.category
        || mount.hostSource !== mount.source || mount.owner !== mount.uid
        || !['workload', 'host-controller', 'host-operator'].includes(mount.creationAuthority)
        || mount.enforcement !== (mount.mode === 'ro' ? 'read-only-bind' : 'read-write-bind')
        || !isPlainObject(mount.identity) || mount.identity.dev !== mount.dev
        || mount.identity.ino !== mount.ino || mount.identity.uid !== mount.uid
        || mount.identity.kind !== mount.kind)) {
      throw new TypeError('Docker Codex resource descriptor is invalid');
    }
    const result = { agent: mount.agent, source: mount.source, target: mount.target, kind: mount.kind,
      mode: mount.mode, uid: mount.uid,
      ...((mount.kind === 'directory' || resource) ? { dev: mount.dev, ino: mount.ino } : {}),
      ...(resource ? Object.fromEntries(resourceFields.filter(key => key in mount).map(key => [key, structuredClone(mount[key])])) : {}) };
    if (!resource && mount.agent === 'codex' && !mount.policy) {
      throw new TypeError('Docker Codex mounts require a version 3 profile policy');
    }
    if (!resource && mount.agent !== 'codex' && mount.originalProfile !== undefined) {
      throw new TypeError('only Codex mounts carry an original profile');
    }
    if (!resource && mount.policy !== undefined) {
      const policy = mount.policy;
      if (mount.agent !== 'codex' || !isPlainObject(policy)
          || Object.keys(policy).sort().join(',') !== [...policyFields].sort().join(',')
          || policy.version !== 3 || !safe(policy.home) || !safe(policy.workspace)
          || !safe(policy.codex) || policy.codex !== mount.originalProfile
          || policy.codex !== mount.source
          || policy.target_home !== RUNNER_RUNTIME_HOME
          || !generation(policy.generation)
          || !isPlainObject(policy.profile_identity) || policy.profile_identity.uid !== mount.uid
          || !numberString(policy.profile_identity.dev) || !numberString(policy.profile_identity.ino)
          || !isPlainObject(policy.modes) || Object.keys(policy.modes).sort().join(',') !== 'plugins,settings,skills'
          || Object.values(policy.modes).some(mode => !['ro', 'rw'].includes(mode))
          || policy.modes.settings !== 'rw' || policy.modes.plugins !== 'rw'
          || !Array.isArray(policy.resources) || policy.resources.length > 128) {
        throw new TypeError('Docker Codex resource policy descriptor is invalid');
      }
      const resources = policy.resources.map(entry => normalize(entry, true)).sort((a, b) => a.target.localeCompare(b.target));
      const state = resources.filter(entry => entry.category === 'profile');
      if (state.length !== 1 || state[0].source !== mount.source || state[0].target !== mount.target
          || state[0].mode !== 'rw' || state[0].dev !== mount.dev || state[0].ino !== mount.ino
          || state[0].kind !== 'directory'
          || resources.some(entry => entry.uid !== mount.uid
            || (entry.category !== 'profile' && (entry.target === mount.target
              || entry.target.startsWith(`${mount.target}/`))))) {
        throw new TypeError('Docker Codex resource policy has an inconsistent host profile mount');
      }
      result.originalProfile = mount.originalProfile;
      result.policy = { ...policy, modes: { ...policy.modes },
        resources };
    }
    return result;
  };
  const mounts = value.map(entry => normalize(entry)).sort((a, b) => a.target.localeCompare(b.target));
  const flattened = mounts.flatMap(entry => entry.policy ? entry.policy.resources : [entry]);
  if (new Set(flattened.map(entry => entry.target)).size !== flattened.length) {
    throw new TypeError('Docker role agent mounts contain duplicate targets');
  }
  return mounts;
}

export function pairedDockerContract(roleBinding, servicePairPolicy, agentMounts = []) {
  const binding = normalizeRoleBinding(roleBinding);
  if (!binding) throw new TypeError('Paired Docker profiles require an exact role binding');
  const policy = normalizeServicePairPolicy(servicePairPolicy);
  assertRoleBinding(binding, { role: binding.role, pairDigest: servicePairDigest(policy) });
  const service = binding.role === 'service';
  const reviewedAgentMounts = normalizeDockerAgentMounts(agentMounts, binding.role, policy.workload);
  const resources = policy.roles[binding.role].resources;
  const mount = (source, target, mode, purpose) => ({ source, target, mode, purpose });
  const bindMounts = [
    ...(!service && policy.workload === 'dev'
      ? [mount('{workdir}', '{workdir}', 'rw', 'coding-agent-workspace')] : []),
    mount('{pair_broker}', '/run/notty-workload', service ? 'ro' : 'rw', 'workload-execution-broker'),
    mount('{pair_collab}', '/run/notty-collab', service ? 'rw' : 'ro', 'scoped-collab-transport'),
    mount('{pair_client}', '/run/notty-client', service ? 'rw' : 'ro', 'scoped-workload-credentials'),
    ...(service ? [mount('{pair_state}', '/var/lib/notty', 'rw', 'private-service-state')] : []),
    ...reviewedAgentMounts.flatMap(entry => entry.policy ? entry.policy.resources : [entry])
      .map(entry => mount(entry.source, entry.target, entry.mode, 'reviewed-agent-state')),
  ];
  return {
    roleBinding: binding, servicePairPolicy: policy, resources, agentMounts: reviewedAgentMounts,
    bindMounts, writableMounts: bindMounts.filter(entry => entry.mode === 'rw'),
    optionalBindMounts: [
      mount('{resolver_config}', '/etc/resolv.conf', 'ro', 'managed-dns-resolver'),
    ],
    tmpfs: [
      `/run:rw,nosuid,nodev,noexec,size=${64 * 1024 * 1024}`,
      `/tmp:rw,nosuid,nodev,noexec,size=${resources.tmpBytes}`,
      `${RUNNER_RUNTIME_HOME}:rw,nosuid,nodev,noexec,size=${resources.tmpBytes},mode=0700,uid={uid},gid={gid}`,
    ].sort(),
  };
}

function pairRunArgs(contract, name, network) {
  return [
    '--cap-drop=ALL', '--security-opt=no-new-privileges=true',
    '--security-opt=seccomp=seccomp.json', `--security-opt=apparmor=${name}`,
    '--read-only', `--pids-limit=${contract.resources.pids}`, `--network=${network}`,
    `--memory=${contract.resources.memoryBytes}`, `--memory-swap=${contract.resources.memoryBytes}`,
    `--cpus=${contract.resources.nanoCpus / 1_000_000_000}`,
    ...contract.tmpfs.map(entry => `--tmpfs=${entry}`),
  ].sort();
}

export function compileDockerArtifact(evidenceInput, options = {}) {
  const evidence = asEvidence(evidenceInput, options);
  const name = profileName(evidence, options);
  const dockerOptions = isPlainObject(options.docker) ? options.docker : {};
  const roleBinding = options.roleBinding ?? evidence.subject?.roleBinding;
  const servicePairPolicy = options.servicePairPolicy ?? evidence.subject?.servicePairPolicy;
  if (options.roleBinding && evidence.subject?.roleBinding) assertRoleBinding(options.roleBinding, evidence.subject.roleBinding);
  if (options.servicePairPolicy && evidence.subject?.servicePairPolicy
      && servicePairDigest(options.servicePairPolicy) !== servicePairDigest(evidence.subject.servicePairPolicy)) {
    throw new TypeError('Docker compilation pair policy differs from its evidence');
  }
  const pair = roleBinding || servicePairPolicy
    ? pairedDockerContract(roleBinding, servicePairPolicy, options.agentMounts ?? evidence.subject?.agentMounts ?? []) : null;
  if (pair && options.agentMounts && evidence.subject?.agentMounts
      && stableStringify(pair.agentMounts) !== stableStringify(normalizeDockerAgentMounts(
        evidence.subject.agentMounts, pair.roleBinding.role, pair.servicePairPolicy.workload))) {
    throw new TypeError('Docker compilation agent mounts differ from its evidence');
  }
  if (pair && ((dockerOptions.pidsLimit !== undefined && dockerOptions.pidsLimit !== pair.resources.pids)
      || (dockerOptions.tmpfs !== undefined && stableStringify(sortedUniqueStrings(dockerOptions.tmpfs)) !== stableStringify(pair.tmpfs)))) {
    throw new TypeError('Docker resource overrides differ from the reviewed pair role');
  }
  const pidsLimit = pair?.resources.pids || (Number.isInteger(dockerOptions.pidsLimit) && dockerOptions.pidsLimit > 0
    ? dockerOptions.pidsLimit
    : 512);
  const network = dockerOptions.network === 'none'
    ? 'none'
    : sanitizeDnsLabel(dockerOptions.network || 'nosh-guard', 'nosh-guard');
  const tmpfs = pair?.tmpfs || sortedUniqueStrings(
    dockerOptions.tmpfs || ['/tmp:rw,noexec,nosuid,nodev,size=512m'],
  );
  const runArgs = pair ? pairRunArgs(pair, name, network) : [
    '--cap-drop=ALL',
    '--security-opt=no-new-privileges=true',
    '--security-opt=seccomp=seccomp.json',
    `--security-opt=apparmor=${name}`,
    '--read-only',
    `--pids-limit=${pidsLimit}`,
    `--network=${network}`,
    ...tmpfs.map((entry) => `--tmpfs=${entry}`),
  ].sort();
  return canonicalize({
    apiVersion: API_VERSION,
    kind: 'NoshDockerRunPolicy',
    metadata: {
      name,
      annotations: {
        'notty.dev/candidate': 'true',
        'notty.dev/review-required': 'true',
      },
    },
    spec: {
      engine: 'docker',
      runArgs,
      readOnlyRootfs: true,
      pidsLimit,
      network,
      capabilities: {
        drop: ['ALL'],
        add: [],
      },
      securityProfiles: {
        apparmor: name,
        seccomp: 'seccomp.json',
      },
      tmpfs,
      ...(pair ? {
        roleBinding: pair.roleBinding, servicePairPolicy: pair.servicePairPolicy,
        resources: pair.resources, bindMounts: pair.bindMounts,
        optionalBindMounts: pair.optionalBindMounts, agentMounts: pair.agentMounts,
      } : {}),
      writableMounts: pair?.writableMounts || [
        {
          source: '{workdir}',
          target: '{workdir}',
          mode: 'rw',
          purpose: 'coding-agent-workspace',
        },
        {
          source: '{auth_state}',
          target: '/var/lib/notty-auth',
          mode: 'rw',
          purpose: 'notty-auth-state',
        },
      ],
      policyNotes: pair ? [
        'the reviewed role and pair digest bind both image identities, commands, service selection, and aggregate resource limits',
        'the daemon substitutes private pair directories; the service receives no workspace or agent-home mount',
        'optional agent-state mounts require the separate existing operator-reviewed grant and exact runtime descriptor',
        'both roles use separate process, mount, and network namespaces',
      ] : [
        'the runtime renderer substitutes one operator-selected workspace for {workdir}',
        'the runtime renderer substitutes one owner-only workspace auth directory for {auth_state}',
        'credential mounts require a separate operator-reviewed grant',
        'the runtime creates only the declared workspace and auth-state bind mounts automatically',
      ],
    },
  });
}

export function validateDockerArtifact(artifact) {
  const errors = [];
  const warnings = [];
  if (!isPlainObject(artifact)) {
    return validationResult(
      ['Docker artifact must be an object'],
      [],
      { enforceable: false, runtimeValidationRequired: true },
    );
  }
  if (artifact.apiVersion !== API_VERSION || artifact.kind !== 'NoshDockerRunPolicy') {
    errors.push('Docker artifact must be a notty.dev/v1alpha1 NoshDockerRunPolicy');
  }
  const spec = artifact.spec;
  if (!isPlainObject(spec) || spec.engine !== 'docker') {
    errors.push('Docker policy spec.engine must be docker');
  }
  if (spec?.readOnlyRootfs !== true) {
    errors.push('Docker candidate must use a read-only root filesystem');
  }
  if (!Number.isInteger(spec?.pidsLimit) || spec.pidsLimit <= 0) {
    errors.push('Docker candidate must set a positive PID limit');
  }
  if (!Array.isArray(spec?.capabilities?.drop) || !spec.capabilities.drop.includes('ALL')) {
    errors.push('Docker candidate must drop all capabilities by default');
  }
  if (Array.isArray(spec?.capabilities?.add) && spec.capabilities.add.length) {
    warnings.push(`review added Docker capabilities: ${spec.capabilities.add.join(', ')}`);
  }
  const runArgs = Array.isArray(spec?.runArgs) ? spec.runArgs : [];
  if (!runArgs.includes('--security-opt=no-new-privileges=true')) {
    errors.push('Docker candidate must enable no-new-privileges');
  }
  if (!runArgs.some((entry) => entry === '--security-opt=seccomp=seccomp.json')) {
    errors.push('Docker candidate must reference the compiled seccomp profile');
  }
  if (!runArgs.some((entry) => entry.startsWith('--security-opt=apparmor='))) {
    errors.push('Docker candidate must reference the compiled AppArmor profile');
  }
  if (!runArgs.includes('--cap-drop=ALL')) {
    errors.push('Docker candidate run arguments must drop all capabilities');
  }
  if (!runArgs.includes('--read-only')) {
    errors.push('Docker candidate run arguments must make the root filesystem read-only');
  }
  if (!runArgs.some((entry) => entry.startsWith('--network='))) {
    errors.push('Docker candidate must select an explicit network');
  }
  const writableMounts = spec?.writableMounts;
  if (spec?.roleBinding !== undefined || spec?.servicePairPolicy !== undefined) {
    try {
      const pair = pairedDockerContract(spec.roleBinding, spec.servicePairPolicy, spec.agentMounts);
      for (const key of ['resources', 'agentMounts', 'bindMounts', 'optionalBindMounts', 'writableMounts', 'tmpfs']) {
        if (stableStringify(spec[key]) !== stableStringify(pair[key])) errors.push(`Docker pair must declare exact ${key}`);
      }
      if (spec.pidsLimit !== pair.resources.pids) errors.push('Docker pair PID limit differs from its reviewed role');
      if (typeof artifact.metadata?.name !== 'string' || !/^nosh-guard-[a-z0-9-]+$/.test(artifact.metadata.name)
          || typeof spec.network !== 'string' || (spec.network !== 'none' && !/^nosh-guard(?:-[a-z0-9]+)*$/.test(spec.network))) {
        errors.push('Docker pair profile and network names must be explicit managed names');
      }
      if (spec.securityProfiles?.apparmor !== artifact.metadata?.name || spec.securityProfiles?.seccomp !== 'seccomp.json') {
        errors.push('Docker pair must use its exact compiled security profile names');
      }
      if (stableStringify(spec.runArgs) !== stableStringify(pairRunArgs(pair, artifact.metadata?.name, spec.network))) {
        errors.push('Docker pair run arguments differ from its exact role contract');
      }
      if (stableStringify(spec.capabilities) !== stableStringify({ add: [], drop: ['ALL'] })) {
        errors.push('Docker pair capabilities must drop exactly ALL without additions');
      }
    } catch (error) { errors.push(`Docker pair binding is invalid: ${error.message}`); }
  } else if (
    !Array.isArray(writableMounts) ||
    writableMounts.length !== 2 ||
    writableMounts[0]?.source !== '{workdir}' ||
    writableMounts[0]?.target !== '{workdir}' ||
    writableMounts[0]?.mode !== 'rw' ||
    writableMounts[0]?.purpose !== 'coding-agent-workspace' ||
    writableMounts[1]?.source !== '{auth_state}' ||
    writableMounts[1]?.target !== '/var/lib/notty-auth' ||
    writableMounts[1]?.mode !== 'rw' ||
    writableMounts[1]?.purpose !== 'notty-auth-state'
  ) {
    errors.push(
      'Docker candidate must declare the exact workspace and auth-state writable mounts',
    );
  }
  if (spec?.network !== 'none') {
    warnings.push('Docker network selection does not enforce egress by itself; attach the network policy backend');
  }
  warnings.push('run the Docker artifact against a disposable image before approval');
  return validationResult(errors, warnings, {
    enforceable: errors.length === 0,
    runtimeValidationRequired: true,
  });
}
