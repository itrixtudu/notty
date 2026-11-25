import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { pairedDockerContract, validateDockerArtifact, normalizeDockerAgentMounts } from '../guard/docker.js';
import { assertRoleBinding, servicePairDigest } from '../guard/service-pair.js';
import { stableStringify } from '../guard/stable.js';
import { RUNNER_RUNTIME_HOME } from './constants.js';

function sha256(content) {
  return `sha256:${crypto.createHash('sha256').update(content).digest('hex')}`;
}

function runtimeName(name, runId) {
  const suffix = crypto.createHash('sha256').update(runId).digest('hex').slice(0, 10);
  return `${String(name).slice(0, Math.max(1, 63 - suffix.length - 1))}-${suffix}`;
}

const RUNTIME_ARTIFACTS = Object.freeze({
  tetragonPolicy: 'tetragon.yaml',
  seccompProfile: 'seccomp.json',
  apparmorProfile: 'apparmor.profile',
  dockerProfile: 'docker.json',
  networkPolicy: 'network-policy.yaml',
});

export async function snapshotRuntimeArtifacts(options) {
  const expected = options.artifactHashes || {};
  const outputDir = path.join(options.outputDir, 'profile-snapshot');
  await fs.mkdir(outputDir, { recursive: true, mode: 0o700 });
  const snapshot = { profileDir: outputDir };
  const artifacts = {};
  for (const [key, filename] of Object.entries(RUNTIME_ARTIFACTS)) {
    const sourcePath = path.join(options.profileDir, filename);
    const content = await fs.readFile(sourcePath);
    const actual = sha256(content);
    const expectedHash = expected[filename]
      ? `sha256:${String(expected[filename]).replace(/^sha256:/, '')}`
      : null;
    if (!expectedHash || actual !== expectedHash) {
      throw new Error(`runtime artifact changed after verification: ${filename}`);
    }
    const destination = path.join(outputDir, filename);
    await fs.writeFile(destination, content, { mode: 0o600, flag: 'wx' });
    snapshot[key] = destination;
    artifacts[filename] = actual;
  }
  const attestation = {
    apiVersion: 'notty.dev/v1alpha1',
    kind: 'NoshRuntimeArtifactSnapshot',
    generatedAt: new Date().toISOString(),
    runId: options.runId,
    sourceProfileDir: path.resolve(options.profileDir),
    snapshotDir: outputDir,
    artifacts,
  };
  const attestationPath = path.join(outputDir, 'attestation.json');
  await fs.writeFile(attestationPath, `${JSON.stringify(attestation, null, 2)}\n`, {
    mode: 0o600,
    flag: 'wx',
  });
  return { ...snapshot, attestation, attestationPath };
}

export async function renderAppArmorProfile(options) {
  const source = await fs.readFile(options.templatePath, 'utf8');
  const templateHash = sha256(source);
  if (
    options.approvedTemplateHash &&
    templateHash !== options.approvedTemplateHash
  ) {
    throw new Error('AppArmor template no longer matches its approval hash');
  }
  const match = source.match(
    /^profile ([a-z0-9](?:[-a-z0-9]*[a-z0-9])?) flags=\(([^)]*)\) \{$/m,
  );
  if (!match) {
    throw new Error('AppArmor candidate does not contain one supported profile header');
  }
  const profileName = runtimeName(match[1], options.runId);
  const renderedSource = source.replace(
    match[0],
    `profile ${profileName} flags=(${match[2]}) {`,
  );
  const renderedHash = sha256(renderedSource);
  await fs.mkdir(options.outputDir, { recursive: true, mode: 0o700 });
  const profilePath = path.join(options.outputDir, 'rendered-apparmor.profile');
  const attestationPath = path.join(
    options.outputDir,
    'rendered-apparmor-attestation.json',
  );
  await fs.writeFile(profilePath, renderedSource, { mode: 0o600 });
  const attestation = {
    apiVersion: 'notty.dev/v1alpha1',
    kind: 'NoshRuntimePolicyAttestation',
    generatedAt: new Date().toISOString(),
    renderer: 'nosh-guard/v1',
    backend: 'apparmor',
    runId: options.runId,
    templatePath: path.resolve(options.templatePath),
    templateHash,
    renderedPath: profilePath,
    renderedHash,
    profileName,
  };
  await fs.writeFile(attestationPath, `${JSON.stringify(attestation, null, 2)}\n`, {
    mode: 0o600,
  });
  return { profilePath, profileName, attestationPath, attestation };
}

export function seccompForMode(document, mode) {
  const profile = structuredClone(document);
  if (mode === 'audit') {
    profile.defaultAction = 'SCMP_ACT_LOG';
    delete profile.defaultErrnoRet;
  }
  return profile;
}

export class HostProfileLoader {
  constructor(options = {}) {
    this.spawnSyncImpl = options.spawnSyncImpl || spawnSync;
  }

  command(args) {
    const result = this.spawnSyncImpl('apparmor_parser', args, {
      encoding: 'utf8',
      timeout: 10_000,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    if (result.status !== 0) {
      throw new Error(
        `apparmor_parser ${args.join(' ')} failed: ${
          result.error?.message || result.stderr || `status ${result.status}`
        }`,
      );
    }
    return result;
  }

  load(profilePath, mode) {
    const args = ['--replace'];
    if (mode === 'audit') {
      args.push('--Complain');
    }
    args.push(profilePath);
    this.command(args);
    return { profilePath, mode, loaded: true };
  }

  remove(profilePath) {
    try {
      this.command(['--remove', profilePath]);
      return { profilePath, removed: true };
    } catch (error) {
      return { profilePath, removed: false, error: error.message };
    }
  }
}

export async function loadRuntimeProfileDocuments(profile, mode) {
  if (!profile?.profileDir || mode === 'learn') {
    return {
      seccomp: null,
      docker: null,
    };
  }
  const [seccomp, docker] = await Promise.all([
    fs.readFile(profile.seccompProfile, 'utf8').then(JSON.parse),
    fs.readFile(profile.dockerProfile, 'utf8').then(JSON.parse),
  ]);
  return {
    seccomp: seccompForMode(seccomp, mode),
    docker,
  };
}

function assertPairDockerConformance(runnerSpec, dockerArtifact, context) {
  const errors = [];
  const artifactValidation = validateDockerArtifact(dockerArtifact);
  if (!artifactValidation.valid) errors.push(...artifactValidation.errors);
  if (!context?.roleBinding || !context.policy || !context.paths
      || typeof context.workspace !== 'string' || typeof context.pairId !== 'string' || !context.pairId) {
    throw new Error('runtime Docker pair conformance requires trusted daemon role context');
  }
  const contract = pairedDockerContract(context.roleBinding, context.policy, dockerArtifact.spec?.agentMounts);
  assertRoleBinding(dockerArtifact.spec?.roleBinding, contract.roleBinding);
  if (servicePairDigest(dockerArtifact.spec.servicePairPolicy) !== contract.roleBinding.pairDigest
      || context.role !== contract.roleBinding.role) errors.push('exact paired role policy');
  const policy = contract.servicePairPolicy;
  const service = context.role === 'service';
  const limits = contract.resources;
  const host = runnerSpec.HostConfig || {};
  const labels = runnerSpec.Labels || {};
  const safePath = value => typeof value === 'string' && path.isAbsolute(value)
    && path.normalize(value) === value && !/[:,\r\n\0]/.test(value);
  if (!safePath(context.workspace)
      || crypto.createHash('sha256').update(context.workspace).digest('hex') !== policy.workspace.key) {
    errors.push('exact workspace identity');
  }
  for (const key of ['state', 'broker', 'client', 'collab']) {
    if (!safePath(context.paths[key]) || path.basename(context.paths[key]) !== key) errors.push('private pair source paths');
  }
  if (new Set(Object.values(context.paths).map(value => path.dirname(value))).size !== 1) errors.push('private pair directory');
  if (labels['io.notty.guard.managed'] !== 'true' || labels['io.notty.guard.workload'] !== policy.workload
      || labels['io.notty.pair.id'] !== context.pairId || labels['io.notty.pair.role'] !== context.role
      || labels['io.notty.pair.workspace'] !== context.workspace
      || labels['io.notty.pair.policy'] !== contract.roleBinding.pairDigest) errors.push('exact paired role labels');
  if (runnerSpec.Image !== policy.roles[context.role].imageDigest) errors.push('pinned role image');
  if (runnerSpec.WorkingDir !== (service ? '/app' : policy.roles.workload.workingDirectory)) errors.push('role working directory');
  const substitutions = { '{workdir}': context.workspace, '{pair_state}': context.paths.state,
    '{pair_broker}': context.paths.broker, '{pair_collab}': context.paths.collab, '{pair_client}': context.paths.client };
  const expectedBinds = contract.bindMounts.map(mount =>
    `${substitutions[mount.source] || mount.source}:${substitutions[mount.target] || mount.target}:${mount.mode}`);
  const agentMounts = context.agentMounts || [];
  if (stableStringify(normalizeDockerAgentMounts(agentMounts, context.role, policy.workload))
      !== stableStringify(contract.agentMounts)) errors.push('exact compiled agent-state grant');
  const pairDirectory = path.dirname(context.paths.state);
  const pairStorage = path.basename(path.dirname(pairDirectory)) === 'service-pairs'
    ? path.dirname(pairDirectory) : pairDirectory;
  for (const mount of contract.agentMounts.flatMap(entry => [entry, ...(entry.policy?.resources || [])])) {
    if (mount.source === pairStorage || mount.source.startsWith(`${pairStorage}/`)
        || pairStorage.startsWith(`${mount.source}/`)) errors.push('agent-state grant aliases private service storage');
  }
  if (context.resolverConfigPath) {
    if (!safePath(context.resolverConfigPath)) errors.push('exact managed resolver');
    else expectedBinds.push(`${context.resolverConfigPath}:/etc/resolv.conf:ro`);
  }
  if (new Set(expectedBinds.map(value => value.split(':')[1])).size !== expectedBinds.length
      || stableStringify([...(host.Binds || [])].sort()) !== stableStringify(expectedBinds.sort())
      || (host.Mounts || []).length || (host.VolumesFrom || []).length || Object.keys(runnerSpec.Volumes || {}).length) {
    errors.push('exact paired role bind mounts');
  }
  if (host.ReadonlyRootfs !== true || host.Privileged || (host.CapAdd || []).length
      || stableStringify(host.CapDrop) !== stableStringify(['ALL']) || (host.Devices || []).length
      || (host.DeviceRequests || []).length || host.PublishAllPorts || Object.keys(host.PortBindings || {}).length
      || (host.PidMode && host.PidMode !== 'private') || (host.IpcMode && host.IpcMode !== 'private')
      || (host.UTSMode && host.UTSMode !== 'private') || host.CgroupnsMode !== 'private') {
    errors.push('separate unprivileged role namespaces');
  }
  const security = host.SecurityOpt || [];
  if (security.length !== 3 || !security.includes('no-new-privileges:true')
      || security.filter(value => value.startsWith('seccomp=') && value !== 'seccomp=unconfined').length !== 1
      || security.filter(value => value.startsWith('apparmor=') && value !== 'apparmor=unconfined').length !== 1) {
    errors.push('exact native security profile attachments');
  }
  if (typeof host.NetworkMode !== 'string' || !host.NetworkMode.startsWith('nosh-guard-')
      || !String(dockerArtifact.spec.network || '').startsWith('nosh-guard')) errors.push('managed per-role network');
  if (host.Memory !== limits.memoryBytes || host.MemorySwap !== limits.memoryBytes
      || host.NanoCpus !== limits.nanoCpus || host.PidsLimit !== limits.pids) errors.push('exact role resource limits');
  const user = /^(\d+):(\d+)$/.exec(runnerSpec.User || '');
  if (!user || user[1] === '0' || user[2] === '0') errors.push('non-root role user');
  const expectedTmpfs = { '/run': `rw,nosuid,nodev,noexec,size=${64 * 1024 * 1024}`,
    '/tmp': `rw,nosuid,nodev,noexec,size=${limits.tmpBytes}`,
    [RUNNER_RUNTIME_HOME]: `rw,nosuid,nodev,noexec,size=${limits.tmpBytes},mode=0700,uid=${user?.[1]},gid=${user?.[2]}` };
  if (stableStringify(host.Tmpfs) !== stableStringify(expectedTmpfs)) errors.push('exact role scratch mounts');
  if (errors.length) throw new Error(`runtime Docker request does not conform to approved paired artifact: ${errors.join(', ')}`);
}

export function assertDockerArtifactConformance(runnerSpec, dockerArtifact, pairContext = null) {
  if (!dockerArtifact) {
    return;
  }
  if (pairContext || dockerArtifact.spec?.roleBinding !== undefined
      || runnerSpec.Labels?.['io.notty.pair.role'] !== undefined) {
    assertPairDockerConformance(runnerSpec, dockerArtifact, pairContext);
    return;
  }
  const policy = dockerArtifact.spec;
  const host = runnerSpec.HostConfig;
  const errors = [];
  if (policy?.readOnlyRootfs !== host.ReadonlyRootfs) {
    errors.push('read-only root filesystem');
  }
  if (policy?.pidsLimit !== host.PidsLimit) {
    errors.push('PID limit');
  }
  if (
    !Array.isArray(host.CapDrop) ||
    !host.CapDrop.includes('ALL') ||
    (policy?.capabilities?.add || []).length ||
    (host.CapAdd || []).length
  ) {
    errors.push('capability set');
  }
  if (!host.SecurityOpt.includes('no-new-privileges:true')) {
    errors.push('no-new-privileges');
  }
  if (!host.SecurityOpt.some((entry) => entry.startsWith('seccomp='))) {
    errors.push('seccomp attachment');
  }
  if (!host.SecurityOpt.some((entry) => entry.startsWith('apparmor='))) {
    errors.push('AppArmor attachment');
  }
  if (
    typeof host.NetworkMode !== 'string' ||
    !host.NetworkMode.startsWith('nosh-guard-') ||
    dockerArtifact.spec?.network === 'none' ||
    !String(dockerArtifact.spec?.network || '').startsWith('nosh-guard')
  ) {
    errors.push('managed per-run network');
  }
  const expectedWorkspaceBind =
    `${runnerSpec.WorkingDir}:${runnerSpec.WorkingDir}:rw`;
  const binds = Array.isArray(host.Binds) ? host.Binds : [];
  const authBind = typeof binds[1] === 'string'
    ? binds[1].match(/^([^:]+):\/var\/lib\/notty-auth:rw$/)
    : null;
  const resolverBind = typeof binds[2] === 'string'
    ? binds[2].match(/^([^:]+):\/etc\/resolv\.conf:ro$/)
    : null;
  const resolverBindValid = binds.length === 2 || (
    binds.length === 3
    && resolverBind
    && resolverBind[1].startsWith('/')
  );
  const writableMounts = dockerArtifact.spec?.writableMounts;
  if (
    binds[0] !== expectedWorkspaceBind ||
    !authBind ||
    !authBind[1].startsWith('/') ||
    !resolverBindValid ||
    writableMounts?.length !== 2 ||
    writableMounts[0]?.source !== '{workdir}' ||
    writableMounts[0]?.target !== '{workdir}' ||
    writableMounts[0]?.mode !== 'rw' ||
    writableMounts[0]?.purpose !== 'coding-agent-workspace' ||
    writableMounts[1]?.source !== '{auth_state}' ||
    writableMounts[1]?.target !== '/var/lib/notty-auth' ||
    writableMounts[1]?.mode !== 'rw' ||
    writableMounts[1]?.purpose !== 'notty-auth-state'
  ) {
    errors.push('exact writable workspace and auth-state mounts');
  }
  if (errors.length) {
    throw new Error(
      `runtime Docker request does not conform to approved artifact: ${errors.join(
        ', ',
      )}`,
    );
  }
}
