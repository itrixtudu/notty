import { startManagedBurpCapture, listManagedBurpCaptures, readManagedBurpCapture, openManagedBurpCapture, stopManagedBurpCapture, finishManagedBurpProfile, checkManagedBurpCaptures } from './burp-capture-manager.js';
import { OrdinaryInspection } from './ordinary-inspection.js';
import { applyToolEnvironment, verifyToolEnvironment } from './tool-policy.js';
import { workloadName, validateAgentMounts, verifyLiveAgentMounts, sameAgentMounts, reserveCodexProfile } from './workload.js';
import crypto from 'node:crypto';
import { spawn } from 'node:child_process';
import fs from 'node:fs/promises';
import os from 'node:os';
import net from 'node:net';
import path from 'node:path';
import { constants as fsConstants, readlinkSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

import { AdapterController } from './adapters.js';
import {
  verifyArtifactSet,
  verifyCandidateArtifactSet,
} from './approval.js';
import {
  DEFAULT_DOCKER_SOCKET,
  EGRESS_SECURITY_MODES,
  GUARD_LABEL_PREFIX,
  SECURITY_MODES,
} from './constants.js';
import {
  DockerClient,
  sanitizeDockerRuntimeLogTail,
} from './docker-client.js';
import { EgressManager } from './egress-manager.js';
import {
  startManagedHttpCapture,
  stopManagedHttpCapture,
  cleanupManagedHttpCaptureCa,
  cleanupManagedHttpCaptureContainer,
  managedHttpRuntimeOptions,
} from './http-capture-manager.js';
import { EbpfActivationStore } from './ebpf-activation-store.js';
import { WorkspaceMaintenance } from './workspace-maintenance.js';
import {
  EBPF_EGRESS_CAPABILITIES,
  EBPF_EGRESS_BACKEND_ABI,
  EBPF_PLATFORM_CONTAINMENT,
  EbpfEgressBackend,
} from './enforcement-backend.js';
import { finalizeRunEvidence } from './evidence-finalizer.js';
import { AuditLedger } from './audit-ledger.js';
import { importNetworkEvidence } from './audit-network-evidence.js';
import { listRuntimeInspections, pruneRuntimeInspectionArtifacts, runtimeCaptureAction } from './runtime-inspection-evidence.js';
import { listenAuditServer } from './audit-server.js';
import { ExecutableBaselineStore } from './executable-baseline.js';
import { assertHealthForMode, collectGuardHealth } from './health.js';
import {
  assertDockerArtifactConformance,
  HostProfileLoader,
  loadRuntimeProfileDocuments,
  renderAppArmorProfile,
  snapshotRuntimeArtifacts,
} from './host-profiles.js';
import {
  assertRunnerImageAbi,
  buildRunnerSpec,
  installAuditCapability,
  installHttpCaptureCapability,
  normalizeApplicationLaunch,
  summarizeRunnerSpec,
  verifyAndRemoveAuditCapability,
} from './runner-spec.js';
import { renderApprovedTetragonPolicy } from './runtime-artifacts.js';
import { GuardStateStore } from './state-store.js';
import { normalizeGatewayPublicOrigin } from './proxy-contract.js';
import {
  EGRESS_BUNDLE_FILES,
  verifyEgressApprovalBundle,
  verifyEgressCandidateBundle,
} from './net-profile-store.js';
import { stableStringify } from '../guard/stable.js';
import { normalizeGuardGatewayPeerIp } from '../guardGatewayAuth.js';
import { assertRoleBinding, normalizePairSubject } from '../guard/service-pair.js';
import { pairControl } from './pair-control.js';
import {
  GUARD_PAIR_ACTION, GUARD_PAIR_ROLE, assertPairNamespaces,
  pairRuntimeBinding, pairRuntimeRecord, startServicePair,
} from './service-pair-runtime.js';

const FULL_RUNTIME_PROFILE_MODES = new Set(['audit', 'enforce']);
const PRE_NETWORK_FAILURE_CODES = new Set([
  'GUARD_EBPF_ACTIVATION_BUSY',
  'GUARD_EBPF_ACTIVATION_REQUIRED',
  'GUARD_EBPF_EGRESS_BACKEND_FAILED',
  'GUARD_EBPF_EGRESS_BACKEND_UNHEALTHY',
  'GUARD_EGRESS_IMAGE_ABI_MISMATCH',
  'GUARD_EGRESS_IMAGE_MISSING',
  'GUARD_RUNNER_IMAGE_ABI_MISMATCH',
]);
const SCOPED_EGRESS_MODES = new Set(EGRESS_SECURITY_MODES);
const NON_LIVE_RUNTIME_STATUSES = new Set([
  'removed',
  'stopped',
  // Older retained runtime records used these terminal spellings.
  'complete',
  'completed',
]);
const DEFAULT_AUDIT_SOCKET_DIR = '/run/nosh-guard/audit';
const AUDIT_SOCKET_MODE = 0o660;
const CODEX_AUDIT_COLLECTOR = fileURLToPath(
  new URL('../../scripts/nosh-audit-codex.mjs', import.meta.url),
);
const MAX_COLLECTOR_ERROR_BYTES = 8 * 1024;
const MAX_COLLECTOR_READY_BYTES = 4 * 1024;
const DEFAULT_COLLECTOR_READY_TIMEOUT_MS = 30_000;
const CODEX_AUDIT_READY_KIND = 'NoshCodexAuditCollectorReady';
const AUDIT_PRODUCER_TOKEN_ENV = 'NOSH_AUDIT_PRODUCER_TOKEN';
const HTTP_CAPTURE_SCRIPTS = fileURLToPath(new URL('../../scripts/', import.meta.url));
const HTTP_CAPTURE_PROVENANCE_GAP = 'managed HTTP origin route lacks independent L4 provenance';

function auditSocketName(runId) {
  return `${crypto.createHash('sha256').update(runId).digest('hex')}.sock`;
}

function defaultAuditSocketDirectory(stateDir) {
  if (typeof process.geteuid !== 'function' || process.geteuid() === 0) {
    return DEFAULT_AUDIT_SOCKET_DIR;
  }
  const identity = crypto.createHash('sha256')
    .update(path.resolve(stateDir || process.cwd()))
    .digest('hex')
    .slice(0, 12);
  return path.join(os.tmpdir(), `nosh-guard-audit-${identity}`);
}

function auditBoundRun(run) {
  return Boolean(
    run?.runId
    && /^[a-f0-9]{64}$/.test(run.workspaceKey || '')
    && /^\d+$/.test(run.workspaceIdentity?.dev || '')
    && /^\d+$/.test(run.workspaceIdentity?.ino || ''),
  );
}

async function verifyAuditWorkspaceBinding(run) {
  if (!auditBoundRun(run) || typeof run.workdir !== 'string') {
    const error = new Error('Guard run is missing its audit workspace binding');
    error.code = 'AUDIT_RUN_BINDING_MISSING';
    throw error;
  }
  const canonical = await fs.realpath(path.resolve(run.workdir));
  const stat = await fs.stat(canonical, { bigint: true });
  const workspaceKey = crypto.createHash('sha256').update(canonical).digest('hex');
  if (
    !stat.isDirectory()
    || canonical !== run.workdir
    || workspaceKey !== run.workspaceKey
    || String(stat.dev) !== run.workspaceIdentity.dev
    || String(stat.ino) !== run.workspaceIdentity.ino
  ) {
    const error = new Error('Guard audit workspace binding changed');
    error.code = 'AUDIT_WORKSPACE_CHANGED';
    throw error;
  }
  const uid = Number(stat.uid);
  const gid = Number(stat.gid);
  if (!Number.isSafeInteger(uid) || uid < 0 || !Number.isSafeInteger(gid) || gid < 0) {
    throw new Error('Guard audit workspace owner is invalid');
  }
  return { canonical, uid, gid };
}

async function closeHttpServer(server) {
  if (!server) return;
  server.closeAllConnections?.();
  await new Promise((resolve, reject) => {
    server.close((error) => {
      if (error && error.code !== 'ERR_SERVER_NOT_RUNNING') reject(error);
      else resolve();
    });
  });
}

function runnerEnvironment(spec) {
  return new Map((spec?.Env || []).flatMap((entry) => {
    const separator = entry.indexOf('=');
    return separator === -1
      ? []
      : [[entry.slice(0, separator), entry.slice(separator + 1)]];
  }));
}

function codexHomeSource(spec) {
  const codexHome = runnerEnvironment(spec).get('CODEX_HOME');
  if (!codexHome) return null;
  const bind = (spec?.HostConfig?.Binds || []).find((entry) => {
    const fields = entry.split(':');
    return fields.length === 3 && fields[1] === codexHome;
  });
  return bind ? bind.split(':', 1)[0] : null;
}

function appendBoundedError(current, chunk) {
  const combined = Buffer.concat([current, chunk]);
  return combined.length <= MAX_COLLECTOR_ERROR_BYTES
    ? combined
    : combined.subarray(combined.length - MAX_COLLECTOR_ERROR_BYTES);
}

export function validateCollectorReadiness(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new Error('Codex audit collector readiness must be a JSON object');
  }
  const keys = Object.keys(value).sort();
  const expectedKeys = [
    'cursorDurable',
    'kind',
    'ready',
    'schemaVersion',
    'stats',
  ];
  if (JSON.stringify(keys) !== JSON.stringify(expectedKeys)) {
    throw new Error('Codex audit collector readiness has an invalid schema');
  }
  if (
    value.schemaVersion !== 1
    || value.kind !== CODEX_AUDIT_READY_KIND
    || value.ready !== true
    || value.cursorDurable !== true
    || !value.stats
    || typeof value.stats !== 'object'
    || Array.isArray(value.stats)
  ) {
    throw new Error('Codex audit collector did not report durable readiness');
  }
  const statKeys = ['emitted', 'files', 'gaps', 'malformed', 'records'];
  if (JSON.stringify(Object.keys(value.stats).sort()) !== JSON.stringify(statKeys)) {
    throw new Error('Codex audit collector readiness stats have an invalid schema');
  }
  for (const key of statKeys) {
    if (!Number.isSafeInteger(value.stats[key]) || value.stats[key] < 0) {
      throw new Error(`Codex audit collector readiness stat ${key} is invalid`);
    }
  }
  return structuredClone(value);
}

function waitForCollectorReadiness(collector, timeoutMs) {
  const { child } = collector;
  return new Promise((resolve, reject) => {
    let buffer = Buffer.alloc(0);
    let settled = false;
    let timer;
    const cleanupStartupListeners = () => {
      clearTimeout(timer);
      child.off('error', onError);
      child.off('exit', onExit);
      child.stdout?.off('end', onEnd);
    };
    const fail = (error) => {
      if (settled) return;
      settled = true;
      cleanupStartupListeners();
      child.stdout?.off('data', onData);
      error.code ||= 'AUDIT_COLLECTOR_NOT_READY';
      reject(error);
    };
    const onError = (error) => fail(error);
    const onExit = (exitCode, exitSignal) => fail(new Error(
      `Codex audit collector exited before readiness with ${
        exitSignal || `status ${exitCode}`
      }`,
    ));
    const onEnd = () => fail(new Error(
      'Codex audit collector closed stdout before readiness',
    ));
    const onData = (chunk) => {
      if (settled) {
        if (!chunk.length || collector.protocolError) return;
        collector.protocolError = new Error(
          'Codex audit collector wrote extra stdout after readiness',
        );
        collector.stderr = appendBoundedError(
          collector.stderr,
          Buffer.from(`${collector.protocolError.message}\n`),
        );
        child.kill('SIGTERM');
        return;
      }
      buffer = Buffer.concat([buffer, chunk]);
      if (buffer.length > MAX_COLLECTOR_READY_BYTES) {
        fail(new Error('Codex audit collector readiness exceeded 4 KiB'));
        return;
      }
      const newline = buffer.indexOf(0x0a);
      if (newline === -1) return;
      if (newline !== buffer.length - 1) {
        fail(new Error('Codex audit collector wrote extra startup output'));
        return;
      }
      let document;
      try {
        document = validateCollectorReadiness(
          JSON.parse(buffer.subarray(0, newline).toString('utf8')),
        );
      } catch (error) {
        fail(error);
        return;
      }
      settled = true;
      collector.ready = true;
      collector.readiness = document;
      cleanupStartupListeners();
      resolve(document);
    };
    child.once('error', onError);
    child.once('exit', onExit);
    child.stdout?.once('end', onEnd);
    child.stdout?.on('data', onData);
    timer = setTimeout(() => {
      fail(new Error(
        `Codex audit collector did not become ready within ${timeoutMs}ms`,
      ));
    }, timeoutMs);
    timer.unref?.();
    if (child.exitCode !== null || child.signalCode !== null) {
      onExit(child.exitCode, child.signalCode);
    }
  });
}

function platformContainmentCidrs(allocation) {
  if (!allocation?.dockerGateway || !allocation?.dockerGatewayIpv6) {
    throw new Error(
      'scoped egress network is missing its exact Docker bridge gateways',
    );
  }
  return [
    `${allocation.dockerGateway}/32`,
    `${allocation.dockerGatewayIpv6}/128`,
  ];
}

export function guardGatewayPeerIpForTopology(allocation, scopedEgress) {
  if (typeof scopedEgress !== 'boolean') {
    throw new TypeError('Guard runner topology selection must be explicit');
  }
  const field = scopedEgress ? 'dockerGateway' : 'egressGateway';
  const configured = allocation?.[field];
  const normalized = normalizeGuardGatewayPeerIp(configured);
  if (normalized === null || normalized !== configured) {
    throw new Error(
      `Guard ${scopedEgress ? 'scoped' : 'managed'} runner network is missing its exact gateway peer IP`,
    );
  }
  return normalized;
}

export function runReservesCgroupNamespace(run) {
  if (!run || typeof run !== 'object' || Array.isArray(run)) return true;
  // An explicit removal attestation is stronger than the historical status;
  // failed/quarantined records can remain for evidence after Docker removal.
  if (run.containerRemoved === true || run.status === 'removed') return false;
  // A paused or quarantined container may still own every recorded namespace.
  // Unknown and non-terminal states also reserve by default below.
  if (
    run.containerPaused === true
    || run.quarantineActive === true
    || run.status === 'quarantined'
  ) {
    return true;
  }
  return !NON_LIVE_RUNTIME_STATUSES.has(run.status);
}

function egressApprovalHash(verification) {
  return (
    verification?.approval?.contentHash ||
    verification?.approvalHash ||
    null
  );
}

function serializedDocument(document) {
  return `${stableStringify(document, 2)}\n`;
}

function hashDocument(source) {
  return `sha256:${crypto.createHash('sha256').update(source).digest('hex')}`;
}

function scopedWorkspaceKey(workspace) {
  return crypto.createHash('sha256').update(workspace.canonicalPath).digest('hex');
}

async function directoryIdentity(directory) {
  const stat = await fs.stat(directory, { bigint: true });
  if (!stat.isDirectory()) {
    throw new Error(`workspace is not a directory: ${directory}`);
  }
  return { dev: String(stat.dev), ino: String(stat.ino) };
}

async function canonicalWorkspaceIdentity(directory) {
  const canonicalPath = await fs.realpath(path.resolve(directory));
  return {
    canonicalPath,
    ...await directoryIdentity(canonicalPath),
  };
}

export async function assertWorkspaceMountIdentity(options) {
  if (!Number.isSafeInteger(options?.initPid) || options.initPid <= 0) {
    throw new Error('runner init PID is unavailable for workspace verification');
  }
  const expected = options.expected;
  const host = await directoryIdentity(options.workdir);
  const mountedPath = path.join(
    '/proc',
    String(options.initPid),
    'root',
    options.workdir.replace(/^\/+/, ''),
  );
  const mounted = await directoryIdentity(mountedPath);
  if (
    !expected
    || host.dev !== expected.dev
    || host.ino !== expected.ino
    || mounted.dev !== expected.dev
    || mounted.ino !== expected.ino
  ) {
    const error = new Error(
      'runner workspace changed between identity capture and bind-mount admission',
    );
    error.code = 'GUARD_EGRESS_WORKSPACE_IDENTITY_CHANGED';
    throw error;
  }
  return { host, mounted };
}

export async function snapshotEgressProfile(options) {
  const { verification } = options;
  if (!verification?.ok) {
    throw new Error('cannot snapshot an unverified egress profile');
  }
  if (
    verification.policyHash !==
      verification.artifacts?.[EGRESS_BUNDLE_FILES.policy] ||
    (verification.approval &&
      verification.approvalHash !== verification.approval.contentHash)
  ) {
    const error = new Error(
      'verified egress bundle exposes inconsistent policy or approval hashes',
    );
    error.code = 'GUARD_EGRESS_SNAPSHOT_HASH_MISMATCH';
    throw error;
  }
  const documents = [
    {
      name: EGRESS_BUNDLE_FILES.profile,
      document: verification.profile,
      expectedHash: verification.artifacts?.[EGRESS_BUNDLE_FILES.profile],
    },
    {
      name: EGRESS_BUNDLE_FILES.policy,
      document: verification.policy,
      expectedHash: verification.artifacts?.[EGRESS_BUNDLE_FILES.policy],
    },
    {
      name: EGRESS_BUNDLE_FILES.manifest,
      document: verification.manifest,
      expectedHash: verification.manifestHash,
    },
  ];
  if (verification.approval) {
    documents.push({
      name: EGRESS_BUNDLE_FILES.approval,
      document: verification.approval,
      expectedHash: verification.approvalFileHash,
    });
  }
  if (options.mode === 'egress-enforce' && !verification.approval) {
    throw new Error('egress-enforce snapshot requires an approval document');
  }
  const files = {};
  const sources = new Map();
  for (const entry of documents) {
    const source = serializedDocument(entry.document);
    const hash = hashDocument(source);
    if (hash !== entry.expectedHash) {
      const error = new Error(
        `verified egress artifact changed before snapshot: ${entry.name}`,
      );
      error.code = 'GUARD_EGRESS_SNAPSHOT_HASH_MISMATCH';
      throw error;
    }
    sources.set(entry.name, source);
    files[entry.name] = {
      hash,
      bytes: Buffer.byteLength(source),
    };
  }
  const snapshotDir = path.join(options.evidenceDir, 'egress-profile-snapshot');
  await fs.mkdir(snapshotDir, { mode: 0o700 });
  for (const [name, source] of sources) {
    await fs.writeFile(path.join(snapshotDir, name), source, {
      flag: 'wx',
      mode: 0o600,
    });
  }
  const attestation = {
    apiVersion: 'notty.dev/v1alpha1',
    kind: 'NoshEgressRuntimeProfileSnapshot',
    capturedAt: new Date().toISOString(),
    runId: options.runId,
    mode: options.mode,
    revision: verification.revision,
    workspace: verification.workspace,
    workspaceKey: verification.workspaceKey,
    imageDigest: verification.imageDigest,
    profilePolicyHash: verification.policyHash,
    approvalHash: egressApprovalHash(verification),
    files,
  };
  const attestationPath = path.join(snapshotDir, 'attestation.json');
  await fs.writeFile(attestationPath, serializedDocument(attestation), {
    flag: 'wx',
    mode: 0o600,
  });
  return { snapshotDir, attestationPath, attestation };
}

function readNamespaceIdentities(pid) {
  if (!Number.isSafeInteger(pid) || pid <= 0) {
    return {};
  }
  const identities = {};
  for (const namespace of ['cgroup', 'mnt', 'net', 'pid', 'user']) {
    try {
      const identity = path.basename(
        // This is an intentionally synchronous read of five procfs symlinks during
        // the gated lifecycle. It keeps the identity snapshot internally coherent.
        readlinkSync(`/proc/${pid}/ns/${namespace}`),
      );
      identities[namespace] = identity.match(/\[(\d+)\]/)?.[1] || identity;
    } catch {
      identities[namespace] = null;
    }
  }
  return identities;
}

async function resolveCgroupTarget(pid) {
  if (!Number.isSafeInteger(pid) || pid <= 0) {
    throw new Error('runner init PID is unavailable for cgroup resolution');
  }
  const membership = await fs.readFile(`/proc/${pid}/cgroup`, 'utf8');
  const unified = membership
    .split(/\r?\n/)
    .map((line) => line.split(':'))
    .find(
      (parts) =>
        parts.length === 3 &&
        parts[0] === '0' &&
        parts[1] === '' &&
        parts[2].startsWith('/'),
    );
  if (!unified) {
    throw new Error('runner does not have a cgroup-v2 membership');
  }
  const cgroupRoot = await fs.realpath('/sys/fs/cgroup');
  const candidate = path.resolve(cgroupRoot, `.${unified[2]}`);
  const cgroupPath = await fs.realpath(candidate);
  const relative = path.relative(cgroupRoot, cgroupPath);
  if (!relative || relative.startsWith('..') || path.isAbsolute(relative)) {
    throw new Error('refusing the cgroup-v2 mount root or an escaped cgroup path');
  }
  const stat = await fs.stat(cgroupPath, { bigint: true });
  if (!stat.isDirectory()) {
    throw new Error('resolved runner cgroup is not a directory');
  }
  return {
    path: cgroupPath,
    id: stat.ino.toString(),
    membership: unified[2],
  };
}

function preferredImageReference(image, imageInfo) {
  if (image.includes('@sha256:')) {
    return image;
  }
  const repoDigest = (imageInfo?.RepoDigests || [])[0];
  return repoDigest || imageInfo?.Id || image;
}

function artifactContext(profileDir) {
  if (!profileDir) {
    return {
      profileDir: '',
      tetragonPolicy: '',
      seccompProfile: '',
      apparmorProfile: '',
      dockerProfile: '',
      networkPolicy: '',
    };
  }
  const resolved = path.resolve(profileDir);
  return {
    profileDir: resolved,
    tetragonPolicy: path.join(resolved, 'tetragon.yaml'),
    seccompProfile: path.join(resolved, 'seccomp.json'),
    apparmorProfile: path.join(resolved, 'apparmor.profile'),
    dockerProfile: path.join(resolved, 'docker.json'),
    networkPolicy: path.join(resolved, 'network-policy.yaml'),
  };
}

async function existingPath(filePath) {
  if (!filePath) {
    return '';
  }
  try {
    await fs.access(filePath);
    return filePath;
  } catch {
    return '';
  }
}

function requiredAdapterFailures(results) {
  return results.filter((result) => result.required && !result.ok);
}

function criticalCleanupFailures(results) {
  return results.filter(
    (result) =>
      result.cleanupCritical === true &&
      result.cleanupOk === false,
  );
}

function currentNamespaceIdentity(namespace) {
  const identity = path.basename(readlinkSync(`/proc/self/ns/${namespace}`));
  return identity.match(/\[(\d+)\]/)?.[1] || identity;
}

function identityMismatch(detail) {
  const error = new Error(`runner runtime identity mismatch: ${detail}`);
  error.code = 'GUARD_RUNTIME_IDENTITY_MISMATCH';
  return error;
}

function boundedRuntimeStateString(value, maxLength) {
  if (typeof value !== 'string') {
    return null;
  }
  return value
    .replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '\ufffd')
    .slice(0, maxLength);
}

export function sanitizeStoppedRuntimeState(state) {
  if (!state || typeof state !== 'object' || Array.isArray(state)) {
    return null;
  }
  return {
    ExitCode: Number.isSafeInteger(state.ExitCode) ? state.ExitCode : null,
    Error: boundedRuntimeStateString(state.Error, 4096),
    OOMKilled: typeof state.OOMKilled === 'boolean' ? state.OOMKilled : null,
    Dead: typeof state.Dead === 'boolean' ? state.Dead : null,
    StartedAt: boundedRuntimeStateString(state.StartedAt, 128),
    FinishedAt: boundedRuntimeStateString(state.FinishedAt, 128),
  };
}

function stoppedRuntimeStateSummary(state) {
  const details = [];
  if (Number.isSafeInteger(state?.ExitCode)) {
    details.push(`exit code ${state.ExitCode}`);
  }
  if (typeof state?.OOMKilled === 'boolean') {
    details.push(`OOMKilled=${state.OOMKilled}`);
  }
  if (typeof state?.Error === 'string' && state.Error.length > 0) {
    const dockerError = state.Error.length > 512
      ? `${state.Error.slice(0, 511)}\u2026`
      : state.Error;
    details.push(`Docker error: ${JSON.stringify(dockerError)}`);
  }
  return details.length ? ` (${details.join('; ')})` : '';
}

function stoppedRuntimeLogSummary(runtimeLogTail) {
  const line = runtimeLogTail?.text
    ?.split('\n')
    .findLast((entry) => entry.trim().length > 0);
  if (!line) {
    return '';
  }
  const concise = line.length > 256
    ? `${line.slice(0, 255)}\u2026`
    : line;
  return `; container log: ${JSON.stringify(concise)}`;
}

function assertSameIdentity(expected, actual, label) {
  if (!expected || !actual || expected !== actual) {
    throw identityMismatch(
      `${label} changed from ${expected || 'unavailable'} to ${
        actual || 'unavailable'
      }`,
    );
  }
}

function cleanupFailure(name, error) {
  return {
    name,
    cleanupCritical: true,
    cleanupOk: false,
    error: error?.message || String(error),
  };
}

async function createAuthDirectory(directoryPath) {
  try {
    await fs.mkdir(directoryPath, { mode: 0o700 });
    return true;
  } catch (error) {
    if (error.code === 'EEXIST') {
      return false;
    }
    throw error;
  }
}

async function verifyAuthDirectory(directoryPath, options) {
  let handle;
  try {
    handle = await fs.open(
      directoryPath,
      fsConstants.O_RDONLY
        | (fsConstants.O_DIRECTORY || 0)
        | (fsConstants.O_NOFOLLOW || 0),
    );
  } catch (error) {
    if (error?.code === 'ELOOP' || error?.code === 'ENOTDIR') {
      throw new Error(`${options.label} must be a real directory`, {
        cause: error,
      });
    }
    throw error;
  }
  try {
    const before = await handle.stat();
    if (!before.isDirectory()) {
      throw new Error(`${options.label} must be a real directory`);
    }
    if (options.created) {
      if (before.uid !== options.uid || before.gid !== options.gid) {
        await handle.chown(options.uid, options.gid);
      }
      if ((before.mode & 0o7777) !== 0o700) {
        await handle.chmod(0o700);
      }
    }
    const after = await handle.stat();
    const current = await fs.lstat(directoryPath);
    if (
      current.isSymbolicLink()
      || !current.isDirectory()
      || current.dev !== after.dev
      || current.ino !== after.ino
    ) {
      throw new Error(`${options.label} changed during validation`);
    }
    if (after.uid !== options.uid || after.gid !== options.gid) {
      throw new Error(
        `${options.label} must be owned by uid ${options.uid} and gid ${options.gid}`,
      );
    }
    if ((after.mode & 0o7777) !== 0o700) {
      throw new Error(`${options.label} must have mode 0700`);
    }
  } finally {
    await handle.close();
  }
}

export async function prepareRunnerAuthState(stateRoot, workdir) {
  const workspacePath = await fs.realpath(workdir);
  const identity = await fs.stat(workspacePath);
  const workspaceId = crypto.createHash('sha256').update(workspacePath).digest('hex').slice(0, 32);
  const authRoot = path.join(stateRoot, 'auth');
  const authStateDir = path.join(authRoot, workspaceId);
  const daemonUid = typeof process.geteuid === 'function'
    ? process.geteuid()
    : (await fs.stat(stateRoot)).uid;
  const daemonGid = typeof process.getegid === 'function'
    ? process.getegid()
    : (await fs.stat(stateRoot)).gid;
  const authRootCreated = await createAuthDirectory(authRoot);
  await verifyAuthDirectory(authRoot, {
    created: authRootCreated,
    uid: daemonUid,
    gid: daemonGid,
    label: 'guard auth state root',
  });
  const authStateCreated = await createAuthDirectory(authStateDir);
  await verifyAuthDirectory(authStateDir, {
    created: authStateCreated,
    uid: identity.uid,
    gid: identity.gid,
    label: 'guard workspace auth state',
  });
  return authStateDir;
}

function httpCaptureCleanupPending(run) {
  return Boolean((run.httpCaptureSession && !run.httpCaptureSession.stopped)
    || run.httpCaptureSession?.caCleanupPending
    || run.httpCaptureCleanupResources?.containerMayExist
    || run.httpCaptureCleanupResources?.caMayExist);
}

export function runtimeHttpProxyIpv4(allocation) {
  const runnerIp = allocation?.runnerIp;
  if (net.isIP(runnerIp || '') !== 4) {
    throw new Error('HTTP capture requires the exact allocated runner IPv4 address');
  }
  const octets = runnerIp.split('.').map(Number);
  // Guard's /29 allocation reserves +1 for the bridge and +3 for the runner.
  // The former gateway slot (+2) is free in the direct eBPF topology.
  if (octets[3] % 8 !== 3) {
    throw new Error('HTTP capture requires the deterministic Guard runner allocation');
  }
  octets[3] -= 1;
  const proxyIp = octets.join('.');
  if (proxyIp === allocation.dockerGateway || allocation.gatewayContainerId) {
    throw new Error('HTTP capture proxy address is reserved by another gateway');
  }
  return proxyIp;
}

export async function writeHttpCaptureOwner(session, owner) {
  if (process.geteuid?.() !== 0) {
    throw new Error('runtime HTTP capture owner records require root ownership');
  }
  const root = session.root;
  const stat = await fs.lstat(root);
  if (!path.isAbsolute(root) || await fs.realpath(root) !== root
      || !stat.isDirectory() || stat.isSymbolicLink() || stat.uid !== 0
      || (stat.mode & 0o7777) !== 0o700
      || !/^[A-Za-z0-9_.-]{1,128}$/.test(session.runId || '')
      || !['dev', 'run'].includes(session.phase)
      || session.flowPath !== path.join(root, 'flows.mitm')
      || session.debugPath !== path.join(root, 'debug.ndjson')
      || !Number.isSafeInteger(owner.uid) || owner.uid < 0
      || !Number.isSafeInteger(owner.gid) || owner.gid < 0) {
    throw new Error('runtime HTTP capture owner record has invalid private capture identity');
  }
  const file = path.join(root, 'capture-owner.json');
  const handle = await fs.open(file,
    fsConstants.O_WRONLY | fsConstants.O_CREAT | fsConstants.O_EXCL | fsConstants.O_NOFOLLOW, 0o600);
  try {
    await handle.chown(0, 0);
    await handle.chmod(0o600);
    await handle.writeFile(`${JSON.stringify({
      schemaVersion: 1,
      runId: session.runId,
      phase: session.phase,
      ownerUid: owner.uid,
      ownerGid: owner.gid,
      flowPath: session.flowPath,
      metadataPath: session.debugPath,
    }, null, 2)}\n`);
    await handle.sync();
  } finally {
    await handle.close();
  }
  const directory = await fs.open(root, fsConstants.O_RDONLY | fsConstants.O_DIRECTORY | fsConstants.O_NOFOLLOW);
  try {
    await directory.sync();
  } finally {
    await directory.close();
  }
  return file;
}

export class GuardService {
  constructor(options = {}) {
    this.gatewayPublicOrigin = options.gatewayPublicOrigin
      ? normalizeGatewayPublicOrigin(options.gatewayPublicOrigin).origin
      : null;
    this.docker = options.docker || new DockerClient(options.dockerOptions);
    this.httpCaptureManager = options.httpCaptureManager || {
      start: startManagedHttpCapture,
      stop: stopManagedHttpCapture,
      cleanupCa: cleanupManagedHttpCaptureCa,
      runtimeOptions: managedHttpRuntimeOptions,
    };
    this.store = options.store || new GuardStateStore(options.stateDir);
    this.ordinaryInspection = new OrdinaryInspection(this);
    const stateDir = options.stateDir || this.store.root;
    this.workspaceMaintenance = options.workspaceMaintenance || new WorkspaceMaintenance(stateDir);
    this.auditExplicitlyDisabled = options.auditLedger === null;
    this.auditLedger = options.auditLedger === undefined
      && typeof this.store?.root === 'string'
      && typeof this.store?.readRun === 'function'
      ? new AuditLedger({
          stateDir: this.store.root,
          runResolver: (runId) => this.store.readRun(runId),
        })
      : options.auditLedger || null;
    this.auditSocketDir = path.resolve(
      options.auditSocketDir || defaultAuditSocketDirectory(this.store.root),
    );
    this.auditServerFactory = options.listenAuditServer || listenAuditServer;
    this.auditServerStartTail = Promise.resolve();
    this.auditServers = new Map();
    this.auditProducerTokens = new Map();
    this.auditCollectors = new Map();
    this.auditCollectorReadyTimeoutMs = options.auditCollectorReadyTimeoutMs
      ?? DEFAULT_COLLECTOR_READY_TIMEOUT_MS;
    if (
      !Number.isSafeInteger(this.auditCollectorReadyTimeoutMs)
      || this.auditCollectorReadyTimeoutMs < 100
      || this.auditCollectorReadyTimeoutMs > 300_000
    ) {
      throw new TypeError(
        'auditCollectorReadyTimeoutMs must be between 100 and 300000',
      );
    }
    this.adapters =
      options.adapters ||
      new AdapterController({ configPath: options.adapterConfig });
    this.egress =
      options.egress ||
      new EgressManager({
        docker: this.docker,
        stateDir,
        image: options.egressImage,
        publicOrigin: this.gatewayPublicOrigin,
        ipv6RoutingProvider: options.ipv6RoutingProvider,
      });
    this.scopedEgress =
      options.scopedEgress ||
      new EbpfEgressBackend({
        networkManager: this.egress,
        stateDir,
        loaderPath: options.egressLoader,
        pinRoot: options.egressPinRoot,
        resolvers: options.egressResolvers,
      });
    this.resolveScopedEgressLoader =
      !options.scopedEgress
      && !options.egressLoader
      && this.adapters instanceof AdapterController;
    this.ebpfActivations = options.ebpfActivations || null;
    this.executableBaselines = options.executableBaselines
      || new ExecutableBaselineStore({ stateDir });
    this.ebpfDeploymentTrust = options.ebpfDeploymentTrust;
    this.healthProvider = options.healthProvider || collectGuardHealth;
    this.namespaceProvider = options.namespaceProvider || readNamespaceIdentities;
    this.cgroupProvider = options.cgroupProvider || resolveCgroupTarget;
    this.hostNamespaceProvider =
      options.hostNamespaceProvider || currentNamespaceIdentity;
    this.hostProfiles = options.hostProfiles || new HostProfileLoader();
    this.egressProfiles = options.egressProfiles || {
      verifyApproval: verifyEgressApprovalBundle,
      verifyCandidate: verifyEgressCandidateBundle,
    };
    this.workspaceMountVerifier =
      options.workspaceMountVerifier || assertWorkspaceMountIdentity;
    this.allowIncomplete = Boolean(options.allowIncomplete);
    this.pendingRunIdentities = new Set();
    this.pendingRunActions = new Set();
    this.pendingRunStarts = new Set();
    this.requiredAdapterExitFailures = new Map();
    this.guardGatewayKey = options.guardGatewayKey || null;
    if (this.guardGatewayKey !== null
      && !/^[A-Za-z0-9_-]{43}$/.test(this.guardGatewayKey)) {
      throw new TypeError('guardGatewayKey must be a 256-bit base64url secret');
    }
  }

  guardGatewayToken(runId) {
    if (!this.guardGatewayKey || typeof runId !== 'string' || !runId) {
      return null;
    }
    return crypto.createHmac('sha256', this.guardGatewayKey)
      .update(`notty-guard-gateway:${runId}`)
      .digest('base64url');
  }

  async initializeGuardGatewayKey() {
    if (this.guardGatewayKey) {
      return;
    }
    const keyPath = path.join(this.store.root, 'gateway-auth.key');
    const generated = crypto.randomBytes(32).toString('base64url');
    try {
      await fs.writeFile(keyPath, `${generated}\n`, {
        encoding: 'utf8',
        flag: 'wx',
        mode: 0o600
      });
    } catch (error) {
      if (error.code !== 'EEXIST') {
        throw error;
      }
    }
    const stat = await fs.lstat(keyPath);
    const currentUid = typeof process.geteuid === 'function' ? process.geteuid() : stat.uid;
    if (
      stat.isSymbolicLink()
      || !stat.isFile()
      || stat.nlink !== 1
      || stat.uid !== currentUid
      || (stat.mode & 0o7777) !== 0o600
    ) {
      throw new Error('Guard gateway authentication key is not a secure owner-only file');
    }
    const value = (await fs.readFile(keyPath, 'utf8')).trim();
    if (!/^[A-Za-z0-9_-]{43}$/.test(value)) {
      throw new Error('Guard gateway authentication key is corrupt');
    }
    this.guardGatewayKey = value;
  }

  async initialize() {
    await this.store.initialize();
    if (!this.auditLedger && !this.auditExplicitlyDisabled) {
      throw new Error('Guard audit ledger is unavailable');
    }
    await this.auditLedger?.initialize?.();
    await this.initializeGuardGatewayKey();
    // Existing scoped runs need their exact installed loader for recovery.
    // New ordinary inspection runs have no eBPF configuration dependency.
    if (this.resolveScopedEgressLoader && (await this.store.listRuns()).some(run =>
      SCOPED_EGRESS_MODES.has(run.mode) && !NON_LIVE_RUNTIME_STATUSES.has(run.status))) {
      await this.configureScopedLoader();
    }
    await Promise.all([
      this.egress.initialize(),
      this.scopedEgress.initialize(),
      this.ebpfActivations?.initialize(),
    ]);
    await this.recoverAuditState();
  }

  async configureScopedLoader() {
    if (this.resolveScopedEgressLoader) {
      const [healthLoader, attachLoader] = await Promise.all([
        this.adapters.configuredExecutable('nosh-egress', 'health'),
        this.adapters.configuredExecutable('nosh-egress', 'attach'),
      ]);
      if (healthLoader !== attachLoader) {
        throw new Error(
          'nosh-egress health and attach must use the same installed loader',
        );
      }
      this.scopedEgress.configureLoaderPath(healthLoader);
      this.resolveScopedEgressLoader = false;
    }
  }

  setAuditLedger(auditLedger) {
    if (!auditLedger || typeof auditLedger.append !== 'function') {
      throw new TypeError('Guard audit ledger must implement append');
    }
    if (
      this.auditLedger
      && this.auditLedger !== auditLedger
      && this.auditServers.size
    ) {
      throw new Error('cannot replace the audit ledger while runs are active');
    }
    this.auditLedger = auditLedger;
    this.auditExplicitlyDisabled = false;
    return auditLedger;
  }

  auditSocketPath(runId) {
    return path.join(this.auditSocketDir, auditSocketName(runId));
  }

  async listenRunAuditServer(options) {
    const prior = this.auditServerStartTail;
    let release;
    this.auditServerStartTail = new Promise((resolve) => {
      release = resolve;
    });
    await prior;
    try {
      return await this.auditServerFactory(options);
    } finally {
      release();
    }
  }

  async appendAuditEvent(runId, event = {}) {
    if (!this.auditLedger) {
      if (this.auditExplicitlyDisabled) return null;
      const error = new Error('Guard audit ledger is unavailable');
      error.code = 'AUDIT_UNAVAILABLE';
      throw error;
    }
    const run = await this.store.readRun(runId);
    return this.auditLedger.append({
      runId,
      ...(run.workspaceKey ? { workspaceKey: run.workspaceKey } : {}),
      source: event.source || 'guard.lifecycle',
      eventType: event.eventType,
      ...(event.observedAt ? { observedAt: event.observedAt } : {}),
      ...(event.sessionId ? { sessionId: event.sessionId } : {}),
      ...(event.turnId ? { turnId: event.turnId } : {}),
      ...(event.agentId ? { agentId: event.agentId } : {}),
      ...(event.traceId ? { traceId: event.traceId } : {}),
      payloadState: event.payloadState || 'captured',
      payload: event.payload ?? null,
    });
  }

  async startAuditCapability(run) {
    if (!this.auditLedger) {
      const error = new Error('Guard audit ledger is unavailable');
      error.code = 'AUDIT_UNAVAILABLE';
      throw error;
    }
    const identity = await verifyAuditWorkspaceBinding(run);
    const socketPath = this.auditSocketPath(run.runId);
    const hostProducerToken = crypto.randomBytes(32).toString('base64url');
    await this.appendAuditEvent(run.runId, {
      eventType: 'guard.run.preparing',
      payload: {
        mode: run.mode,
        workload: run.workload,
        auditRequired: true,
      },
    });
    let capability;
    try {
      capability = await this.listenRunAuditServer({
        auditLedger: this.auditLedger,
        runId: run.runId,
        workspaceKey: run.workspaceKey,
        socketPath,
        socketUid: identity.uid,
        socketGid: identity.gid,
        socketMode: AUDIT_SOCKET_MODE,
        hostProducerToken,
      });
      const trackedCapability = {
        ...capability,
        expectedUid: identity.uid,
        stopping: false,
      };
      this.auditServers.set(run.runId, trackedCapability);
      this.auditProducerTokens.set(run.runId, hostProducerToken);
      capability.server.once('close', () => {
        if (this.auditServers.get(run.runId) === trackedCapability) {
          this.auditServers.delete(run.runId);
        }
        this.auditProducerTokens.delete(run.runId);
        if (trackedCapability.stopping) return;
        void this.handleRequiredAdapterExit(run.runId, {
          name: 'audit-broker',
          required: true,
          ok: false,
          code: 'AUDIT_UNAVAILABLE',
          error: 'per-run audit server stopped unexpectedly',
          exitedAt: new Date().toISOString(),
        }).catch(() => {});
      });
      await this.appendAuditEvent(run.runId, {
        eventType: 'guard.audit.ready',
        payload: {
          required: true,
          socketTarget: '/run/nosh-audit.sock',
        },
      });
      return this.auditServers.get(run.runId);
    } catch (error) {
      if (capability?.server) {
        const tracked = this.auditServers.get(run.runId);
        if (tracked) tracked.stopping = true;
        await closeHttpServer(capability.server).catch(() => {});
      }
      this.auditServers.delete(run.runId);
      this.auditProducerTokens.delete(run.runId);
      await this.appendAuditEvent(run.runId, {
        eventType: 'guard.audit.unavailable',
        payloadState: 'redacted',
        payload: { error: error.message },
      }).catch(() => {});
      throw error;
    }
  }

  async startCodexAuditCollector(run, runnerSpec) {
    const codexHome = codexHomeSource(runnerSpec);
    if (!codexHome) {
      await this.appendAuditEvent(run.runId, {
        eventType: 'guard.codex.source-unavailable',
        payload: { reason: 'codex-home-not-mounted' },
      });
      return null;
    }
    const identity = await verifyAuditWorkspaceBinding(run);
    const workspace = identity.canonical;
    const cursorDir = path.join(this.store.root, 'audit-cursors');
    await fs.mkdir(cursorDir, { recursive: true, mode: 0o700 });
    const cursorDirStat = await fs.lstat(cursorDir);
    const daemonUid = typeof process.geteuid === 'function'
      ? process.geteuid()
      : cursorDirStat.uid;
    if (
      !cursorDirStat.isDirectory()
      || cursorDirStat.isSymbolicLink()
      || cursorDirStat.uid !== daemonUid
      || (cursorDirStat.mode & 0o7777) !== 0o700
    ) {
      throw new Error('audit cursor directory is not a private daemon directory');
    }
    const cursorPath = path.join(cursorDir, `${auditSocketName(run.runId)}.json`);
    const socketPath = this.auditSocketPath(run.runId);
    const hostProducerToken = this.auditProducerTokens.get(run.runId);
    if (!hostProducerToken) {
      const error = new Error('host Codex collector producer capability is unavailable');
      error.code = 'AUDIT_UNAVAILABLE';
      throw error;
    }
    const child = spawn(process.execPath, [
      CODEX_AUDIT_COLLECTOR,
      '--codex-home', codexHome,
      '--workspace', workspace,
      '--cursor', cursorPath,
      '--uid', String(identity.uid),
      '--parent-pid', String(process.pid),
      '--follow',
    ], {
      env: {
        NOSH_AUDIT_REQUIRED: 'true',
        NOSH_AUDIT_RUN_ID: run.runId,
        NOSH_AUDIT_SOCKET: socketPath,
        NOSH_AUDIT_WORKSPACE_KEY: run.workspaceKey,
        [AUDIT_PRODUCER_TOKEN_ENV]: hostProducerToken,
      },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    const collector = {
      child,
      codexHome,
      cursorPath,
      stderr: Buffer.alloc(0),
      ready: false,
      readiness: null,
      protocolError: null,
      stopping: false,
    };
    child.stderr?.on('data', (chunk) => {
      collector.stderr = appendBoundedError(collector.stderr, chunk);
    });
    child.once('exit', (exitCode, exitSignal) => {
      if (this.auditCollectors.get(run.runId) === collector) {
        this.auditCollectors.delete(run.runId);
      }
      if (collector.stopping) return;
      const detail = collector.stderr.toString('utf8').trim();
      void this.handleRequiredAdapterExit(run.runId, {
        name: 'codex-audit-collector',
        required: true,
        ok: false,
        code: 'AUDIT_COLLECTOR_EXITED',
        error: detail || `collector exited with ${exitSignal || `status ${exitCode}`}`,
        exitCode,
        exitSignal,
        exitedAt: new Date().toISOString(),
      }).catch(() => {});
    });
    this.auditCollectors.set(run.runId, collector);
    try {
      await new Promise((resolve, reject) => {
        const onSpawn = () => {
          child.off('error', onError);
          resolve();
        };
        const onError = (error) => {
          child.off('spawn', onSpawn);
          reject(error);
        };
        child.once('spawn', onSpawn);
        child.once('error', onError);
      });
      const readiness = await waitForCollectorReadiness(
        collector,
        this.auditCollectorReadyTimeoutMs,
      );
      await this.appendAuditEvent(run.runId, {
        eventType: 'guard.codex.collector-ready',
        payload: {
          sourceTrust: 'observed-mutable-source',
          expectedUid: String(identity.uid),
          cursorDurable: true,
          stats: readiness.stats,
        },
      });
    } catch (error) {
      await this.stopCodexAuditCollector(run.runId).catch(() => {});
      throw error;
    }
    return collector;
  }

  async stopCodexAuditCollector(runId) {
    const collector = this.auditCollectors.get(runId);
    if (!collector) return;
    collector.stopping = true;
    const { child } = collector;
    if (!Number.isSafeInteger(child.pid) || child.pid <= 0) {
      if (this.auditCollectors.get(runId) === collector) {
        this.auditCollectors.delete(runId);
      }
      return;
    }
    if (child.exitCode !== null || child.signalCode !== null) {
      if (this.auditCollectors.get(runId) === collector) {
        this.auditCollectors.delete(runId);
      }
      const detail = collector.stderr.toString('utf8').trim();
      const error = new Error(
        detail || `Codex audit collector exited before final scan with ${
          child.signalCode || `status ${child.exitCode}`
        }`,
      );
      error.code = 'AUDIT_COLLECTOR_FINAL_SCAN_FAILED';
      throw error;
    }
    const waitForExit = (timeoutMs) => new Promise((resolve) => {
      if (child.exitCode !== null || child.signalCode !== null) {
        resolve(true);
        return;
      }
      let timer;
      const onExit = () => {
        clearTimeout(timer);
        resolve(true);
      };
      child.once('exit', onExit);
      timer = setTimeout(() => {
        child.off('exit', onExit);
        resolve(false);
      }, timeoutMs);
      timer.unref?.();
    });
    child.kill('SIGTERM');
    let exited = await waitForExit(this.auditCollectorReadyTimeoutMs);
    if (!exited) {
      child.kill('SIGKILL');
      exited = await waitForExit(1_000);
    }
    if (!exited) {
      throw new Error(`Codex audit collector did not stop for run ${runId}`);
    }
    if (this.auditCollectors.get(runId) === collector) {
      this.auditCollectors.delete(runId);
    }
    if (child.exitCode !== 0 || child.signalCode !== null) {
      const detail = collector.stderr.toString('utf8').trim();
      const error = new Error(
        detail || `Codex audit collector stopped with ${
          child.signalCode || `status ${child.exitCode}`
        }`,
      );
      error.code = 'AUDIT_COLLECTOR_FINAL_SCAN_FAILED';
      throw error;
    }
  }

  async removeAuditSocket(socketPath, expectedUid = null) {
    try {
      const stat = await fs.lstat(socketPath);
      if (
        !stat.isSocket()
        || (expectedUid !== null && stat.uid !== expectedUid)
      ) {
        throw new Error(`refusing to remove untrusted audit socket: ${socketPath}`);
      }
      await fs.unlink(socketPath);
    } catch (error) {
      if (error.code !== 'ENOENT') throw error;
    }
  }

  async closeAuditCapability(run, event = null) {
    const runId = typeof run === 'string' ? run : run?.runId;
    if (!runId) return;
    let auditError = null;
    try {
      await this.stopCodexAuditCollector(runId);
    } catch (error) {
      auditError = error;
      if (typeof run !== 'object' || auditBoundRun(run)) {
        await this.appendAuditEvent(runId, {
          eventType: 'guard.codex.final-scan-failed',
          payloadState: 'redacted',
          payload: {
            code: error.code || null,
            error: error.message,
          },
        }).catch(() => {});
      }
    }
    if (event && (typeof run !== 'object' || auditBoundRun(run))) {
      try {
        await this.appendAuditEvent(runId, event);
      } catch (error) {
        auditError ||= error;
      }
    }
    const capability = this.auditServers.get(runId);
    if (capability) capability.stopping = true;
    let expectedUid = capability?.expectedUid ?? null;
    if (expectedUid === null && typeof run === 'object' && run?.workdir) {
      expectedUid = await fs.stat(run.workdir).then((stat) => stat.uid).catch(() => null);
    }
    try {
      await closeHttpServer(capability?.server);
      this.auditProducerTokens.delete(runId);
      await this.removeAuditSocket(
        capability?.socketPath || this.auditSocketPath(runId),
        expectedUid,
      );
      if (this.auditServers.get(runId) === capability) {
        this.auditServers.delete(runId);
      }
    } catch (error) {
      auditError ||= error;
    }
    if (auditError) throw auditError;
  }

  async importFinalizedNetworkEvidence(run, evidence) {
    if (!this.auditLedger) {
      if (this.auditExplicitlyDisabled) return null;
      throw new Error('Guard audit ledger is unavailable');
    }
    // Older retained test/daemon records can predate workspace binding. New
    // runs cannot reach Docker creation without this binding and are imported.
    if (!run?.workspaceKey || !run?.evidenceDir) return null;
    try {
      return await importNetworkEvidence({ auditLedger: this.auditLedger, run, evidence });
    } catch (error) {
      await this.appendAuditEvent(run.runId, {
        source: 'guard.network',
        eventType: 'network.capture.incomplete',
        payloadState: 'redacted',
        payload: {
          reason: 'evidence-import-failed',
          error: error?.message || String(error),
        },
      }).catch(() => {});
      throw error;
    }
  }

  verifyRunnerAuditCapability(run, inspected) {
    if (run?.audit?.required !== true) return inspected;
    const capability = this.auditServers.get(run.runId);
    if (!capability?.server?.listening) {
      const error = new Error('required per-run audit server is not listening');
      error.code = 'AUDIT_UNAVAILABLE';
      throw error;
    }
    if (
      run.audit.codexCollector?.required === true
      && !this.auditCollectors.has(run.runId)
    ) {
      const error = new Error('required Codex audit collector is not running');
      error.code = 'AUDIT_COLLECTOR_EXITED';
      throw error;
    }
    this.assertAuditCollectorStillRunning(run);
    return verifyAndRemoveAuditCapability(inspected, {
      socketPath: run.audit.socketPath,
      runId: run.runId,
      workspaceKey: run.workspaceKey,
    });
  }

  assertAuditCollectorStillRunning(run) {
    if (run?.audit?.codexCollector?.required !== true) return;
    const collector = this.auditCollectors.get(run.runId);
    if (
      !collector
      || collector.ready !== true
      || collector.protocolError
      || collector.child.exitCode !== null
      || collector.child.signalCode !== null
    ) {
      const error = new Error(
        collector?.protocolError?.message
          || 'required Codex audit collector is not ready',
      );
      error.code = 'AUDIT_COLLECTOR_EXITED';
      throw error;
    }
  }

  async recoverAuditState() {
    if (typeof this.store.listRuns !== 'function') {
      return [];
    }
    const recovered = [];
    for (const run of await this.store.listRuns()) {
      if (run.ordinaryInspection) {
        if (!['stopped','failed'].includes(run.status) || run.cleanupPending) {
          try {
            await this.ordinaryInspection.serial(run.runId, () => this.ordinaryInspection.supervise(run, true));
          } catch (error) {
            const pending = await this.store.readRun(run.runId);
            recovered.push(await this.store.writeRun({ ...pending, status: 'stopping', cleanupPending: true,
              failure: { reason: 'guard-audit-discontinuity' }, inspectionError: error.message.slice(0, 2048) }));
          }
        }
        continue;
      }
      if (this.auditExplicitlyDisabled && !run.httpCaptureSession) continue;
      if (!run.containerId && run.httpCaptureSession
          && (httpCaptureCleanupPending(run) || run.failure?.cleanupVerified !== true)) {
        let interruptedRun = await this.captureFinalEgressSnapshot(run);
        let cleanupError = null;
        try {
          if (httpCaptureCleanupPending(interruptedRun)) {
            throw new Error('HTTP capture proxy or CA cleanup remains incomplete');
          }
          await this.scopedEgress.detachRun(interruptedRun);
        } catch (error) {
          cleanupError = error;
        }
        interruptedRun = await this.store.writeRun({
          ...interruptedRun,
          status: cleanupError ? 'quarantined' : 'failed',
          evidenceComplete: false,
          failure: { message: 'Guard restarted during HTTP capture startup',
            cleanupVerified: !cleanupError },
          cleanupFailures: cleanupError ? [cleanupFailure('http-capture-recovery', cleanupError)] : [],
        });
        recovered.push(interruptedRun);
        await this.closeAuditCapability(interruptedRun).catch(() => {});
        continue;
      }
      const interrupted = Boolean(
        run.containerId
        && !NON_LIVE_RUNTIME_STATUSES.has(run.status)
        && run.status !== 'failed'
        && run.status !== 'quarantined',
      );
      if (!interrupted) {
        if (run.httpCaptureSession && httpCaptureCleanupPending(run)) {
          const finalized = await this.finalizeHttpCapture(run);
          const cleanupPending = httpCaptureCleanupPending(finalized);
          recovered.push(await this.store.writeRun({
            ...finalized,
            ...(cleanupPending ? {
              status: 'quarantined',
              cleanupFailures: [...(run.cleanupFailures || []).filter(
                (failure) => failure.name !== 'http-capture'),
              cleanupFailure('http-capture', finalized.httpCapture?.error)],
            } : {}),
          }));
        }
        await this.closeAuditCapability(run).catch(() => {});
        continue;
      }
      await this.appendAuditEvent(run.runId, {
        eventType: 'guard.audit.discontinuity',
        payload: {
          reason: 'guard-daemon-restarted',
          priorStatus: run.status || null,
        },
      }).catch(() => {});
      recovered.push(await this.quarantineRun(run, [{
        name: 'audit-capability',
        required: true,
        ok: false,
        code: 'AUDIT_DAEMON_RESTARTED',
        error: 'per-run audit socket cannot survive a Guard daemon restart',
      }]));
    }
    return recovered;
  }

  health() {
    const health = this.healthProvider();
    return this.sessionMonitor
      ? { ...health, sessionMonitor: this.sessionMonitor.health() }
      : health;
  }

  async managedEgressRunHealth(run) {
    const backend = SCOPED_EGRESS_MODES.has(run?.mode)
      ? this.scopedEgress
      : this.egress;
    if (typeof backend.runtimeHealth !== 'function') {
      if (SCOPED_EGRESS_MODES.has(run?.mode)) {
        return {
          ok: false,
          error: 'managed egress runtime policy health is not implemented',
        };
      }
      return { ok: true, detail: 'runtime policy health is not implemented' };
    }
    try {
      return await backend.runtimeHealth(run);
    } catch (error) {
      return { ok: false, error: error.message };
    }
  }

  async inspectRuntimeIdentity(expected, baseline = null) {
    const inspected = await this.docker.inspectContainer(expected.containerId);
    if (!inspected || inspected.Id !== expected.containerId) {
      throw identityMismatch('Docker returned a different container ID');
    }
    if (inspected.State?.Running !== true) {
      const runtimeState = sanitizeStoppedRuntimeState(inspected.State);
      const error = identityMismatch(
        `container is not running${stoppedRuntimeStateSummary(runtimeState)}`,
      );
      error.runtimeState = runtimeState;
      throw error;
    }
    const initPid = inspected.State?.Pid;
    if (!Number.isSafeInteger(initPid) || initPid <= 0) {
      throw identityMismatch('container init PID is unavailable');
    }
    if (inspected.Image !== expected.imageDigest) {
      throw identityMismatch(
        `image changed from ${expected.imageDigest || 'unavailable'} to ${
          inspected.Image || 'unavailable'
        }`,
      );
    }
    const labels = inspected.Config?.Labels || {};
    if (labels[`${GUARD_LABEL_PREFIX}.run-id`] !== expected.runId) {
      throw identityMismatch('container run-ID label is missing or changed');
    }
    if (
      labels[`${GUARD_LABEL_PREFIX}.image-digest`] !== expected.imageDigest
    ) {
      throw identityMismatch('container image-digest label is missing or changed');
    }
    const networks = inspected.NetworkSettings?.Networks || {};
    const attached = Object.keys(networks);
    if (expected.requireNoNetwork === true) {
      const nullEndpoint = networks.none;
      const dockerNullNetwork = inspected.HostConfig?.NetworkMode === 'none'
        && attached.length === 1 && attached[0] === 'none'
        && nullEndpoint && typeof nullEndpoint === 'object'
        && ['IPAddress', 'Gateway', 'GlobalIPv6Address', 'IPv6Gateway', 'MacAddress']
          .every((field) => !nullEndpoint[field])
        && !nullEndpoint.IPAMConfig;
      if (attached.length !== 0 && !dockerNullNetwork) {
        throw identityMismatch(
          `runner must remain networkless before policy attachment; found ${attached.join(', ')}`,
        );
      }
    } else if (expected.networkName) {
      if (
        attached.length !== (expected.inspectionNetworkName ? 2 : 1)
        || !attached.includes(expected.networkName)
        || (expected.inspectionNetworkName && (!attached.includes(expected.inspectionNetworkName)
          || networks[expected.inspectionNetworkName]?.NetworkID !== expected.inspectionNetworkId))
        || networks[expected.networkName]?.IPAddress !== expected.sourceIpv4
        || (
          expected.sourceIpv6
          && networks[expected.networkName]?.GlobalIPv6Address !== expected.sourceIpv6
        )
      ) {
        throw identityMismatch(
          `network attachment must be exactly ${expected.networkName} at ${
            expected.sourceIpv4 || 'the assigned address'
          }`,
        );
      }
    }
    const namespaces = await this.namespaceProvider(initPid);
    const cgroup = await this.cgroupProvider(initPid);
    if (!namespaces?.cgroup) {
      throw identityMismatch('runner cgroup namespace identity is unavailable');
    }
    if (namespaces.cgroup === this.hostNamespaceProvider('cgroup')) {
      throw identityMismatch('runner joined the host cgroup namespace');
    }
    if (!cgroup?.path || !cgroup?.id || !cgroup?.membership) {
      throw identityMismatch('runner cgroup target is incomplete');
    }
    if (baseline) {
      assertSameIdentity(String(baseline.initPid), String(initPid), 'init PID');
      for (const namespace of ['cgroup', 'mnt', 'net', 'pid', 'user']) {
        assertSameIdentity(
          baseline.namespaces?.[namespace],
          namespaces?.[namespace],
          `${namespace} namespace`,
        );
      }
      for (const field of ['path', 'id', 'membership']) {
        assertSameIdentity(
          String(baseline.cgroup?.[field] || ''),
          String(cgroup?.[field] || ''),
          `cgroup ${field}`,
        );
      }
    }
    return {
      inspected,
      initPid,
      namespaces,
      cgroup,
    };
  }

  async captureStoppedRuntimeLogTail(containerId, error) {
    if (
      !containerId
      || !error?.runtimeState
      || typeof this.docker.containerLogs !== 'function'
    ) {
      return null;
    }
    try {
      const captured = await this.docker.containerLogs(containerId, {
        tailLines: 40,
        maxWireBytes: 32 * 1024,
        maxTextBytes: 8 * 1024,
        timeoutMs: 2_000,
      });
      return sanitizeDockerRuntimeLogTail(captured)
        || { text: '', truncated: false };
    } catch {
      return null;
    }
  }

  async captureMaintenanceRuns() {
    return (await listManagedBurpCaptures({ allOwners: true }))
      .filter(session => !session.stopped || session.viewer)
      .map(session => ({ runId: session.captureId, workdir: session.workspace,
        status: 'capture-' + session.state, quarantineActive: true }));
  }

  async captureWatchdogTick() {
    await this.ordinaryInspection.tick();
    if (Date.now() >= (this.nextInspectionPrune || 0)) {
      this.nextInspectionPrune = Date.now() + 3600_000;
      const owners = new Set((await this.store.listRuns()).filter(run => run.ordinaryInspection).map(run => run.ownerUid));
      for (const uid of owners) {
        try { await pruneRuntimeInspectionArtifacts(this, uid); }
        catch (error) { process.stderr.write('Guard inspection retention: ' + error.message.slice(0, 1024) + '\n'); }
      }
    }
    return checkManagedBurpCaptures({ allOwners: true }, {
      stopProfile: async session => this.runAction(session.profileRunId, 'stop'),
    });
  }

  inspectionAction(action, input) {
    return this.ordinaryInspection.action(action, input);
  }

  async captureAction(action, input = {}) {
    if (!input || typeof input !== 'object' || Array.isArray(input)
        || Object.keys(input).some(key => !['ownerUid', 'ownerGid', 'home', 'allOwners', 'captureId'].includes(key)
          && !(action === 'open' && key === 'attemptId' && input.captureId?.startsWith('inspection-'))
          && !(action === 'reconcile' && key === 'packetSummary'))
        || (input.allOwners != null && typeof input.allOwners !== 'boolean')) throw new TypeError('invalid capture management request');
    const options = { ownerUid: input.ownerUid, allOwners: input.allOwners === true };
    if (action === 'list') return { captures: [
      ...(await listManagedBurpCaptures(options)).filter(session => session.purpose !== 'inspection'),
      ...await listRuntimeInspections(this, options),
    ] };
    if (input.captureId?.startsWith('inspection-')) return runtimeCaptureAction(this, action, input);
    if (action === 'reconcile') throw new Error('reconciliation requires an ordinary runtime inspection ID');
    if (action === 'status') return readManagedBurpCapture(input.captureId, options);
    if (action === 'open') return openManagedBurpCapture(input.captureId, options);
    if (action === 'stop') return stopManagedBurpCapture(input.captureId, options, {
      stopProfile: async session => this.runAction(session.profileRunId, 'stop'),
    });
    throw new Error('unknown capture operation');
  }

  async finalizeHttpCapture(run) {
    if (run.httpCapture?.provider === 'burp' && run.httpCapture.captureId) {
      const identity = await verifyAuditWorkspaceBinding(run);
      const session = await finishManagedBurpProfile(run.httpCapture.captureId, { ownerUid: identity.uid });
      if (run.containerId && session.networkId) {
        const inspected = await this.docker.inspectContainer(run.containerId).catch(error => { if (error.statusCode !== 404) throw error; return null; });
        if (inspected?.NetworkSettings?.Networks?.[session.networkName]) await this.docker.disconnectNetwork(session.networkId, run.containerId);
      }
      return { ...run, httpCapture: { ...run.httpCapture, status: session.state }, httpCaptureSession: null };
    }
    const session = run.httpCaptureSession;
    if (!session) return run;
    if (session.stopped) {
      if (!httpCaptureCleanupPending(run)) return run;
      const resources = { ...(run.httpCaptureCleanupResources || {}) };
      if (resources.containerMayExist) {
        try {
          const pending = { ...session, ...resources };
          await (this.httpCaptureManager.cleanupContainer || cleanupManagedHttpCaptureContainer)(pending);
          session.containerId = pending.containerId;
          session.containerMayExist = pending.containerMayExist;
          session.containerCreationUnknown = pending.containerCreationUnknown;
          session.containerStarted = false;
          resources.containerId = pending.containerId;
          resources.containerCreationUnknown = pending.containerCreationUnknown;
        } catch (error) {
          return { ...run, evidenceComplete: false, httpCaptureCleanupResources: resources,
            httpCapture: { ...run.httpCapture, status: 'failed', policyEligible: false,
              gaps: [...new Set([...(run.httpCapture?.gaps || []), error.message])] } };
        }
        resources.containerMayExist = false;
      }
      if (resources.caMayExist || session.caCleanupPending) {
        try {
          await (this.httpCaptureManager.cleanupCa || cleanupManagedHttpCaptureCa)(session);
          resources.caMayExist = false;
        } catch (error) {
          return {
            ...run,
            evidenceComplete: false,
            httpCaptureCleanupResources: { ...resources, caMayExist: true,
              caDirectory: session.confdir },
            httpCapture: { ...run.httpCapture, status: 'failed', policyEligible: false,
              error: run.httpCapture?.error || error.message,
              gaps: [...new Set([...(run.httpCapture?.gaps || []), error.message])] },
          };
        }
      }
      return { ...run, httpCaptureCleanupResources: null };
    }
    try {
      const result = await this.httpCaptureManager.stop(session);
      const stats = result.records?.at(-1);
      const debugStats = result.debugArtifacts?.stats;
      const gaps = [...new Set([HTTP_CAPTURE_PROVENANCE_GAP,
        ...(debugStats?.issues || []).map((gap) => typeof gap === 'string' ? gap : stableStringify(gap)),
        ...(stats?.coverageGaps || []).map((gap) => typeof gap === 'string' ? gap : stableStringify(gap))])];
      return {
        ...run,
        httpCaptureSession: session,
        httpCaptureCleanupResources: null,
        httpCapture: {
          ...run.httpCapture,
          status: debugStats?.complete === true ? 'complete' : 'partial',
          flowPath: result.debugArtifacts?.flowPath || session.flowPath,
          metadataPath: result.debugArtifacts?.debugPath || session.debugPath,
          policyEligible: false,
          gaps,
        },
      };
    } catch (error) {
      return {
        ...run,
        evidenceComplete: false,
        httpCaptureSession: session,
        httpCaptureCleanupResources: error.managedHttpResources || null,
        httpCapture: {
          ...run.httpCapture,
          status: 'failed',
          policyEligible: false,
          gaps: [...new Set([...(run.httpCapture?.gaps || []), HTTP_CAPTURE_PROVENANCE_GAP, error.message])],
          error: error.message,
        },
      };
    }
  }

  async captureFinalEgressSnapshot(run) {
    run = await this.finalizeHttpCapture(run);
    try {
      const backend = SCOPED_EGRESS_MODES.has(run?.mode)
        ? this.scopedEgress
        : this.egress;
      const finalSnapshot = await backend.snapshotRun(run);
      return {
        ...run,
        egress: {
          ...(run.egress || {}),
          finalSnapshot,
          finalSnapshotError: null,
        },
      };
    } catch (error) {
      return {
        ...run,
        evidenceComplete: false,
        egress: {
          ...(run.egress || {}),
          finalSnapshot: error.attestation || null,
          finalSnapshotError: {
            code: error.code || null,
            message: error.message,
            at: new Date().toISOString(),
          },
        },
      };
    }
  }

  async containForCleanup(containerId, timeoutSeconds = 5) {
    try {
      await this.docker.stopContainer(containerId, timeoutSeconds);
      return {
        contained: true,
        containment: 'stopped',
        containerPaused: false,
        containerRemoved: false,
      };
    } catch (stopError) {
      if (stopError.statusCode === 404) {
        return {
          contained: true,
          containment: 'absent',
          containerPaused: false,
          containerRemoved: true,
        };
      }
      try {
        await this.docker.pauseContainer(containerId);
        return {
          contained: true,
          containment: 'paused',
          containerPaused: true,
          containerRemoved: false,
          stopError: stopError.message,
        };
      } catch (pauseError) {
        if (pauseError.statusCode === 404) {
          return {
            contained: true,
            containment: 'absent',
            containerPaused: false,
            containerRemoved: true,
            stopError: stopError.message,
          };
        }
        try {
          await this.docker.removeContainer(containerId, true);
          return {
            contained: true,
            containment: 'removed',
            containerPaused: false,
            containerRemoved: true,
            stopError: stopError.message,
            pauseError: pauseError.message,
          };
        } catch (removalError) {
          if (removalError.statusCode === 404) {
            return {
              contained: true,
              containment: 'absent',
              containerPaused: false,
              containerRemoved: true,
              stopError: stopError.message,
              pauseError: pauseError.message,
            };
          }
          const error = new Error(
            `could not stop, pause, or force-remove runner before policy cleanup: ${
              stopError.message
            }; ${pauseError.message}; ${removalError.message}`,
          );
          error.code = 'GUARD_CONTAINER_CONTAINMENT_FAILED';
          error.stopError = stopError;
          error.pauseError = pauseError;
          error.removalError = removalError;
          throw error;
        }
      }
    }
  }

  async startRun(request) {
    return this.workspaceMaintenance.withAdmission(request?.workdir, () => this.startRunAdmitted(request));
  }

  async startRunAdmitted(request) {
    if (request.servicePair) return startServicePair(this, request);
    if (!request[GUARD_PAIR_ROLE] && (this.pendingRunIdentities.has(`pair-name:${request.name}`)
        || this.pendingRunIdentities.has(`pair-run:${request.runId}`))) {
      throw new Error('Guard service-pair identity is already being prepared');
    }
    const runId = request.runId || crypto.randomUUID();
    const guardGatewayToken = this.guardGatewayToken(runId);
    if (!/^[A-Za-z0-9_-]{43}$/.test(guardGatewayToken)) {
      throw new Error('Guard gateway authentication is not initialized');
    }
    const identities = [`run:${runId}`, `name:${request.name}`];
    if (
      this.pendingRunActions.has(runId) ||
      identities.some((identity) => this.pendingRunIdentities.has(identity))
    ) {
      const error = new Error('guard run identity is already being prepared');
      error.code = 'GUARD_RUN_IDENTITY_CONFLICT';
      error.statusCode = 409;
      throw error;
    }
    identities.forEach((identity) => this.pendingRunIdentities.add(identity));
    this.pendingRunActions.add(runId);
    this.pendingRunStarts.add(runId);
    try {
      const result = await this.startRunExclusive({
        ...request,
        runId,
        guardGatewayToken
      });
      this.assertRequiredAdaptersStillRunning(runId);
      return result;
    } finally {
      identities.forEach((identity) => this.pendingRunIdentities.delete(identity));
      this.pendingRunStarts.delete(runId);
      this.pendingRunActions.delete(runId);
      const deferredFailure = this.requiredAdapterExitFailures.get(runId);
      if (deferredFailure) {
        await this.handleRequiredAdapterExit(runId, deferredFailure);
      }
    }
  }

  async pairControl(input) {
    return pairControl(this, input);
  }

  assertRequiredAdaptersStillRunning(runId) {
    const failure = this.requiredAdapterExitFailures.get(runId);
    if (!failure) return;
    const error = new Error(
      `required guard adapter ${failure.name || 'unknown'} exited unexpectedly: ${
        failure.error || failure.exitSignal || `status ${failure.exitCode}`
      }`,
    );
    error.code = 'GUARD_REQUIRED_ADAPTER_EXITED';
    error.adapterFailure = structuredClone(failure);
    throw error;
  }

  async startRunExclusive(request) {
    const pair = request[GUARD_PAIR_ROLE] || null;
    const serviceRole = pair?.role === 'service';
    const roleBinding = pair ? pairRuntimeBinding(pair) : null;
    const workload = workloadName(request.workload);
    const httpCapture = request.httpCapture ?? 'none';
    if (!['none', 'mitmproxy', 'burp'].includes(httpCapture)) {
      throw new TypeError('httpCapture must be none, mitmproxy, or burp');
    }
    if (httpCapture !== 'none' && request.mode !== 'egress-learn') {
      throw new TypeError('HTTP(S) capture is available only for egress-learn');
    }
    request = { ...request, applicationLaunch: normalizeApplicationLaunch(request.applicationLaunch) };
    if (request.expectedNetworkInputDigest != null
      && !/^sha256:[a-f0-9]{64}$/.test(request.expectedNetworkInputDigest)) {
      throw new TypeError('expectedNetworkInputDigest must be a SHA-256 digest');
    }
    if (workload === 'run' && request.toolMode) {
      throw new Error('RUN cannot inherit a development filesystem policy');
    }
    if (this.allowIncomplete || request.allowIncomplete) {
      const error = new Error(
        'allow-incomplete is disabled for guarded runner admission',
      );
      error.code = 'GUARD_INCOMPLETE_BYPASS_DISABLED';
      throw error;
    }
    if (!SECURITY_MODES.includes(request.mode)) {
      throw new TypeError(`mode must be one of: ${SECURITY_MODES.join(', ')}`);
    }
    if (request.mode === 'enforce') {
      const error = new Error(
        'standalone enforcement is unavailable until an ingress backend can enforce the compiled network policy',
      );
      error.code = 'GUARD_STANDALONE_INGRESS_UNAVAILABLE';
      throw error;
    }
    const health = this.health();
    assertHealthForMode(health, request.mode);
    if (SCOPED_EGRESS_MODES.has(request.mode)) await this.configureScopedLoader();

    const scopedWorkspace = SCOPED_EGRESS_MODES.has(request.mode)
      ? await canonicalWorkspaceIdentity(request.workdir)
      : null;
    const executableWorkspace = scopedWorkspace || (
      request.workdir
        ? await canonicalWorkspaceIdentity(request.workdir)
        : null
    );
    if (executableWorkspace) {
      request = {
        ...request,
        workdir: executableWorkspace.canonicalPath,
      };
    }

    const profile = artifactContext(request.profileDir);
    if (request.mode === 'audit' && !request.profileDir) {
      throw new Error('audit mode requires --profile-dir with a candidate artifact set');
    }
    let verification = null;
    let egressVerification = null;
    if (request.mode === 'audit') {
      verification = await verifyCandidateArtifactSet(request.profileDir);
      const pairedTarget = normalizePairSubject(verification.profile?.spec?.target);
      assertRoleBinding(pairedTarget.roleBinding, roleBinding);
    }
    if (request.mode === 'enforce') {
      if (!request.profileDir) {
        throw new Error('enforce mode requires --profile-dir with an approved artifact set');
      }
      verification = await verifyArtifactSet(request.profileDir, {
        requireTrustedOwnership: true,
        trustedRoot: this.store.profilesDir,
      });
      if (!verification.ok) {
        const error = new Error('profile artifact hashes do not match approval');
        error.code = 'GUARD_PROFILE_TAMPERED';
        error.verification = verification;
        throw error;
      }
    }
    if (request.mode === 'egress-learn' && request.profileDir) {
      throw new Error('egress-learn mode does not accept a profile directory');
    }
    if (request.mode === 'egress-audit') {
      if (!request.profileDir) {
        throw new Error(
          'egress-audit mode requires --profile-dir with a scoped candidate bundle',
        );
      }
      egressVerification = await this.egressProfiles.verifyCandidate(
        request.profileDir,
        {
          trustedRoot: path.join(this.store.profilesDir, 'net'),
          workdir: request.workdir,
        },
      );
      if (workloadName(egressVerification?.profile?.spec?.launch?.config?.workload) !== workload) {
        throw new Error('audit candidate belongs to another workload');
      }
      if (!egressVerification?.ok) {
        const error = new Error(
          'scoped egress candidate artifact hashes do not match its manifest',
        );
        error.code = 'GUARD_EGRESS_CANDIDATE_TAMPERED';
        error.verification = egressVerification;
        throw error;
      }
      if (stableStringify(normalizeApplicationLaunch(
        egressVerification.profile?.spec?.launch?.config?.applicationLaunch,
      )) !== stableStringify(request.applicationLaunch)) {
        throw new Error('audit application settings differ from the reviewed candidate');
      }
      if ((egressVerification.profile?.spec?.launch?.config?.networkInputDigest || null)
        !== (request.expectedNetworkInputDigest || null)) {
        throw new Error('audit network inputs differ from the reviewed candidate');
      }
      assertRoleBinding(egressVerification.profile?.spec?.launch?.config?.roleBinding, roleBinding);
    }
    if (request.mode === 'egress-enforce') {
      if (request.profileDir) {
        const error = new Error(
          'egress-enforce does not accept caller-selected or legacy approved profiles; '
            + 'activate a signed guard-ebpf deployment in the root-owned activation store',
        );
        error.code = 'GUARD_EBPF_ACTIVATION_REQUIRED';
        throw error;
      }
    }

    let workspaceIdentity = executableWorkspace
      ? { dev: executableWorkspace.dev, ino: executableWorkspace.ino }
      : null;
    if (scopedWorkspace) {
      workspaceIdentity = egressVerification?.workspaceIdentity || {
        dev: scopedWorkspace.dev,
        ino: scopedWorkspace.ino,
      };
      if (
        egressVerification
        && (
          egressVerification.workspace !== scopedWorkspace.canonicalPath
          || workspaceIdentity.dev !== scopedWorkspace.dev
          || workspaceIdentity.ino !== scopedWorkspace.ino
        )
      ) {
        const error = new Error(
          'scoped egress workspace changed during profile verification',
        );
        error.code = 'GUARD_EGRESS_WORKSPACE_IDENTITY_CHANGED';
        throw error;
      }
      if (
        !/^\d+$/.test(workspaceIdentity?.dev || '')
        || !/^\d+$/.test(workspaceIdentity?.ino || '')
      ) {
        const error = new Error(
          'scoped egress verification did not bind the workspace identity',
        );
        error.code = 'GUARD_EGRESS_WORKSPACE_IDENTITY_MISSING';
        throw error;
      }
    }

    const runId = request.runId;
    const conflictingRun = (await this.store.listRuns()).find(
      (entry) =>
        entry.runId === runId ||
        (request.name && entry.name === request.name),
    );
    if (conflictingRun) {
      const error = new Error(
        `guard run identity is already reserved by ${conflictingRun.runId}; remove it before reuse`,
      );
      error.code = 'GUARD_RUN_IDENTITY_CONFLICT';
      error.statusCode = 409;
      throw error;
    }
    const evidenceDir = this.store.evidencePath(runId);
    try {
      await fs.mkdir(evidenceDir, { mode: 0o700 });
    } catch (error) {
      if (error.code !== 'EEXIST') {
        throw error;
      }
      const reused = new Error(
        `guard run ID ${runId} was already used; retained evidence makes run IDs immutable`,
      );
      reused.code = 'GUARD_RUN_ID_REUSED';
      reused.statusCode = 409;
      throw reused;
    }
    let containerId = null;
    let codexLease = null;
    let adapters = [];
    let networkAllocation = null;
    let networkPreparationStarted = false;
    let scopedPreparation = null;
    let runtimeAppArmor = null;
    let runtimeProfile = profile;
    let runtimeAttestations = [];
    let ebpfAuthority = null;
    let runner = null;
    let run = {
      runId,
      name: request.name,
      workload,
      agentMounts: request.agentMounts || [],
      mode: request.mode,
      agentId: request.agentId || request.name,
      profileDir: profile.profileDir || null,
      status: 'preparing',
      workdir: request.workdir,
      evidenceDir,
      evidenceComplete: false,
      health,
      approvalHash:
        egressApprovalHash(egressVerification) ||
        verification?.approval?.contentHash ||
        null,
      profilePolicyHash: egressVerification?.policyHash || null,
      workspaceKey:
        egressVerification?.workspaceKey ||
        (executableWorkspace ? scopedWorkspaceKey(executableWorkspace) : null),
      workspaceIdentity,
      requestedNetwork: request.requestedNetwork || null,
      ...(pair ? { pair: pairRuntimeRecord(pair), roleBinding } : {}),
    };
    run = await this.store.writeRun(run);
    try {
      const auditCapability = await this.startAuditCapability(run);
      run = await this.store.writeRun({
        ...run,
        audit: {
          required: true,
          socketPath: auditCapability.socketPath,
          socketTarget: '/run/nosh-audit.sock',
        },
      });
      const imageInfo = await this.docker.inspectImage(request.image);
      const runnerImageAbi = assertRunnerImageAbi(imageInfo);
      const imageReference = preferredImageReference(request.image, imageInfo);
      const imageDigest = imageInfo?.Id || imageReference;
      const activeExecutableBaseline = run.workspaceKey
        && /^sha256:[a-f0-9]{64}$/.test(imageDigest)
        ? await this.executableBaselines.loadActive({
            workspaceKey: run.workspaceKey,
            imageDigest,
          })
        : null;
      const scopedBackendHealth = SCOPED_EGRESS_MODES.has(request.mode)
        ? this.scopedEgress.preflight()
        : null;
      const scopedResolvers = SCOPED_EGRESS_MODES.has(request.mode)
        ? typeof this.scopedEgress.resolversFor === 'function'
          ? this.scopedEgress.resolversFor(request.resolvers)
          : [...(request.resolvers || this.scopedEgress.resolvers || [])]
        : null;
      if (request.mode === 'egress-enforce') {
        const activationStore = this.ebpfActivations || new EbpfActivationStore({
          stateDir: this.store.root, trustPath: this.ebpfDeploymentTrust,
          workload, workspaceKey: run.workspaceKey,
          role: pair?.role,
        });
        ebpfAuthority = await activationStore.verifyActive({
          imageDigest,
          workspaceKey: run.workspaceKey,
          workspaceIdentity,
          backendAbi: EBPF_EGRESS_BACKEND_ABI,
          objectDigest: scopedBackendHealth.objectDigest,
          capabilities: { ...EBPF_EGRESS_CAPABILITIES },
          resolvers: [...scopedResolvers],
          platformContainment: { ...EBPF_PLATFORM_CONTAINMENT },
          ...(roleBinding ? { roleBinding } : {}),
        }, { leafBundleDigest: request.expectedDeploymentDigest });
        const launch = ebpfAuthority.current.launchReference?.launchConfig;
        assertRoleBinding(launch?.roleBinding, roleBinding);
        if (launch?.workload !== workload
          || !sameAgentMounts(launch.agentHomes?.mounts, request.agentMounts)
          || stableStringify(normalizeApplicationLaunch(launch.applicationLaunch))
            !== stableStringify(request.applicationLaunch)
          || (launch.networkInputDigest || null) !== (request.expectedNetworkInputDigest || null)) {
          throw new Error('activated launch settings do not match workload, application, or agent homes; relearn and apply this workload');
        }
        const verifiedSubject = ebpfAuthority.verification.ebpfPolicy.subject;
        assertRoleBinding(verifiedSubject.roleBinding, roleBinding);
        if (
          verifiedSubject.workspaceKey !== run.workspaceKey
          || verifiedSubject.workspaceIdentity.dev !== workspaceIdentity.dev
          || verifiedSubject.workspaceIdentity.ino !== workspaceIdentity.ino
          || verifiedSubject.imageDigest !== imageDigest
        ) {
          throw new Error(
            'active guard-ebpf deployment does not bind the exact runtime subject',
          );
        }
        runtimeAttestations.push({
          apiVersion: 'notty.dev/v1alpha1',
          kind: 'NoshGuardEbpfActivationSnapshot',
          schemaVersion: 1,
          capturedAt: new Date().toISOString(),
          runId,
          activeGrantSetDigest: ebpfAuthority.state.activeGrantSetDigest,
          leafBundleDigest: ebpfAuthority.current.leafBundleDigest,
          approvalEnvelopeDigest: ebpfAuthority.current.approvalEnvelopeDigest,
          grantEnvelopeDigest: ebpfAuthority.current.grantEnvelopeDigest,
          activatedAt: ebpfAuthority.current.activatedAt,
          backendAbi: EBPF_EGRESS_BACKEND_ABI,
          objectDigest: scopedBackendHealth.objectDigest,
          subject: structuredClone(verifiedSubject),
        });
        run = await this.store.writeRun({
          ...run,
          approvalHash: ebpfAuthority.current.approvalEnvelopeDigest,
          profilePolicyHash: ebpfAuthority.verification.policyDigest,
          ebpfActivation: {
            activeGrantSetDigest: ebpfAuthority.state.activeGrantSetDigest,
            leafBundleDigest: ebpfAuthority.current.leafBundleDigest,
            approvalEnvelopeDigest: ebpfAuthority.current.approvalEnvelopeDigest,
            grantEnvelopeDigest: ebpfAuthority.current.grantEnvelopeDigest,
          },
          runtimeAttestations,
        });
      }
      if (
        FULL_RUNTIME_PROFILE_MODES.has(request.mode) ||
        request.mode === 'egress-audit'
      ) {
        const expectedImageDigest =
          egressVerification?.imageDigest ||
          verification?.profile?.spec?.target?.imageDigest;
        if (!expectedImageDigest || expectedImageDigest !== imageDigest) {
          throw new Error(
            `profile image digest mismatch: expected ${
              expectedImageDigest || 'an immutable digest'
            }, got ${imageDigest}`,
          );
        }
      }
      if (egressVerification && request.mode !== 'egress-enforce') {
        const egressSnapshot = await snapshotEgressProfile({
          verification: egressVerification,
          evidenceDir,
          runId,
          mode: request.mode,
        });
        runtimeAttestations.push(egressSnapshot.attestation);
      }
      const profileRevision =
        ebpfAuthority?.current?.leafBundleDigest ||
        egressVerification?.revision ||
        verification?.approval?.revision ||
        request.profileRevision ||
        'candidate';
      if (FULL_RUNTIME_PROFILE_MODES.has(request.mode)) {
        const snapshot = await snapshotRuntimeArtifacts({
          profileDir: profile.profileDir,
          outputDir: evidenceDir,
          runId,
          artifactHashes:
            verification?.approval?.artifacts || verification?.artifacts,
        });
        runtimeProfile = snapshot;
        runtimeAttestations.push(snapshot.attestation);
        runtimeAppArmor = await renderAppArmorProfile({
          templatePath: runtimeProfile.apparmorProfile,
          approvedTemplateHash: `sha256:${
            (
              verification?.approval?.artifacts ||
              verification?.artifacts
            )['apparmor.profile']
          }`,
          outputDir: evidenceDir,
          runId,
        });
        this.hostProfiles.load(runtimeAppArmor.profilePath, request.mode);
        runtimeAttestations.push(runtimeAppArmor.attestation);
        runtimeProfile = {
          ...runtimeProfile,
          apparmorProfile: runtimeAppArmor.profilePath,
          apparmorProfileName: runtimeAppArmor.profileName,
        };
      }
      const runtimeDocuments = FULL_RUNTIME_PROFILE_MODES.has(request.mode)
        ? await loadRuntimeProfileDocuments(runtimeProfile, request.mode)
        : { seccomp: null, docker: null };
      const scopedEgress = SCOPED_EGRESS_MODES.has(request.mode);
      networkPreparationStarted = true;
      networkAllocation = scopedEgress
        ? await this.scopedEgress.prepareNetwork(runId)
        : await this.egress.prepareNetwork(runId);
      scopedPreparation = scopedEgress
        ? await this.scopedEgress.prepareRun({
            runId,
            mode: request.mode,
            imageDigest,
            workspaceKey: run.workspaceKey,
            workspaceIdentity,
            evidenceDir,
            ...(roleBinding ? { roleBinding } : {}),
            objectDigest: scopedBackendHealth.objectDigest,
            resolvers: scopedResolvers,
            platformContainmentCidrs: platformContainmentCidrs(networkAllocation),
            rules: request.mode === 'egress-enforce'
              ? ebpfAuthority?.verification?.ebpfPolicy?.rules || []
              : egressVerification?.rules || [],
          })
        : null;
      run = await this.store.writeRun({
        ...run,
        status: 'network-prepared',
        egress: {
          networkName: networkAllocation.networkName,
          gatewayIpv4: networkAllocation.egressGateway,
          sourceIpv4: networkAllocation.runnerIp,
          sourceIpv6: networkAllocation.runnerIpv6,
          gatewayContainerId: networkAllocation.gatewayContainerId,
          ...(scopedPreparation || {}),
        },
      });
      let httpCaptureRuntime = null;
      if (httpCapture === 'burp') {
        const identity = await verifyAuditWorkspaceBinding(run);
        const session = await startManagedBurpCapture({ runId, phase: workload,
          ownerUid: identity.uid, ownerGid: identity.gid, workspace: request.workdir,
          scriptsDirectory: HTTP_CAPTURE_SCRIPTS });
        run = await this.store.writeRun({ ...run, burpCaptureSession: session,
          httpCapture: { provider: 'burp', captureId: session.captureId, runId,
            status: session.state, policyEligible: false, phase: workload,
            flowPath: session.flowPath, metadataPath: session.metadataPath } });
        httpCaptureRuntime = managedHttpRuntimeOptions(session);
      }
      if (httpCapture === 'mitmproxy') {
        let session;
        try {
          session = await this.httpCaptureManager.start({
            runId,
            bundleDir: evidenceDir,
            phase: workload,
            purpose: 'debug',
            networkName: networkAllocation.networkName,
            proxyIpv4: runtimeHttpProxyIpv4(networkAllocation),
            scriptsDirectory: HTTP_CAPTURE_SCRIPTS,
          });
        } catch (error) {
          run = {
            ...run,
            httpCapture: { runId, provider: 'mitmproxy', phase: workload,
              status: 'failed', policyEligible: false, error: error.message,
              gaps: [HTTP_CAPTURE_PROVENANCE_GAP, error.message] },
            httpCaptureSession: error.managedHttpResources?.containerMayExist
                || error.managedHttpResources?.caMayExist
              ? { ...error.managedHttpResources, stopped: true, containerName: error.managedHttpResources.containerName,
                confdir: error.managedHttpResources.caDirectory,
                caCleanupPending: error.managedHttpResources.caMayExist === true }
              : null,
            httpCaptureCleanupResources: error.managedHttpResources || null,
          };
          throw error;
        }
        // Persist the serializable ownership record before creating the runner.
        // A daemon restart can then stop the proxy without deleting its bridge.
        run = {
          ...run,
          httpCaptureSession: session,
          httpCapture: {
            runId,
            provider: 'mitmproxy',
            phase: workload,
            status: 'running',
            flowPath: session.flowPath,
            metadataPath: session.debugPath,
            policyEligible: false,
            gaps: [HTTP_CAPTURE_PROVENANCE_GAP],
          },
        };
        await writeHttpCaptureOwner(session, await verifyAuditWorkspaceBinding(run));
        run = await this.store.writeRun(run);
        // The certificate is public; the private key stays in the proxy confdir.
        await fs.chmod(session.caPath, 0o644);
        httpCaptureRuntime = this.httpCaptureManager.runtimeOptions(session);
      }
      const authStateDir = workload === 'run' || pair ? null
        : await prepareRunnerAuthState(this.store.root, request.workdir);
      runner = buildRunnerSpec({
        ...request,
        runId,
        image: imageReference,
        imageDigest,
        imageConfig: imageInfo.Config,
        network: scopedEgress ? 'none' : networkAllocation.networkName,
        runnerIp: scopedEgress ? null : networkAllocation.runnerIp,
        runnerIpv6: scopedEgress ? null : networkAllocation.runnerIpv6,
        managedDns: scopedEgress ? null : networkAllocation.egressGateway,
        resolverConfigPath: scopedPreparation?.resolverConfigPath || null,
        gatewayPublicOrigin: this.gatewayPublicOrigin,
        guardGatewayPeerIp: guardGatewayPeerIpForTopology(
          networkAllocation,
          scopedEgress,
        ),
        authStateDir,
        profileRevision,
        seccompDocument: runtimeDocuments.seccomp,
        apparmorProfileName: runtimeAppArmor?.profileName,
        resources: runtimeDocuments.docker
          ? { pids: runtimeDocuments.docker.spec.pidsLimit }
          : undefined,
      });
      if (scopedWorkspace) {
        if (runner.workdir !== scopedWorkspace.canonicalPath) {
          const error = new Error(
            'runner workspace changed after scoped identity capture',
          );
          error.code = 'GUARD_EGRESS_WORKSPACE_CHANGED';
          throw error;
        }
      }
      assertDockerArtifactConformance(runner.spec, runtimeDocuments.docker, pair ? {
        ...pair, roleBinding, workspace: request.workdir,
        agentMounts: validateAgentMounts(request.agentMounts,
          { uid: (await fs.stat(request.workdir)).uid }, workload, request.workdir),
        resolverConfigPath: scopedPreparation?.resolverConfigPath || null,
      } : null);
      if (workload === 'dev' && !serviceRole) {
        runner.spec = await applyToolEnvironment(runner.spec, request.workdir, request.toolMode, run.pair?.mounts);
      }
      if (httpCaptureRuntime) {
        installHttpCaptureCapability(runner.spec, httpCaptureRuntime, runner.command);
      }
      await verifyAuditWorkspaceBinding(run);
      installAuditCapability(runner.spec, {
        socketPath: run.audit.socketPath,
        runId: runner.runId,
        workspaceKey: run.workspaceKey,
      });
      const auditCollector = await this.startCodexAuditCollector(
        run,
        runner.spec,
      );
      run = await this.store.writeRun({
        ...run,
        audit: {
          ...run.audit,
          codexCollector: auditCollector
            ? {
                required: true,
                sourceTrust: 'observed-mutable-source',
              }
            : null,
        },
        name: runner.name,
        mode: runner.mode,
        agentId: runner.agentId,
        profileRevision: runner.profileRevision,
        imageRequested: request.image,
        imageReference,
        imageDigest,
        executableBaseline: activeExecutableBaseline ? {
          digest: activeExecutableBaseline.digest,
          document: activeExecutableBaseline.document,
        } : null,
        runnerImageAbi,
        applicationLaunch: request.applicationLaunch,
        workdir: runner.workdir,
        status: 'creating',
        summary: summarizeRunnerSpec(runner),
        runtimeAppArmorProfile: runtimeAppArmor?.profilePath || null,
        apparmorProfileName: runtimeAppArmor?.profileName || null,
        runtimeAttestations,
      });
      this.assertAuditCollectorStillRunning(run);
      codexLease = await reserveCodexProfile(request.agentMounts);
      validateAgentMounts(request.agentMounts, { uid: (await fs.stat(request.workdir)).uid }, workload, request.workdir);
      this.assertAuditCollectorStillRunning(run);
      await verifyAuditWorkspaceBinding(run);
      const created = await this.docker.createContainer(runner.name, runner.spec);
      containerId = created?.Id;
      if (!containerId) {
        throw new Error('Docker did not return a container ID');
      }
      run = await this.store.writeRun({
        ...run,
        containerId,
        warnings: created.Warnings || [],
        status: 'created',
      });
      await this.docker.startContainer(containerId);
      codexLease?.bind(containerId);
      codexLease = null;
      let runtimeIdentity = await this.inspectRuntimeIdentity({
        containerId,
        runId: runner.runId,
        imageDigest,
        networkName: scopedEgress ? null : networkAllocation.networkName,
        inspectionNetworkName: run.burpCaptureSession?.networkName,
        inspectionNetworkId: run.burpCaptureSession?.networkId,
        sourceIpv4: scopedEgress ? null : networkAllocation.runnerIp,
        sourceIpv6: scopedEgress ? null : networkAllocation.runnerIpv6,
        requireNoNetwork: scopedEgress,
      });
      let {
        inspected,
        initPid,
        namespaces,
        cgroup,
      } = runtimeIdentity;
      validateAgentMounts(request.agentMounts, { uid: (await fs.stat(request.workdir)).uid }, workload);
      const checkedRunner = this.verifyRunnerAuditCapability(run, inspected);
      const toolEnvironment = workload === 'dev' && !serviceRole ? await verifyToolEnvironment(
        checkedRunner,
        request.workdir,
        request.toolMode,
        run.pair?.mounts,
      ) : { enabled: false };
      if (workload === 'run' && (checkedRunner.Mounts || []).some(
        (mount) => mount.Source === request.workdir || mount.Destination === request.workdir,
      )) throw new Error('RUN unexpectedly mounts the development workspace');
      verifyLiveAgentMounts(inspected, request.agentMounts, initPid, { forceReadOnly: toolEnvironment.enabled });
      if (scopedWorkspace && workload === 'dev' && !serviceRole) {
        await this.workspaceMountVerifier({
          workdir: runner.workdir,
          initPid,
          expected: workspaceIdentity,
        });
      }
      const duplicateNamespace = (await this.store.listRuns()).find(
        (entry) =>
          entry.runId !== runner.runId &&
          runReservesCgroupNamespace(entry) &&
          entry.namespaces?.cgroup === namespaces.cgroup,
      );
      if (duplicateNamespace) {
        throw new Error(
          `runner cgroup namespace is already assigned to ${duplicateNamespace.runId}`,
        );
      }
      run = await this.store.writeRun({
        ...run,
        status: 'identity-verified',
        initPid,
        namespaces,
        cgroup,
      });
      if (!scopedEgress) {
        const egress = await this.egress.attachRun(
          run,
          inspected,
          networkAllocation,
          egressVerification?.policyPath ||
            await existingPath(runtimeProfile.networkPolicy),
          {
            networkRules: request.mode === 'egress-enforce'
              ? egressVerification?.approval?.rules
              : egressVerification?.rules,
            workspaceKey: egressVerification?.workspaceKey || null,
            approvalHash: egressApprovalHash(egressVerification),
            profilePolicyHash: egressVerification?.policyHash || null,
          },
        );
        run = await this.store.writeRun({
          ...run,
          egress,
          status: 'network-gated',
        });
        const egressPolicyHealth = await this.managedEgressRunHealth(run);
        if (egressPolicyHealth.ok !== true) {
          const error = new Error(
            `managed egress policy failed post-attach verification: ${
              egressPolicyHealth.error || 'unknown policy drift'
            }`,
          );
          error.code = 'GUARD_EGRESS_POLICY_UNVERIFIED';
          error.health = egressPolicyHealth;
          throw error;
        }
        run = await this.store.writeRun({
          ...run,
          egressPolicyHealth,
        });
      }
      if (runner.mode === 'enforce') {
        const rendered = await renderApprovedTetragonPolicy({
          templatePath: runtimeProfile.tetragonPolicy,
          approvedTemplateHash: verification?.approval?.artifacts?.['tetragon.yaml']
            ? `sha256:${verification.approval.artifacts['tetragon.yaml']}`
            : null,
          outputDir: evidenceDir,
          runId: runner.runId,
          containerId,
          imageDigest,
          initPid,
          namespaces,
        });
        runtimeProfile = {
          ...runtimeProfile,
          tetragonPolicy: rendered.policyPath,
          tetragonPolicyName: rendered.policyName,
        };
        runtimeAttestations.push(rendered.attestation);
        run = await this.store.writeRun({
          ...run,
          runtimeAttestations,
          runtimeTetragonPolicy: rendered.policyPath,
          tetragonPolicyName: rendered.policyName,
          status: 'policy-rendered',
        });
      }

      const context = {
        runId: runner.runId,
        containerId,
        containerName: runner.name,
        mode: runner.mode,
        imageDigest,
        initPid: initPid || '',
        cgroupNamespace: namespaces.cgroup || '',
        cgroupPath: cgroup.path,
        cgroupId: cgroup.id,
        mountNamespace: namespaces.mnt || '',
        networkNamespace: namespaces.net || '',
        evidenceDir,
        managedDns: scopedEgress ? '' : networkAllocation.egressGateway,
        runnerIp: networkAllocation.runnerIp,
        networkName: networkAllocation.networkName,
        workspaceKey: run.workspaceKey || '',
        egressBackend: run.egress?.backend || '',
        egressBackendMode: run.egress?.backendMode || '',
        egressPolicyPath: run.egress?.policyPath || '',
        egressPolicyDigest: run.egress?.policyDigest || '',
        egressPinRoot: run.egress?.pinRoot || '',
        grantsPath: path.join(this.store.root, 'grants', 'current.json'),
        ...runtimeProfile,
      };
      const adapterHealth = await this.adapters.health(runner.mode, context);
      const failures = requiredAdapterFailures(adapterHealth);
      if (failures.length) {
        throw new Error(
          `required guard adapters are unhealthy: ${failures
            .map((failure) => failure.name)
            .join(', ')}`,
        );
      }
      adapters = await this.adapters.attach(runner.mode, context, {
        onRequiredAdapterExit: (failure) =>
          this.handleRequiredAdapterExit(runner.runId, failure),
      });
      const optionalFailures = adapters.filter((adapter) => adapter.error);
      const evidenceComplete =
        failures.length === 0 && optionalFailures.length === 0;
      const scopedBackendAttestation = scopedEgress
        ? this.scopedEgress.attestRun(
            { ...run, adapters },
            adapters,
          )
        : null;
      if (scopedBackendAttestation) {
        runtimeAttestations.push(scopedBackendAttestation);
      }
      if (scopedEgress) {
        run = await this.store.writeRun({
          ...run,
          status: 'policy-attached',
          initPid,
          namespaces,
          cgroup,
          evidenceDir,
          adapterHealth,
          adapters,
          evidenceComplete,
          runtimeAttestations,
          egress: {
            ...run.egress,
            attestation: scopedBackendAttestation,
          },
        });
        const networkAdmissionPolicyHealth =
          await this.managedEgressRunHealth(run);
        if (networkAdmissionPolicyHealth.ok !== true) {
          const error = new Error(
            `nosh-egress policy failed pre-network verification: ${
              networkAdmissionPolicyHealth.error || 'unknown policy drift'
            }`,
          );
          error.code = 'GUARD_EBPF_EGRESS_POLICY_UNVERIFIED';
          error.health = networkAdmissionPolicyHealth;
          throw error;
        }
        run = await this.store.writeRun({
          ...run,
          networkAdmissionPolicyHealth,
        });
        this.assertRequiredAdaptersStillRunning(runner.runId);
        // Docker's null network is an exclusive attachment. Remove it only
        // after the eBPF policy is verified, while the runner remains gated.
        if (runtimeIdentity.inspected.NetworkSettings?.Networks?.none) {
          await this.docker.disconnectNetwork('none', containerId);
        }
        await this.docker.connectNetwork(
          networkAllocation.networkName,
          containerId,
          {
            ipv4Address: networkAllocation.runnerIp,
            ipv6Address: networkAllocation.runnerIpv6,
          },
        );
        if (run.burpCaptureSession) await this.docker.connectNetwork(run.burpCaptureSession.networkId, containerId);
        this.assertRequiredAdaptersStillRunning(runner.runId);
        runtimeIdentity = await this.inspectRuntimeIdentity(
          {
            containerId,
            runId: runner.runId,
            imageDigest,
            networkName: networkAllocation.networkName,
            inspectionNetworkName: run.burpCaptureSession?.networkName,
            inspectionNetworkId: run.burpCaptureSession?.networkId,
            sourceIpv4: networkAllocation.runnerIp,
            sourceIpv6: networkAllocation.runnerIpv6,
          },
          runtimeIdentity,
        );
        ({ inspected, initPid, namespaces, cgroup } = runtimeIdentity);
        const egress = await this.scopedEgress.bindRun(
          run,
          inspected,
          networkAllocation,
          run.egress,
        );
        run = await this.store.writeRun({
          ...run,
          status: 'gated',
          egress,
          summary: {
            ...run.summary,
            network: networkAllocation.networkName,
          },
        });
      } else {
        run = await this.store.writeRun({
          ...run,
          status: 'gated',
          initPid,
          namespaces,
          cgroup,
          evidenceDir,
          adapterHealth,
          adapters,
          evidenceComplete,
          runtimeAttestations,
        });
      }
      const releaseIdentity = await this.inspectRuntimeIdentity(
        {
          containerId,
          runId: runner.runId,
          imageDigest,
          networkName: networkAllocation.networkName,
          inspectionNetworkName: run.burpCaptureSession?.networkName,
          inspectionNetworkId: run.burpCaptureSession?.networkId,
          sourceIpv4: networkAllocation.runnerIp,
          sourceIpv6: networkAllocation.runnerIpv6,
        },
        runtimeIdentity,
      );
      const releaseEgressPolicyHealth =
        await this.managedEgressRunHealth(run);
      if (releaseEgressPolicyHealth.ok !== true) {
        const error = new Error(
          `managed egress policy failed release verification: ${
            releaseEgressPolicyHealth.error || 'unknown policy drift'
          }`,
        );
        error.code = scopedEgress
          ? 'GUARD_EBPF_EGRESS_POLICY_UNVERIFIED'
          : 'GUARD_EGRESS_POLICY_UNVERIFIED';
        error.health = releaseEgressPolicyHealth;
        throw error;
      }
      run = await this.store.writeRun({
        ...run,
        releaseEgressPolicyHealth,
      });
      if (typeof this.adapters.runtimeHealth === 'function') {
        const releaseAdapterHealth = await this.adapters.runtimeHealth(
          run,
          context,
        );
        const releaseAdapterFailures = releaseAdapterHealth.filter(
          (entry) => entry.required && entry.ok !== true,
        );
        if (releaseAdapterFailures.length) {
          const error = new Error(
            `required guard adapters failed before runner release: ${
              releaseAdapterFailures.map((failure) => failure.name).join(', ')
            }`,
          );
          error.code = 'GUARD_REQUIRED_ADAPTER_EXITED';
          error.health = releaseAdapterFailures;
          throw error;
        }
        run = await this.store.writeRun({
          ...run,
          releaseAdapterHealth,
        });
      }
      this.assertRequiredAdaptersStillRunning(runner.runId);
      this.assertAuditCollectorStillRunning(run);
      const releaseRunner = this.verifyRunnerAuditCapability(run, releaseIdentity.inspected);
      if (workload === 'dev' && !serviceRole) await verifyToolEnvironment(
        releaseRunner,
        request.workdir,
        request.toolMode,
        run.pair?.mounts,
      );
      verifyLiveAgentMounts(releaseIdentity.inspected, request.agentMounts, releaseIdentity.initPid,
        { forceReadOnly: toolEnvironment.enabled });
      await this.docker.releaseGate(containerId);
      this.assertRequiredAdaptersStillRunning(runner.runId);
      run = await this.store.writeRun({
        ...run,
        status: 'running',
        releasedAt: new Date().toISOString(),
      });
      await this.appendAuditEvent(run.runId, {
        eventType: 'guard.run.running',
        payload: {
          containerId: run.containerId,
          mode: run.mode,
          imageDigest: run.imageDigest,
        },
      });
      return run;
    } catch (error) {
      codexLease?.cancel();
      error.runId = run.runId;
      let networkCleanupVerified =
        networkPreparationStarted === false
        || error.networkCleanupVerified === true;
      if (containerId) {
        error.containerId = containerId;
      }
      const runtimeLogTail = await this.captureStoppedRuntimeLogTail(
        containerId,
        error,
      );
      if (runtimeLogTail) {
        error.runtimeLogTail = runtimeLogTail;
        error.message += stoppedRuntimeLogSummary(runtimeLogTail);
      }
      if (!adapters.length && Array.isArray(error.attachedAdapters)) {
        adapters = error.attachedAdapters;
      }
      const failedRun = {
        ...run,
        containerId,
        adapters,
        runtimeAppArmorProfile:
          run.runtimeAppArmorProfile || runtimeAppArmor?.profilePath || null,
        apparmorProfileName:
          run.apparmorProfileName || runtimeAppArmor?.profileName || null,
        status: 'failed',
        failure: {
          message: error.message,
          code: error.code || null,
          cleanupVerified: networkCleanupVerified,
          at: new Date().toISOString(),
          ...(error.runtimeState
            ? { runtimeState: error.runtimeState }
            : {}),
          ...(error.runtimeLogTail
            ? { runtimeLogTail: error.runtimeLogTail }
            : {}),
        },
      };
      let statePersistenceError = null;
      try {
        run = await this.store.writeRun(failedRun);
      } catch (writeError) {
        run = failedRun;
        statePersistenceError = writeError.message;
      }
      let detachResults = [];
      const cleanupFailures = [];
      let containerContained = !containerId;
      let containerRemoved = false;
      let containerPaused = false;
      if (containerId && runner) {
        try {
          const containment = await this.containForCleanup(containerId, 2);
          containerContained = true;
          containerRemoved = containment.containerRemoved === true;
          containerPaused = containment.containerPaused === true;
        } catch (cleanupError) {
          cleanupFailures.push(
            cleanupFailure('docker-containment', cleanupError),
          );
        }
        if (containerContained) {
          try {
            detachResults = await this.adapters.detach(run, {
              runId: runner.runId,
              containerId,
              containerName: runner.name,
              mode: runner.mode,
              evidenceDir: this.store.evidencePath(runner.runId),
              ...artifactContext(run.profileDir),
              tetragonPolicy:
                run.runtimeTetragonPolicy ||
                artifactContext(run.profileDir).tetragonPolicy,
              tetragonPolicyName: run.tetragonPolicyName || '',
            });
            cleanupFailures.push(...criticalCleanupFailures(detachResults));
          } catch (cleanupError) {
            cleanupFailures.push(cleanupFailure('adapters', cleanupError));
          }
        }
      }
      let evidenceManifest = null;
      let evidenceFinalizationError = null;
      if (!containerContained) run = await this.finalizeHttpCapture(run);
      if (containerContained) {
        run = await this.captureFinalEgressSnapshot({
          ...run,
          detachResults,
          evidenceComplete: false,
        });
        if (httpCaptureCleanupPending(run)) {
          cleanupFailures.push(cleanupFailure('http-capture', run.httpCapture?.error));
        }
        try {
          const evidence = await finalizeRunEvidence(run, {
            stateDir: this.store.root,
          });
          evidenceManifest = evidence.manifestPath;
          await this.importFinalizedNetworkEvidence(run, evidence);
        } catch (finalizationError) {
          evidenceFinalizationError = finalizationError.message;
        }
        if (containerId && !containerRemoved) {
          try {
            await this.docker.removeContainer(containerId, true);
            containerRemoved = true;
          } catch (cleanupError) {
            if (cleanupError.statusCode === 404) {
              containerRemoved = true;
            } else {
              cleanupFailures.push(
                cleanupFailure('docker-container', cleanupError),
              );
            }
          }
        }
      }
      if (
        networkAllocation
        && containerContained
        && !httpCaptureCleanupPending(run)
        && (
          !SCOPED_EGRESS_MODES.has(run.mode)
          || containerRemoved
          || !containerPaused
        )
      ) {
        try {
          const scopedCleanup = SCOPED_EGRESS_MODES.has(run.mode);
          const backend = scopedCleanup
            ? this.scopedEgress
            : this.egress;
          const cleanupRun = {
            ...run,
            egress: {
              ...(scopedCleanup ? scopedPreparation || {} : {}),
              ...(run.egress || {}),
              networkName:
                run.egress?.networkName || networkAllocation.networkName,
              gatewayContainerId:
                run.egress?.gatewayContainerId
                || networkAllocation.gatewayContainerId
                || null,
              sourceIpv4:
                run.egress?.sourceIpv4 || networkAllocation.runnerIp,
              sourceIpv6:
                run.egress?.sourceIpv6 || networkAllocation.runnerIpv6 || null,
            },
          };
          await backend.detachRun(cleanupRun);
          networkCleanupVerified = true;
        } catch (cleanupError) {
          cleanupFailures.push({
            name: 'managed-egress',
            cleanupCritical: true,
            cleanupOk: false,
            error: cleanupError.message,
          });
        }
      }
      let apparmorResult = null;
      if (runtimeAppArmor && (containerRemoved || !containerId)) {
        apparmorResult = this.hostProfiles.remove(runtimeAppArmor.profilePath);
        if (apparmorResult.removed === false) {
          cleanupFailures.push(cleanupFailure('apparmor', apparmorResult.error));
        }
      }
      try {
        run = await this.store.writeRun({
          ...run,
          failure: {
            ...(run.failure || failedRun.failure),
            cleanupVerified: networkCleanupVerified,
          },
          status: cleanupFailures.length ? 'quarantined' : 'failed',
          detachResults,
          cleanupFailures,
          apparmorResult,
          evidenceManifest,
          evidenceFinalizationError,
          evidenceComplete: false,
          containerRemoved,
          containerPaused: containerPaused && !containerRemoved,
          statePersistenceError,
        });
      } catch (writeError) {
        error.statePersistenceError = writeError.message;
      }
      try {
        await this.closeAuditCapability(run, {
          eventType: 'guard.run.failed',
          payloadState: 'redacted',
          payload: {
            code: error.code || null,
            error: error.message,
            containerRemoved,
            cleanupFailures: cleanupFailures.map((failure) => failure.name),
          },
        });
      } catch (auditCleanupError) {
        error.auditCleanupError = auditCleanupError.message;
      }
      error.containerRemoved = containerRemoved;
      throw error;
    }
  }

  async runAction(identifier, action, options = {}) {
    const run = await this.store.findRun(identifier);
    if (!run) {
      const error = new Error(`guard run not found: ${identifier}`);
      error.statusCode = 404;
      throw error;
    }
    if (run.ordinaryInspection) {
      if (action === 'stop') return this.inspectionAction('stop', { captureId: run.runId, ownerUid: run.ownerUid });
      throw new Error('ordinary inspected workloads use their original launcher for container management');
    }
    if (run.pair && options[GUARD_PAIR_ACTION] !== true) {
      const identity = `pair-action:${run.pair.pairId}`;
      if (this.pendingRunIdentities.has(identity)) throw new Error('Guard service-pair action is already in progress');
      this.pendingRunIdentities.add(identity);
      try {
        const peer = await this.store.findRun(run.pair.peerRunId);
        if (!peer || peer.pair?.pairId !== run.pair.pairId || peer.pair.peerRunId !== run.runId) {
          if (action === 'stop' || action === 'rm') {
            await this.runAction(run.runId, action, { ...options, [GUARD_PAIR_ACTION]: true });
          }
          throw new Error('Guard service-pair peer is missing or has changed');
        }
        const workloadRun = run.pair.role === 'workload' ? run : peer;
        const serviceRun = run.pair.role === 'service' ? run : peer;
        if (action === 'attach') {
          if (run.pair.status !== 'ready' || peer.pair.status !== 'ready') {
            throw new Error('Guard service pair is not ready for attachment');
          }
          assertPairNamespaces(workloadRun, serviceRun);
          await this.runAction(serviceRun.runId, action, { ...options, [GUARD_PAIR_ACTION]: true });
          return await this.runAction(workloadRun.runId, action, { ...options, [GUARD_PAIR_ACTION]: true });
        }
        if (!['stop', 'rm'].includes(action)) throw new Error('Guard service pairs support attach, stop, and rm; recreate requires a fresh reviewed pair request');
        const results = [];
        const failures = [];
        for (const member of [workloadRun, serviceRun]) {
          try { results.push(await this.runAction(member.runId, action, { ...options, [GUARD_PAIR_ACTION]: true })); }
          catch (error) { failures.push({ role: member.pair.role, error: error.message }); }
        }
        if (failures.length) {
          const error = new Error('Guard could not complete the action for both service-pair roles');
          error.pairFailures = failures;
          throw error;
        }
        return { ...results[0], pairService: results[1] };
      } finally { this.pendingRunIdentities.delete(identity); }
    }
    if (this.pendingRunActions.has(run.runId)) {
      const error = new Error(`guard run action is already in progress: ${run.runId}`);
      error.code = 'GUARD_RUN_ACTION_CONFLICT';
      error.statusCode = 409;
      throw error;
    }
    this.pendingRunActions.add(run.runId);
    try {
      return await this.runActionExclusive(run, identifier, action, options);
    } catch (error) {
      if ((action === 'stop' || action === 'rm') && auditBoundRun(run)) {
        // A failed Docker stop/remove does not prove containment. Keep the
        // broker and source collector alive so a still-running workload
        // cannot continue outside the canonical audit path.
        await this.appendAuditEvent(run.runId, {
          eventType: `guard.run.${action}-failed`,
          payloadState: 'redacted',
          payload: {
            code: error.code || null,
            error: error.message,
          },
        }).catch((auditError) => {
          error.auditCleanupError = auditError.message;
        });
      }
      throw error;
    } finally {
      this.pendingRunActions.delete(run.runId);
    }
  }

  async runActionExclusive(run, identifier, action, options = {}) {
    if (action === 'attach') {
      if (run.status !== 'running') {
        const error = new Error(
          `guard run is not attachable in status ${run.status || 'unknown'}: ${identifier}`,
        );
        error.code = 'GUARD_RUN_NOT_RUNNING';
        error.statusCode = 409;
        throw error;
      }
      const failures = [];
      let runtimeIdentity = null;
      try {
        runtimeIdentity = await this.inspectRuntimeIdentity(
          {
            containerId: run.containerId,
            runId: run.runId,
            imageDigest: run.imageDigest,
            networkName: run.egress?.networkName,
            inspectionNetworkName: run.burpCaptureSession?.networkName,
            inspectionNetworkId: run.burpCaptureSession?.networkId,
            sourceIpv4: run.egress?.sourceIpv4,
            sourceIpv6: run.egress?.sourceIpv6,
          },
          {
            initPid: run.initPid,
            namespaces: run.namespaces,
            cgroup: run.cgroup,
          },
        );
        const attachedRunner = this.verifyRunnerAuditCapability(run, runtimeIdentity.inspected);
        if (run.workload !== 'run' && run.pair?.role !== 'service') await verifyToolEnvironment(
          attachedRunner,
          run.workdir,
          options.toolMode,
          run.pair?.mounts,
        );
      } catch (error) {
        failures.push({
          name: 'runtime-identity',
          required: true,
          ok: false,
          code: error.code || null,
          error: error.message,
          ...(error.runtimeState
            ? { runtimeState: sanitizeStoppedRuntimeState(error.runtimeState) }
            : {}),
        });
      }
      const scopedEgress = SCOPED_EGRESS_MODES.has(run.mode);
      let egressHealth = { ok: true };
      if (!scopedEgress) {
        try {
          egressHealth = await this.egress.health();
        } catch (error) {
          egressHealth = {
            name: 'managed-egress',
            required: true,
            ok: false,
            error: error.message,
          };
        }
        if (egressHealth.ok !== true) {
          failures.push({
            name: 'managed-egress',
            required: true,
            ...egressHealth,
            ok: false,
          });
        } else if (
          !run.egress?.gatewayContainerId
          || egressHealth.containerId !== run.egress.gatewayContainerId
        ) {
          failures.push({
            name: 'managed-egress-identity',
            required: true,
            ok: false,
            error: 'managed egress gateway container identity changed',
          });
        }
      }
      const egressPolicyHealth = await this.managedEgressRunHealth(run);
      if (egressPolicyHealth.ok !== true) {
        failures.push({
          name: 'managed-egress-policy',
          required: true,
          ...egressPolicyHealth,
          ok: false,
        });
      }
      const context = {
        runId: run.runId,
        containerId: run.containerId,
        containerName: run.name,
        mode: run.mode,
        imageDigest: run.imageDigest || '',
        initPid: run.initPid || '',
        cgroupNamespace: run.namespaces?.cgroup || '',
        cgroupPath: run.cgroup?.path || '',
        cgroupId: run.cgroup?.id || '',
        mountNamespace: run.namespaces?.mnt || '',
        networkNamespace: run.namespaces?.net || '',
        evidenceDir: run.evidenceDir || this.store.evidencePath(run.runId),
        managedDns: run.egress?.gatewayIpv4 || '',
        runnerIp: run.egress?.sourceIpv4 || '',
        networkName: run.egress?.networkName || '',
        grantsPath: path.join(this.store.root, 'grants', 'current.json'),
        ...artifactContext(run.profileDir),
        tetragonPolicy:
          run.runtimeTetragonPolicy ||
          artifactContext(run.profileDir).tetragonPolicy,
        tetragonPolicyName: run.tetragonPolicyName || '',
      };
      let adapterHealth;
      try {
        adapterHealth = await this.adapters.runtimeHealth(run, context);
      } catch (error) {
        adapterHealth = [
          {
            name: 'adapter-controller',
            required: true,
            ok: false,
            error: error.message,
          },
        ];
      }
      failures.push(
        ...adapterHealth.filter((entry) => entry.required && !entry.ok),
      );
      if (failures.length) {
        let quarantine = null;
        let quarantineError = null;
        try {
          quarantine = await this.quarantineRun(run, failures);
        } catch (error) {
          quarantineError = error.message;
        }
        const error = new Error(
          `guard run failed attach revalidation: ${failures
            .map((failure) => failure.name)
            .join(', ')}`,
        );
        error.code = 'GUARD_ATTACH_REVALIDATION_FAILED';
        error.statusCode = 409;
        error.health = {
          failures,
          quarantineStatus: quarantine?.status || null,
          quarantineError,
        };
        throw error;
      }
      return {
        ...run,
        attachment: {
          validated: true,
          validatedAt: new Date().toISOString(),
          containerId: run.containerId,
          dockerSocket: this.docker.socketPath || DEFAULT_DOCKER_SOCKET,
          initPid: runtimeIdentity.initPid,
          namespaces: runtimeIdentity.namespaces,
          cgroup: runtimeIdentity.cgroup,
          networkName: run.egress?.networkName || null,
          inspectionNetworkName: run.burpCaptureSession?.networkName,
          inspectionNetworkId: run.burpCaptureSession?.networkId,
          sourceIpv4: run.egress?.sourceIpv4 || null,
          sourceIpv6: run.egress?.sourceIpv6 || null,
          gatewayContainerId: run.egress?.gatewayContainerId || null,
          adapters: adapterHealth.map((entry) => ({
            name: entry.name,
            required: entry.required,
            ok: entry.ok,
          })),
        },
      };
    }
    if (!run.containerId) {
      if (action !== 'rm') {
        throw new Error(`guard run has no container: ${identifier}`);
      }
      if (
        run.failure?.cleanupVerified !== true
        && !PRE_NETWORK_FAILURE_CODES.has(run.failure?.code)
      ) {
        const error = new Error(
          `refusing removal because pre-container cleanup is unverified: ${identifier}`,
        );
        error.code = 'GUARD_CLEANUP_INCOMPLETE';
        error.statusCode = 409;
        throw error;
      }
      const cleanupFailures = (run.cleanupFailures || []).filter(
        (failure) => failure.cleanupCritical === true,
      );
      const nonRetryableCleanupFailures = cleanupFailures.filter(
        (failure) =>
          failure.name !== 'apparmor' || !run.runtimeAppArmorProfile,
      );
      if (
        run.quarantineActive === true
        || nonRetryableCleanupFailures.length
      ) {
        const error = new Error(
          `refusing removal while critical cleanup is incomplete${
            nonRetryableCleanupFailures.length
              ? `: ${nonRetryableCleanupFailures
                  .map((failure) => failure.name)
                  .join(', ')}`
              : ''
          }`,
        );
        error.code = 'GUARD_CLEANUP_INCOMPLETE';
        error.statusCode = 409;
        throw error;
      }
      const apparmorResult = run.apparmorResult?.removed
        ? run.apparmorResult
        : run.runtimeAppArmorProfile
          ? this.hostProfiles.remove(run.runtimeAppArmorProfile)
          : null;
      if (apparmorResult?.removed === false) {
        await this.store.writeRun({
          ...run,
          status: 'quarantined',
          quarantineActive: false,
          evidenceComplete: false,
          cleanupFailures: [cleanupFailure('apparmor', apparmorResult.error)],
          apparmorResult,
        });
        const error = new Error(
          'refusing removal while AppArmor cleanup is incomplete',
        );
        error.code = 'GUARD_CLEANUP_INCOMPLETE';
        error.statusCode = 409;
        throw error;
      }
      await this.closeAuditCapability(run, {
        eventType: 'guard.run.removed',
        payload: {
          priorStatus: run.status || null,
          containerRemoved: true,
        },
      });
      await this.store.removeRun(run.runId);
      return {
        ...run,
        status: 'removed',
        apparmorResult,
        containerRemoved: true,
        containerPaused: false,
      };
    }
    const context = {
      runId: run.runId,
      containerId: run.containerId,
      containerName: run.name,
      mode: run.mode,
      evidenceDir: run.evidenceDir || this.store.evidencePath(run.runId),
      ...artifactContext(run.profileDir),
      tetragonPolicy:
        run.runtimeTetragonPolicy || artifactContext(run.profileDir).tetragonPolicy,
      tetragonPolicyName: run.tetragonPolicyName || '',
    };
    if (action === 'stop') {
      // Notty drains PTY output and its terminal.exit receipt for up to 15s.
      // Keep Docker's SIGKILL deadline beyond that application-level budget.
      const stopTimeoutSeconds = Math.max(Number(options.timeoutSeconds) || 0, 20);
      await this.docker.stopContainer(run.containerId, stopTimeoutSeconds);
      const detachResults = await this.adapters.detach(run, context);
      const apparmorResult = run.runtimeAppArmorProfile
        ? this.hostProfiles.remove(run.runtimeAppArmorProfile)
        : null;
      const cleanupFailures = criticalCleanupFailures(detachResults);
      if (apparmorResult?.removed === false) {
        cleanupFailures.push({
          name: 'apparmor',
          cleanupCritical: true,
          cleanupOk: false,
          error: apparmorResult.error,
        });
      }
      const finalRun = await this.captureFinalEgressSnapshot({
        ...run,
        detachResults,
        evidenceComplete:
          run.evidenceComplete &&
          detachResults.every((result) => result.ok !== false),
      });
      if (httpCaptureCleanupPending(finalRun)) {
        cleanupFailures.push(cleanupFailure('http-capture', finalRun.httpCapture?.error));
      }
      let evidence;
      try {
        evidence = await finalizeRunEvidence(
          finalRun,
          { stateDir: this.store.root },
        );
        await this.importFinalizedNetworkEvidence(finalRun, evidence);
      } catch (error) {
        await this.store.writeRun({
          ...finalRun,
          status: 'quarantined',
          quarantineActive: false,
          stoppedAt: new Date().toISOString(),
          detachResults,
          cleanupFailures,
          apparmorResult,
          evidenceComplete: false,
          evidenceFinalizationError: error.message,
        });
        throw error;
      }
      const stoppedRun = await this.store.writeRun({
        ...finalRun,
        status: cleanupFailures.length ? 'quarantined' : 'stopped',
        stoppedAt: new Date().toISOString(),
        detachResults,
        cleanupFailures,
        apparmorResult,
        evidenceManifest: evidence.manifestPath,
        evidenceComplete: evidence.manifest.complete,
      });
      await this.closeAuditCapability(stoppedRun, {
        eventType: cleanupFailures.length
          ? 'guard.run.quarantined'
          : 'guard.run.stopped',
        payload: {
          cleanupFailures: cleanupFailures.map((failure) => failure.name),
          evidenceComplete: evidence.manifest.complete,
        },
      });
      return stoppedRun;
    }
    if (action === 'rm') {
      let detachResults = run.detachResults || [];
      let evidenceManifest = run.evidenceManifest || null;
      let evidenceComplete = run.evidenceComplete;
      let cleanupAttemptResults = [];
      let currentRun = run;
      let containerRemoved = run.containerRemoved === true;
      let containerPaused = run.containerPaused === true && !containerRemoved;
      const retryCriticalCleanup =
        run.quarantineActive === true ||
        (run.cleanupFailures || []).some(
          (failure) => failure.cleanupCritical === true,
        );
      if (!containerRemoved) {
        try {
          const containment = await this.containForCleanup(run.containerId, 5);
          containerRemoved =
            containerRemoved || containment.containerRemoved === true;
          containerPaused =
            !containerRemoved && containment.containerPaused === true;
        } catch (error) {
          await this.store.writeRun({
            ...run,
            status: 'quarantined',
            quarantineActive: true,
            evidenceComplete: false,
            cleanupFailures: [
              ...(run.cleanupFailures || []).filter(
                (failure) => failure.name !== 'docker-containment',
              ),
              cleanupFailure('docker-containment', error),
            ],
          });
          throw error;
        }
      }
      const needsAdapterCleanup =
        run.status === 'running' ||
        retryCriticalCleanup ||
        ((run.adapters || []).length > 0 && detachResults.length === 0);
      if (run.status === 'running') {
        detachResults = await this.adapters.detach(run, context);
        cleanupAttemptResults = detachResults;
        currentRun = await this.captureFinalEgressSnapshot({
          ...run,
          detachResults,
          evidenceComplete:
            run.evidenceComplete &&
            detachResults.every((result) => result.ok !== false),
        });
        let evidence;
        try {
          evidence = await finalizeRunEvidence(
            currentRun,
            { stateDir: this.store.root },
          );
          await this.importFinalizedNetworkEvidence(currentRun, evidence);
        } catch (error) {
          await this.store.writeRun({
            ...currentRun,
            status: 'quarantined',
            quarantineActive: !containerRemoved,
            stoppedAt: new Date().toISOString(),
            detachResults,
            evidenceComplete: false,
            evidenceFinalizationError: error.message,
            containerRemoved,
            containerPaused,
          });
          throw error;
        }
        evidenceManifest = evidence.manifestPath;
        evidenceComplete = evidence.manifest.complete;
      } else if (needsAdapterCleanup) {
        const retryRun = {
          ...run,
          adapters: retryCriticalCleanup
            ? (run.adapters || []).filter(
                (adapter) => adapter.cleanupCritical === true,
              )
            : run.adapters || [],
        };
        cleanupAttemptResults = await this.adapters.detach(retryRun, context);
        detachResults = [
          ...(run.detachResults || []).filter(
            (result) => result.cleanupCritical !== true,
          ),
          ...cleanupAttemptResults,
        ];
      }
      if (currentRun.httpCaptureSession && httpCaptureCleanupPending(currentRun)) {
        currentRun = await this.captureFinalEgressSnapshot(currentRun);
      }
      const cleanupFailures = criticalCleanupFailures(cleanupAttemptResults);
      if (httpCaptureCleanupPending(currentRun)) {
        cleanupFailures.push(cleanupFailure('http-capture', currentRun.httpCapture?.error));
      }
      if (currentRun.httpCapture?.status === 'failed') evidenceComplete = false;
      if (cleanupFailures.length) {
        await this.store.writeRun({
          ...currentRun,
          status: 'quarantined',
          quarantineActive: !containerRemoved,
          detachResults,
          cleanupFailures,
          evidenceManifest,
          evidenceComplete,
          containerRemoved,
          containerPaused,
        });
        const error = new Error(
          `refusing removal while critical cleanup is incomplete: ${cleanupFailures
            .map((failure) => failure.name)
            .join(', ')}`,
        );
        error.code = 'GUARD_CLEANUP_INCOMPLETE';
        error.statusCode = 409;
        throw error;
      }
      if (!containerRemoved) {
        try {
          await this.docker.removeContainer(run.containerId, true);
          containerRemoved = true;
          containerPaused = false;
        } catch (error) {
          if (error.statusCode === 404) {
            containerRemoved = true;
            containerPaused = false;
          } else {
            const containerFailure = cleanupFailure('docker-container', error);
            await this.store.writeRun({
              ...currentRun,
              status: 'quarantined',
              quarantineActive: true,
              detachResults,
              cleanupFailures: [containerFailure],
              evidenceManifest,
              evidenceComplete: false,
              containerRemoved: false,
              containerPaused,
            });
            throw error;
          }
        }
      }
      const apparmorResult = run.apparmorResult?.removed
        ? run.apparmorResult
        : run.runtimeAppArmorProfile
          ? this.hostProfiles.remove(run.runtimeAppArmorProfile)
          : null;
      if (apparmorResult?.removed === false) {
        const apparmorFailure = cleanupFailure(
          'apparmor',
          apparmorResult.error,
        );
        await this.store.writeRun({
          ...currentRun,
          status: 'quarantined',
          quarantineActive: false,
          detachResults,
          cleanupFailures: [apparmorFailure],
          apparmorResult,
          evidenceManifest,
          evidenceComplete,
          containerRemoved,
          containerPaused: false,
        });
        const error = new Error(
          'refusing removal while AppArmor cleanup is incomplete',
        );
        error.code = 'GUARD_CLEANUP_INCOMPLETE';
        error.statusCode = 409;
        throw error;
      }
      let egressResult;
      try {
        const backend = SCOPED_EGRESS_MODES.has(currentRun.mode)
          ? this.scopedEgress
          : this.egress;
        egressResult = await backend.detachRun(currentRun);
      } catch (error) {
        await this.store.writeRun({
          ...currentRun,
          status: 'quarantined',
          detachResults,
          cleanupFailures: [
            {
              name: 'managed-egress',
              cleanupCritical: true,
              cleanupOk: false,
              error: error.message,
            },
          ],
          apparmorResult,
          evidenceManifest,
          evidenceComplete,
          containerRemoved,
          containerPaused: false,
        });
        throw error;
      }
      const removedRun = {
        ...currentRun,
        status: 'removed',
        detachResults,
        cleanupFailures,
        evidenceManifest,
        evidenceComplete,
        egressResult,
        apparmorResult,
        containerRemoved,
        containerPaused: false,
      };
      await this.closeAuditCapability(currentRun, {
        eventType: 'guard.run.removed',
        payload: {
          priorStatus: currentRun.status || null,
          containerRemoved,
          evidenceComplete: Boolean(evidenceComplete),
        },
      });
      await this.store.removeRun(run.runId);
      return removedRun;
    }
    throw new TypeError(`unsupported action: ${action}`);
  }

  async quarantineRun(run, failures, pairAction = null) {
    if (run.pair && pairAction !== GUARD_PAIR_ACTION) {
      const peer = await this.store.findRun(run.pair.peerRunId);
      const members = [run];
      if (peer?.pair?.pairId === run.pair.pairId && peer.pair.peerRunId === run.runId) members.push(peer);
      let result;
      const errors = [];
      for (const member of members) {
        try {
          const contained = await this.quarantineRun(member, failures, GUARD_PAIR_ACTION);
          if (member.runId === run.runId) result = contained;
        } catch (error) { errors.push(error); }
      }
      if (errors.length) throw new AggregateError(errors, 'Guard service-pair quarantine failed');
      return result;
    }
    try {
      const quarantined = await this.quarantineRunExclusive(run, failures);
      const event = {
        eventType: 'guard.run.quarantined',
        payloadState: 'redacted',
        payload: {
          failures: failures.map((failure) => ({
            name: failure.name,
            code: failure.code || null,
          })),
          containerRemoved: quarantined.containerRemoved === true,
          containerPaused: quarantined.containerPaused === true,
          quarantineActive: quarantined.quarantineActive === true,
        },
      };
      if (quarantined.containerRemoved === true || quarantined.containerPaused === true) {
        await this.closeAuditCapability(quarantined, event);
      } else if (auditBoundRun(quarantined)) {
        await this.appendAuditEvent(quarantined.runId, {
          ...event,
          eventType: 'guard.run.quarantine-failed',
        });
      }
      return quarantined;
    } catch (error) {
      const current = await this.store.readRun(run.runId).catch(() => run);
      const event = {
        eventType: 'guard.run.quarantine-failed',
        payloadState: 'redacted',
        payload: {
          code: error.code || null,
          error: error.message,
        },
      };
      const recordFailure = current.containerRemoved === true || current.containerPaused === true
        ? this.closeAuditCapability(current, event)
        : auditBoundRun(current)
          ? this.appendAuditEvent(current.runId, event)
          : Promise.resolve();
      await recordFailure.catch((auditError) => {
        error.auditCleanupError = auditError.message;
      });
      throw error;
    }
  }

  async quarantineRunExclusive(run, failures) {
    const quarantinedAt = new Date().toISOString();
    // A stopped runner cannot be paused, so emergency removal would otherwise
    // discard its crash output. Capture only known stopped-runtime failures;
    // diagnostics must not delay containment of a live, drifted runner.
    const stoppedFailure = failures.find(
      (failure) => failure.name === 'runtime-identity' && failure.runtimeState,
    );
    const runtimeLogTail = await this.captureStoppedRuntimeLogTail(
      run.containerId,
      stoppedFailure,
    );
    let pauseError = null;
    let emergencyRemovalError = null;
    let containerRemoved = false;
    let contained = false;
    try {
      await this.docker.pauseContainer(run.containerId);
      contained = true;
    } catch (error) {
      pauseError = error.message;
      try {
        await this.docker.removeContainer(run.containerId, true);
        containerRemoved = true;
        contained = true;
      } catch (removalError) {
        if (removalError.statusCode === 404) {
          containerRemoved = true;
          contained = true;
        } else {
          emergencyRemovalError = removalError.message;
        }
      }
    }
    const containmentFailures = contained
      ? []
      : [cleanupFailure(
        'docker-containment',
        new Error(
          emergencyRemovalError
            ? `${pauseError}; force removal failed: ${emergencyRemovalError}`
            : pauseError || 'runner could not be contained',
        ),
      )];
    let current = await this.store.writeRun({
      ...run,
      status: 'quarantined',
      quarantineActive: !containerRemoved,
      quarantinedAt,
      quarantine: {
        reason: 'runtime guard health failure',
        failures,
        ...(runtimeLogTail ? { runtimeLogTail } : {}),
        pauseError,
        emergencyRemovalError,
      },
      evidenceComplete: false,
      cleanupFailures: containmentFailures,
      containerRemoved,
      containerPaused: contained && !containerRemoved,
    });
    if (!contained) {
      if (!current.httpCaptureSession) return current;
      current = await this.finalizeHttpCapture(current);
      return this.store.writeRun(current);
    }
    const context = {
      runId: run.runId,
      containerId: run.containerId,
      containerName: run.name,
      mode: run.mode,
      evidenceDir: run.evidenceDir || this.store.evidencePath(run.runId),
      cgroupPath: run.cgroup?.path || '',
      cgroupId: run.cgroup?.id || '',
      ...artifactContext(run.profileDir),
      tetragonPolicy:
        run.runtimeTetragonPolicy || artifactContext(run.profileDir).tetragonPolicy,
      tetragonPolicyName: run.tetragonPolicyName || '',
    };
    let detachResults = [];
    try {
      detachResults = await this.adapters.detach(run, context);
    } catch (error) {
      detachResults = [
        {
          name: 'adapters',
          ok: false,
          cleanupCritical: true,
          cleanupOk: false,
          error: error.message,
        },
      ];
    }
    const cleanupFailures = [
      ...containmentFailures,
      ...criticalCleanupFailures(detachResults),
    ];
    let apparmorResult = null;
    let evidenceManifest = null;
    current = await this.captureFinalEgressSnapshot({
      ...current,
      detachResults,
      evidenceComplete: false,
    });
    if (httpCaptureCleanupPending(current)) {
      cleanupFailures.push(cleanupFailure('http-capture', current.httpCapture?.error));
    }
    try {
      const finalizationRun = {
        ...current,
        detachResults,
        evidenceComplete: false,
      };
      const evidence = await finalizeRunEvidence(
        finalizationRun,
        { stateDir: this.store.root },
      );
      evidenceManifest = evidence.manifestPath;
      await this.importFinalizedNetworkEvidence(finalizationRun, evidence);
    } catch (error) {
      cleanupFailures.push({
        name: 'evidence-finalizer',
        cleanupCritical: false,
        cleanupOk: false,
        error: error.message,
      });
    }
    if (!containerRemoved) {
      try {
        await this.docker.removeContainer(run.containerId, true);
        containerRemoved = true;
      } catch (error) {
        if (error.statusCode === 404) {
          containerRemoved = true;
        } else {
          cleanupFailures.push(cleanupFailure('docker-container', error));
        }
      }
    }
    let egressResult = null;
    if (containerRemoved && SCOPED_EGRESS_MODES.has(run.mode)
        && !httpCaptureCleanupPending(current)) {
      try {
        egressResult = await this.scopedEgress.detachRun({
          ...current,
          containerRemoved: true,
          containerPaused: false,
        });
        if (egressResult?.ok !== true) {
          throw new Error('nosh-egress backend detach returned no success attestation');
        }
      } catch (error) {
        cleanupFailures.push({
          name: 'nosh-egress-backend',
          cleanupCritical: true,
          cleanupOk: false,
          error: error.message,
        });
      }
    }
    if (containerRemoved && run.runtimeAppArmorProfile) {
      apparmorResult = this.hostProfiles.remove(run.runtimeAppArmorProfile);
      if (apparmorResult.removed === false) {
        cleanupFailures.push(cleanupFailure('apparmor', apparmorResult.error));
      }
    }
    const quarantineActive = !containerRemoved || cleanupFailures.some(
      (failure) => failure.cleanupCritical === true,
    );
    current = await this.store.writeRun({
      ...current,
      status: 'quarantined',
      quarantineActive,
      stoppedAt: containerRemoved ? new Date().toISOString() : null,
      detachResults,
      cleanupFailures,
      apparmorResult,
      evidenceManifest,
      evidenceComplete: false,
      containerRemoved,
      containerPaused: contained && !containerRemoved,
      egressResult,
    });
    return current;
  }

  async handleRequiredAdapterExit(runId, failure) {
    const ordinary = await this.store.readRun(runId).catch(() => null);
    if (ordinary?.ordinaryInspection) {
      return this.ordinaryInspection.serial(runId, async () => {
        const run = await this.store.readRun(runId);
        if (['failed','stopped'].includes(run.status)) return;
        await this.ordinaryInspection.openGap(run, 'audit-capability-lost');
        return this.ordinaryInspection.finish(run, true, 'audit-capability-lost');
      });
    }
    const retainedFailure = {
      name: failure?.name || 'required-adapter',
      required: true,
      ok: false,
      code: 'GUARD_REQUIRED_ADAPTER_EXITED',
      error: failure?.error || 'required adapter exited unexpectedly',
      ...(Number.isInteger(failure?.exitCode)
        ? { exitCode: failure.exitCode }
        : {}),
      ...(failure?.exitSignal ? { exitSignal: failure.exitSignal } : {}),
      ...(failure?.exitedAt ? { exitedAt: failure.exitedAt } : {}),
    };
    this.requiredAdapterExitFailures.set(runId, retainedFailure);
    if (this.pendingRunStarts.has(runId)) {
      let startupRun;
      try {
        startupRun = await this.store.readRun(runId);
      } catch {
        return { runId, status: 'startup-run-not-found' };
      }
      if (!startupRun.containerId || startupRun.containerRemoved === true) {
        return { runId, status: 'startup-exit-recorded' };
      }
      try {
        await this.docker.pauseContainer(startupRun.containerId);
        return { runId, status: 'startup-run-paused' };
      } catch (pauseError) {
        try {
          await this.docker.removeContainer(startupRun.containerId, true);
          return {
            runId,
            status: 'startup-run-removed',
            pauseError: pauseError.message,
          };
        } catch (removalError) {
          if (removalError.statusCode === 404) {
            return {
              runId,
              status: 'startup-run-absent',
              pauseError: pauseError.message,
            };
          }
          return {
            runId,
            status: 'startup-containment-failed',
            pauseError: pauseError.message,
            removalError: removalError.message,
          };
        }
      }
    }
    if (this.pendingRunActions.has(runId)) {
      if (this.requiredAdapterExitFailures.get(runId) === retainedFailure) {
        this.requiredAdapterExitFailures.delete(runId);
      }
      return { runId, status: 'lifecycle-action-in-progress' };
    }
    let run;
    try {
      run = await this.store.readRun(runId);
    } catch {
      return { runId, status: 'run-not-found' };
    }
    if (run.status !== 'running') {
      if (this.requiredAdapterExitFailures.get(runId) === retainedFailure) {
        this.requiredAdapterExitFailures.delete(runId);
      }
      return { runId, status: 'run-not-running' };
    }
    this.pendingRunActions.add(runId);
    try {
      const current = await this.store.readRun(runId);
      if (current.status !== 'running') {
        return { runId, status: 'run-not-running' };
      }
      return await this.quarantineRun(current, [retainedFailure]);
    } catch (error) {
      return {
        runId,
        status: 'quarantine-error',
        error: error.message,
      };
    } finally {
      this.pendingRunActions.delete(runId);
      if (this.requiredAdapterExitFailures.get(runId) === retainedFailure) {
        this.requiredAdapterExitFailures.delete(runId);
      }
    }
  }

  async watchdogTick() {
    if (this.watchdogRunning) {
      return [];
    }
    this.watchdogRunning = true;
    try {
      const runs = (await this.store.listRuns()).filter(
        (run) => run.status === 'running' && !run.ordinaryInspection,
      );
      if (!runs.length) {
        return [];
      }
      let egressHealth;
      try {
        egressHealth = await this.egress.health();
      } catch (error) {
        egressHealth = { ok: false, error: error.message };
      }
      const results = [];
      for (const run of runs) {
        if (this.pendingRunActions.has(run.runId)) {
          continue;
        }
        if (run.pair && this.pendingRunIdentities.has(`pair-start:${run.pair.pairId}`)) continue;
        const runtimeFailures = [];
        if (run.pair) {
          const peer = await this.store.findRun(run.pair.peerRunId);
          if (!peer || peer.status !== 'running' || peer.pair?.pairId !== run.pair.pairId
              || peer.pair.peerRunId !== run.runId || run.pair.status !== 'ready'
              || peer.pair.status !== 'ready') {
            runtimeFailures.push({ name: 'service-pair-peer', required: true, ok: false,
              error: 'paired role is no longer running with the admitted identity' });
          } else {
            try { assertPairNamespaces(run, peer); }
            catch (error) { runtimeFailures.push({ name: 'service-pair-isolation', required: true,
              ok: false, code: error.code, error: error.message }); }
          }
        }
        let runtimeIdentity = null;
        try {
          runtimeIdentity = await this.inspectRuntimeIdentity(
            {
              containerId: run.containerId,
              runId: run.runId,
              imageDigest: run.imageDigest,
              networkName: run.egress?.networkName,
              inspectionNetworkName: run.burpCaptureSession?.networkName,
              inspectionNetworkId: run.burpCaptureSession?.networkId,
              sourceIpv4: run.egress?.sourceIpv4,
              sourceIpv6: run.egress?.sourceIpv6,
            },
            {
              initPid: run.initPid,
              namespaces: run.namespaces,
              cgroup: run.cgroup,
            },
          );
        } catch (error) {
          runtimeFailures.push({
            name: 'runtime-identity',
            required: true,
            ok: false,
            code: error.code || null,
            error: error.message,
            ...(error.runtimeState
              ? { runtimeState: sanitizeStoppedRuntimeState(error.runtimeState) }
              : {}),
          });
        }
        if (runtimeIdentity && run.audit?.required === true) {
          try {
            this.verifyRunnerAuditCapability(run, runtimeIdentity.inspected);
            await verifyAuditWorkspaceBinding(run);
          } catch (error) {
            runtimeFailures.push({
              name: 'audit-capability',
              required: true,
              ok: false,
              code: error.code || null,
              error: error.message,
            });
          }
        }
        const scopedEgress = SCOPED_EGRESS_MODES.has(run.mode);
        if (
          !scopedEgress
          && egressHealth.ok
          && (
            !run.egress?.gatewayContainerId
            || egressHealth.containerId !== run.egress.gatewayContainerId
          )
        ) {
          runtimeFailures.push({
            name: 'managed-egress-identity',
            required: true,
            ok: false,
            error: 'managed egress gateway container identity changed',
          });
        }
        const egressPolicyHealth = await this.managedEgressRunHealth(run);
        if (egressPolicyHealth.ok !== true) {
          runtimeFailures.push({
            name: 'managed-egress-policy',
            required: true,
            ...egressPolicyHealth,
            ok: false,
          });
        }
        const context = {
          runId: run.runId,
          containerId: run.containerId,
          containerName: run.name,
          mode: run.mode,
          evidenceDir: run.evidenceDir || this.store.evidencePath(run.runId),
          cgroupPath: run.cgroup?.path || '',
          cgroupId: run.cgroup?.id || '',
          ...artifactContext(run.profileDir),
          tetragonPolicy:
            run.runtimeTetragonPolicy ||
            artifactContext(run.profileDir).tetragonPolicy,
          tetragonPolicyName: run.tetragonPolicyName || '',
        };
        let adapterHealth;
        try {
          adapterHealth = await this.adapters.runtimeHealth(run, context);
        } catch (error) {
          adapterHealth = [
            {
              name: 'adapter-controller',
              required: true,
              ok: false,
              error: error.message,
            },
          ];
        }
        const failures = [
          ...runtimeFailures,
          ...(!scopedEgress && !egressHealth.ok
            ? [{ name: 'managed-egress', ...egressHealth }]
            : []),
          ...adapterHealth.filter((entry) => entry.required && !entry.ok),
        ];
        if (failures.length) {
          if (this.pendingRunActions.has(run.runId)) {
            continue;
          }
          let currentRun;
          try {
            currentRun = await this.store.readRun(run.runId);
          } catch {
            continue;
          }
          if (
            currentRun.status !== 'running'
            || currentRun.updatedAt !== run.updatedAt
            || this.pendingRunActions.has(run.runId)
          ) {
            continue;
          }
          this.pendingRunActions.add(run.runId);
          try {
            results.push(await this.quarantineRun(currentRun, failures));
          } catch (error) {
            results.push({
              runId: run.runId,
              status: 'quarantine-error',
              error: error.message,
            });
          } finally {
            this.pendingRunActions.delete(run.runId);
          }
        }
      }
      return results;
    } finally {
      this.watchdogRunning = false;
    }
  }

  async shutdown() {
    await this.ordinaryInspection.tick(true);
    const runs = (await this.store.listRuns()).filter(
      (run) => run.status === 'running' && !run.ordinaryInspection,
    );
    const results = [];
    for (const run of runs) {
      if (this.pendingRunActions.has(run.runId)) {
        results.push({
          runId: run.runId,
          status: 'quarantine-error',
          error: 'another lifecycle action is already in progress',
        });
        continue;
      }
      this.pendingRunActions.add(run.runId);
      try {
        let currentRun;
        try {
          currentRun = await this.store.readRun(run.runId);
        } catch {
          continue;
        }
        if (
          currentRun.status !== 'running' ||
          currentRun.updatedAt !== run.updatedAt
        ) {
          continue;
        }
        results.push(
          await this.quarantineRun(currentRun, [
            {
              name: 'guard-daemon',
              required: true,
              ok: false,
              error: 'guard daemon is shutting down',
            },
          ]),
        );
      } catch (error) {
        results.push({
          runId: run.runId,
          status: 'quarantine-error',
          error: error.message,
          failures: [
          {
            name: 'guard-daemon',
            required: true,
            ok: false,
            error: 'guard daemon is shutting down',
          },
          ],
        });
      } finally {
        this.pendingRunActions.delete(run.runId);
      }
    }
    return results;
  }

  listRuns() {
    return this.store.listRuns();
  }
}
