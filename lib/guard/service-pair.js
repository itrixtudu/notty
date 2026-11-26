import crypto from 'node:crypto';
import { stableStringify } from './stable.js';
import { DEFAULT_RESOURCE_LIMITS } from '../guardd/constants.js';

const DIGEST = /^sha256:[a-f0-9]{64}$/;
const ROLES = new Set(['workload', 'service']);

function exactObject(value, keys, label) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
      || Object.keys(value).sort().join(',') !== [...keys].sort().join(',')) {
    throw new TypeError(`${label} has an invalid field inventory`);
  }
  return value;
}

export function normalizeRoleBinding(value) {
  if (value == null) return null;
  exactObject(value, ['role', 'pairDigest'], 'Guard role binding');
  if (!ROLES.has(value.role) || !DIGEST.test(value.pairDigest || '')) {
    throw new TypeError('Guard role binding requires service/workload and an exact pair digest');
  }
  return { role: value.role, pairDigest: value.pairDigest };
}

export function assertRoleBinding(actual, expected) {
  if (stableStringify(normalizeRoleBinding(actual))
      !== stableStringify(normalizeRoleBinding(expected))) {
    const error = new Error('Guard policy does not bind the exact service-pair role and configuration');
    error.code = 'GUARD_SERVICE_PAIR_POLICY_MISMATCH';
    throw error;
  }
}

function resources(value, label) {
  exactObject(value, Object.keys(DEFAULT_RESOURCE_LIMITS), label);
  for (const [key, limit] of Object.entries(value)) {
    if (!Number.isSafeInteger(limit) || limit <= 0 || limit > DEFAULT_RESOURCE_LIMITS[key]) {
      throw new TypeError(`${label}.${key} exceeds the Guard resource budget`);
    }
  }
  return { ...value };
}

// This document contains policy identities, never mutable host bind paths or
// credentials. Both independently reviewed policy subjects bind its digest.
export function normalizeServicePairPolicy(value) {
  exactObject(value, ['schemaVersion', 'boundary', 'workload', 'workspace', 'roles'], 'Guard service pair');
  if (value.schemaVersion !== 1 || value.boundary !== 'nosh-unix-pair-v1'
      || !['dev', 'run'].includes(value.workload)) {
    throw new TypeError('Guard service pair header is invalid');
  }
  const workspace = exactObject(value.workspace, ['key', 'dev', 'ino'], 'pair workspace');
  if (!/^[a-f0-9]{64}$/.test(workspace.key || '')
      || !/^(?:0|[1-9][0-9]*)$/.test(workspace.dev || '')
      || !/^(?:0|[1-9][0-9]*)$/.test(workspace.ino || '')) {
    throw new TypeError('Guard service pair workspace identity is invalid');
  }
  exactObject(value.roles, ['workload', 'service'], 'Guard pair roles');
  const workload = exactObject(value.roles.workload,
    ['imageDigest', 'command', 'workingDirectory', 'resources'], 'pair workload');
  const service = exactObject(value.roles.service,
    ['imageDigest', 'services', 'resources'], 'pair service');
  if (!DIGEST.test(workload.imageDigest || '') || !DIGEST.test(service.imageDigest || '')) {
    throw new TypeError('Guard pair images must use immutable SHA-256 digests');
  }
  if (!Array.isArray(workload.command)
      || workload.command.some((arg) => typeof arg !== 'string' || arg.includes('\0'))
      || typeof workload.workingDirectory !== 'string' || !workload.workingDirectory.startsWith('/')
      || workload.workingDirectory.includes('\0')) {
    throw new TypeError('Guard pair workload command and absolute working directory are required');
  }
  if (!Array.isArray(service.services) || service.services.length === 0
      || new Set(service.services).size !== service.services.length
      || service.services.some((name) => !['collab', 'notty-mcp'].includes(name))) {
    throw new TypeError('Guard pair services must select collab and/or notty-mcp exactly once');
  }
  const workloadLimits = resources(workload.resources, 'workload resources');
  const serviceLimits = resources(service.resources, 'service resources');
  for (const [key, limit] of Object.entries(DEFAULT_RESOURCE_LIMITS)) {
    if (workloadLimits[key] + serviceLimits[key] > limit) {
      throw new TypeError(`Guard pair aggregate ${key} exceeds the existing runner budget`);
    }
  }
  return {
    schemaVersion: 1, boundary: value.boundary, workload: value.workload,
    workspace: { ...workspace },
    roles: {
      workload: { imageDigest: workload.imageDigest, command: [...workload.command],
        workingDirectory: workload.workingDirectory, resources: workloadLimits },
      service: { imageDigest: service.imageDigest, services: [...service.services].sort(),
        resources: serviceLimits },
    },
  };
}

export function servicePairDigest(value) {
  return `sha256:${crypto.createHash('sha256').update(stableStringify(normalizeServicePairPolicy(value))).digest('hex')}`;
}

// Native evidence and compiled profiles carry the complete non-secret policy,
// so the renderer never infers a role or mount contract from a container name.
export function normalizePairSubject(value = {}) {
  const roleBinding = normalizeRoleBinding(value.roleBinding);
  if (!roleBinding && value.servicePairPolicy == null) return {};
  if (!roleBinding || value.servicePairPolicy == null) {
    throw new TypeError('paired evidence requires both roleBinding and servicePairPolicy');
  }
  const servicePairPolicy = normalizeServicePairPolicy(value.servicePairPolicy);
  if (roleBinding.pairDigest !== servicePairDigest(servicePairPolicy)
      || (value.imageDigest && value.imageDigest !== servicePairPolicy.roles[roleBinding.role].imageDigest)) {
    throw new TypeError('paired evidence role, policy digest, and image must match');
  }
  const agentMounts = value.agentMounts ?? [];
  if (!Array.isArray(agentMounts) || (roleBinding.role === 'service' && agentMounts.length)) {
    throw new TypeError('paired service evidence cannot contain agent mounts');
  }
  return { roleBinding, servicePairPolicy, agentMounts: structuredClone(agentMounts) };
}
