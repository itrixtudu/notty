// Portable policy inputs are review material. Only destination-bound review and
// Guard activation confer authority; this reader cannot activate a policy.
import fs from 'node:fs/promises';
import { constants } from 'node:fs';
import path from 'node:path';
import { sha256 } from '../guard/stable.js';
import { normalizeEgressRules } from './net-profile-store.js';

const MAX_BYTES = 16 * 1024 * 1024;
const MAX_INPUTS = 1024;
const digestPattern = /^sha256:[a-f0-9]{64}$/;
const provenanceKinds = new Set([
  'image-build', 'agent-runtime', 'mcp-runtime', 'dev-runtime',
  'build-runtime', 'run-runtime', 'manual',
]);

// Python sorts Unicode code points and does not give integer-looking object
// keys special ordering. Match its ensure_ascii=False canonical JSON exactly.
function compareCodePoints(left, right) {
  const a = Array.from(left, (value) => value.codePointAt(0));
  const b = Array.from(right, (value) => value.codePointAt(0));
  for (let i = 0; i < Math.min(a.length, b.length); i += 1) {
    if (a[i] !== b[i]) return a[i] - b[i];
  }
  return a.length - b.length;
}

export function canonicalNetworkInput(value) {
  if (Array.isArray(value)) return `[${value.map(canonicalNetworkInput).join(',')}]`;
  if (value && typeof value === 'object') {
    return `{${Object.keys(value).sort(compareCodePoints)
      .map((key) => `${JSON.stringify(key)}:${canonicalNetworkInput(value[key])}`).join(',')}}`;
  }
  return JSON.stringify(value);
}

function fields(value, allowed, required, label) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
      || Object.keys(value).some((key) => !allowed.includes(key))
      || required.some((key) => !Object.hasOwn(value, key))) {
    throw new Error(`invalid or unsupported ${label} fields`);
  }
}

function text(value, label, maximum = 256) {
  if (typeof value !== 'string' || !value.trim() || Array.from(value).length > maximum
      || /[\x00-\x1f\x7f]/.test(value)) throw new Error(`invalid ${label}`);
  return value;
}

function digest(value, label) {
  if (typeof value !== 'string' || !digestPattern.test(value)) throw new Error(`invalid ${label} digest`);
  return value;
}

function reference(value) {
  fields(value, ['type', 'name', 'revision', 'digest'], ['type', 'name', 'revision', 'digest'], 'policy reference');
  if (value.type !== 'net') throw new Error('network review inputs must have type net');
  text(value.name, 'policy name');
  text(value.revision, 'policy revision');
  digest(value.digest, 'policy');
  return { type: value.type, name: value.name, revision: value.revision, digest: value.digest };
}

function validateProvenance(value) {
  fields(value, ['kind', 'imageDigest', 'sourceRevision', 'evidenceDigest', 'agentVersions'], ['kind'], 'provenance');
  if (!provenanceKinds.has(value.kind)) throw new Error('unsupported provenance kind');
  for (const key of ['imageDigest', 'evidenceDigest']) {
    if (Object.hasOwn(value, key)) digest(value[key], key);
  }
  if (Object.hasOwn(value, 'sourceRevision')) text(value.sourceRevision, 'source revision');
  if (Object.hasOwn(value, 'agentVersions')) {
    if (!value.agentVersions || typeof value.agentVersions !== 'object' || Array.isArray(value.agentVersions)) {
      throw new Error('agentVersions must be a version mapping');
    }
    for (const [agent, version] of Object.entries(value.agentVersions)) {
      text(agent, 'agent name', 64);
      text(version, 'agent version');
    }
  }
}

function backendRule(rule, input, provenance) {
  fields(rule, ['destination', 'protocol', 'ports', 'icmpType', 'icmpCode', 'action', 'direction', 'topology'],
    ['destination', 'protocol', 'action', 'direction', 'topology'], 'network rule');
  if (rule.action !== 'allow') throw new Error('network input deny rules are unsupported by the egress backend; review the conflict explicitly');
  if (rule.direction !== 'egress') throw new Error('network input ingress rules are unsupported by the egress backend');
  if (!['external', 'same-container', 'container', 'host'].includes(rule.topology)) {
    throw new Error('unsupported network input topology');
  }
  if (!['tcp', 'udp', 'icmp', 'icmpv6'].includes(rule.protocol)) throw new Error('unsupported network input protocol');
  text(rule.destination, 'network destination', 253);
  if (['tcp', 'udp'].includes(rule.protocol)) {
    if (!Array.isArray(rule.ports) || !rule.ports.length
        || rule.ports.some((port) => !Number.isSafeInteger(port) || port < 1 || port > 65535)
        || Object.hasOwn(rule, 'icmpType') || Object.hasOwn(rule, 'icmpCode')) {
      throw new Error('invalid TCP/UDP input rule');
    }
  } else {
    if (Object.hasOwn(rule, 'ports')) throw new Error('ICMP input must not contain ports');
    for (const key of ['icmpType', 'icmpCode']) {
      if (Object.hasOwn(rule, key) && (!Number.isSafeInteger(rule[key]) || rule[key] < 0 || rule[key] > 255)) {
        throw new Error('invalid ICMP input rule');
      }
    }
  }
  const { action, direction, topology, ...match } = rule;
  return {
    ...match,
    observations: [{ source: 'nosh-policy-library', input, provenance, topology,
      authority: 'review-only', topologyVerified: false }],
  };
}

function parseSnapshot(value) {
  fields(value, ['kind', 'schemaVersion', 'inputs', 'library'], ['kind', 'schemaVersion', 'inputs', 'library'], 'network snapshot');
  if (value.kind !== 'NoshNetworkReviewInput' || value.schemaVersion !== 1 || !Array.isArray(value.inputs)) {
    throw new Error('unsupported network snapshot');
  }
  const library = value.library;
  fields(library, ['kind', 'schemaVersion', 'authority', 'inputs'], ['kind', 'schemaVersion', 'authority', 'inputs'], 'policy library');
  if (library.kind !== 'NoshPolicyLibraryExport' || library.schemaVersion !== 1
      || library.authority !== 'review-only' || !Array.isArray(library.inputs)
      || library.inputs.length > MAX_INPUTS || value.inputs.length > MAX_INPUTS) {
    throw new Error('unsupported network policy library');
  }
  const records = new Map();
  const identities = new Map();
  for (const record of library.inputs) {
    fields(record, ['kind', 'schemaVersion', 'type', 'name', 'revision', 'digest', 'rules', 'includes', 'provenance'],
      ['kind', 'schemaVersion', 'type', 'name', 'revision', 'digest', 'rules', 'includes', 'provenance'], 'policy input');
    if (record.kind !== 'NoshPolicyInput' || record.schemaVersion !== 1
        || !Array.isArray(record.rules) || !Array.isArray(record.includes) || !Array.isArray(record.provenance)) {
      throw new Error('invalid policy input schema');
    }
    const ref = reference({ type: record.type, name: record.name, revision: record.revision, digest: record.digest });
    const { digest: expected, ...content } = record;
    if (sha256(canonicalNetworkInput(content)) !== expected) throw new Error('policy input content digest mismatch');
    record.provenance.forEach(validateProvenance);
    record.includes.forEach(reference);
    const key = canonicalNetworkInput(ref);
    const identity = canonicalNetworkInput({ type: ref.type, name: ref.name, revision: ref.revision });
    if (records.has(key) || identities.has(identity)) throw new Error('duplicate or conflicting policy revision');
    records.set(key, record);
    identities.set(identity, ref.digest);
  }
  const roots = value.inputs.map(reference);
  const visited = new Set();
  const visiting = new Set();
  const rules = [];
  function visit(ref, depth = 0) {
    const key = canonicalNetworkInput(ref);
    if (visiting.has(key)) throw new Error('policy includes contain a cycle');
    if (visited.has(key)) return;
    if (depth > 128) throw new Error('policy includes exceed depth limit');
    const record = records.get(key);
    if (!record) throw new Error('policy snapshot is missing an exact included revision');
    visiting.add(key);
    record.includes.forEach((include) => visit(include, depth + 1));
    rules.push(...record.rules.map((rule) => backendRule(rule, ref, record.provenance)));
    visiting.delete(key);
    visited.add(key);
  }
  roots.forEach((ref) => visit(ref));
  if (visited.size !== records.size) throw new Error('policy snapshot contains unselected inputs');
  return { inputs: roots, rules: normalizeEgressRules(rules) };
}

export async function readNetworkInput(selection, options = {}) {
  if (selection == null || selection === '') return null;
  if (typeof selection !== 'string') throw new Error('network input must be FILE@sha256:DIGEST');
  const match = selection.match(/^(.*)@(sha256:[a-f0-9]{64})$/);
  if (!match || !path.isAbsolute(match[1]) || path.resolve(match[1]) !== match[1]) {
    throw new Error('network input must be an absolute FILE@sha256:DIGEST');
  }
  const [file, expected] = [match[1], match[2]];
  const uid = options.uid ?? process.getuid();
  if (!Number.isSafeInteger(uid) || uid < 0) throw new Error('invalid network input owner uid');
  let cursor = path.parse(file).root;
  for (const segment of file.slice(cursor.length).split('/')) {
    cursor = path.join(cursor, segment);
    const info = await fs.lstat(cursor);
    if (info.isSymbolicLink()) throw new Error('network input path must not contain symlinks');
  }
  const handle = await fs.open(file, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const info = await handle.stat();
    if (!info.isFile() || info.uid !== uid || (info.mode & 0o777) !== 0o600 || info.size > MAX_BYTES) {
      throw new Error('network input must be a bounded private 0600 regular file owned by the invoking user');
    }
    const buffer = Buffer.alloc(MAX_BYTES + 1);
    let length = 0;
    while (length < buffer.length) {
      const result = await handle.read(buffer, length, buffer.length - length, null);
      if (!result.bytesRead) break;
      length += result.bytesRead;
    }
    if (length > MAX_BYTES) throw new Error('network input exceeds size limit');
    const bytes = buffer.subarray(0, length);
    if (sha256(bytes) !== expected) throw new Error('network input snapshot digest mismatch');
    const current = await fs.lstat(file);
    if (await fs.realpath(file) !== file || current.dev !== info.dev || current.ino !== info.ino) {
      throw new Error('network input path changed while reading');
    }
    const value = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
    if (Buffer.from(`${canonicalNetworkInput(value)}\n`).compare(bytes) !== 0) {
      throw new Error('network input snapshot must use canonical JSON');
    }
    return { digest: expected, ...parseSnapshot(value) };
  } finally {
    await handle.close();
  }
}

export function composeNetworkInput(observedRules, input) {
  return normalizeEgressRules([...(observedRules || []), ...(input?.rules || [])]);
}
