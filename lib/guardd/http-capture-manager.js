import { randomUUID } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import fsSync from 'node:fs';
import fs from 'node:fs/promises';
import net from 'node:net';
import path from 'node:path';

import { sha256 } from '../guard/stable.js';
import { sanitizeDockerRuntimeLogTail } from './docker-client.js';
import {
  createBuildHttpObservations,
  createHttpEvidenceSourceDescriptor,
  httpDownstreamCorrelationHint,
  httpRequestIdentityKey,
  parseHttpEvidenceNdjson,
} from './http-evidence.js';
import { HttpContentStore, verifyHttpContentManifest } from './http-content-store.js';

export const MANAGED_MITMPROXY_IMAGE =
  'mitmproxy/mitmproxy:12.2.3@sha256:00b77b5d8804c8ad18cb6caefbf9d5849e895e8986c5ce011f4ae30f4385962f';
export const HTTP_CAPTURE_DOCKERFILE_MARKER = 'nosh-http-capture-ca-secret=v1';
export const HTTP_CAPTURE_PROXY_ALIAS = 'nosh-http-proxy';
export const HTTP_CAPTURE_PROXY_PORT = 8080;
export const HTTP_CAPTURE_DEBUG_MAX_BYTES = 256 * 1024 * 1024;

const MAX_HTTP_EVIDENCE_BYTES = 128 * 1024 * 1024;
const STARTUP_TIMEOUT_MS = 30000;
const DOCKER_TIMEOUT_MS = 20000;
const OWNERSHIP_LABEL = 'io.notty.guard.http-attempt';
const RESOURCE_ID = /^[a-f0-9]{64}$/;
const ATTEMPT_ID = /^[a-f0-9-]{36}$/;
const ETHERNET_ADDRESS = /^[a-f0-9]{2}(?::[a-f0-9]{2}){5}$/;
const STARTUP_INTERVAL_MS = 100;

function safeName(prefix, value) {
  return `${prefix}-${sha256(String(value)).slice('sha256:'.length, 'sha256:'.length + 20)}`;
}

function commandError(args, result) {
  const detail = (sanitizeDockerRuntimeLogTail(String(result.stderr || result.stdout || ''))?.text || '')
    .replace(/[\x00-\x1f\x7f]+/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, 512);
  const error = new Error(
    `docker ${args.join(' ')} failed with status ${result.status}${
      detail ? `: ${detail}` : ''
    }`,
  );
  error.status = result.status;
  return error;
}

function managedCaptureError(primary, cleanupFailures, resources, message) {
  const selectedPrimary = primary instanceof Error
    ? primary
    : new Error(String(primary));
  const selected = cleanupFailures.length > 0
    ? new AggregateError([selectedPrimary, ...cleanupFailures], `${message}: ${selectedPrimary.message}; ${cleanupFailures.map(error => error.message).join('; ')}`)
    : selectedPrimary;
  selected.managedHttpResources = Object.freeze({ ...resources });
  return selected;
}

function cleanupDocker(args, dependencies, options = {}) {
  try {
    const result = docker(args, dependencies, { allowFailure: true });
    if (
      result.status === 0
      || (
        options.missingContainerIsClean === true
        && /no such container/i.test(String(result.stderr || result.stdout || ''))
      )
    ) return null;
    return commandError(args, result);
  } catch (error) {
    return error instanceof Error ? error : new Error(String(error));
  }
}

function docker(args, dependencies = {}, { allowFailure = false, deadline, timeout = DOCKER_TIMEOUT_MS,
  maxBuffer = 4 * 1024 * 1024 } = {}) {
  const remaining = deadline == null ? timeout : Math.min(timeout, deadline - Date.now());
  if (remaining <= 0) throw new Error('managed HTTP capture startup deadline exceeded');
  const result = (dependencies.spawnSyncImpl || spawnSync)('docker', args, {
    encoding: 'utf8', timeout: remaining, killSignal: 'SIGKILL', maxBuffer,
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  if (result.error) throw result.error;
  if (result.status !== 0 && !allowFailure) throw commandError(args, result);
  return result;
}

function inspectedResource(kind, identity, attemptId, dependencies) {
  if (!ATTEMPT_ID.test(attemptId || '')) throw new Error('capture resource ownership is unavailable; automatic cleanup refused');
  const format = kind === 'container'
    ? '{"id":{{json .Id}},"labels":{{json .Config.Labels}}}'
    : '{"id":{{json .Id}},"labels":{{json .Labels}}}';
  const result = docker([kind, 'inspect', '--format', format, identity], dependencies, { allowFailure: true });
  if (result.status !== 0) {
    if (/no such (?:container|object|network)/i.test(result.stderr || '')) return null;
    throw commandError([kind, 'inspect', identity], result);
  }
  const value = JSON.parse(result.stdout);
  if (!RESOURCE_ID.test(value.id || '')) throw new Error('Docker returned an invalid capture resource identity');
  if (RESOURCE_ID.test(identity) && value.id !== identity) throw new Error('capture resource identity changed');
  return value.labels?.[OWNERSHIP_LABEL] === attemptId ? value.id : false;
}

function resolveOwnedResource(session, kind, dependencies) {
  const idKey = `${kind}Id`;
  const attempt = kind === 'network' ? session.networkAttemptId || session.attemptId : session.attemptId;
  if (session[idKey]) {
    const owned = inspectedResource(kind, session[idKey], attempt, dependencies);
    if (owned === false) throw new Error(`capture ${kind} ownership no longer matches; cleanup refused`);
    return owned;
  }
  if (kind === 'container') {
    return inspectedResource(kind, session.containerName, session.attemptId, dependencies) || null;
  }
  if (!ATTEMPT_ID.test(session.attemptId || '')) throw new Error('capture network ownership is unavailable');
  const listing = docker(['network', 'ls', '--no-trunc', '--filter',
    `label=${OWNERSHIP_LABEL}=${session.attemptId}`, '--format', '{{.ID}}'], dependencies);
  const ids = String(listing.stdout || '').trim().split(/\s+/).filter(Boolean);
  if (!ids.length) return null;
  if (ids.length !== 1 || !RESOURCE_ID.test(ids[0])) throw new Error('capture network ownership is ambiguous');
  return inspectedResource('network', ids[0], session.attemptId, dependencies);
}

function creationRejected(error) {
  // A transport/daemon error is not evidence that creation never happened.
  return error.status != null && /(?:conflict.*(?:name|already in use)|(?:container|network).*already exists|invalid reference format|no such image)/i.test(error.message);
}

export function cleanupManagedHttpCaptureContainer(session, dependencies = {}) {
  const identity = resolveOwnedResource(session, 'container', dependencies);
  if (!identity) {
    if (session.containerCreationUnknown) throw new Error('capture creation outcome is unknown; retain ownership metadata and retry inspection');
    session.containerStarted = false;
    session.containerMayExist = false;
    session.stopped = true;
    return;
  }
  session.containerId = identity;
  const error = cleanupDocker(['rm', '--force', identity], dependencies, { missingContainerIsClean: true });
  if (error) throw error;
  session.containerStarted = false;
  session.containerMayExist = false;
  session.containerCreationUnknown = false;
  session.stopped = true;
}

function startupEvidence(session, dependencies) {
  if (!session.containerId) return '';
  const parts = [];
  try {
    const state = docker(['inspect', '--format', '{{json .State}}', session.containerId], dependencies,
      { timeout: 3000, maxBuffer: 16384 });
    const value = JSON.parse(state.stdout);
    parts.push(`Collector ${session.containerId}: status=${value.Status || 'unknown'}, exit=${value.ExitCode ?? 'unknown'}, OOM=${value.OOMKilled === true}`);
  } catch (error) { parts.push(`Collector state unavailable: ${error.message}`); }
  try {
    const result = (dependencies.spawnSyncImpl || spawnSync)('docker', ['logs', '--tail', '40', session.containerId], {
      encoding: 'utf8', timeout: 3000, killSignal: 'SIGKILL', maxBuffer: 16384,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    const tail = sanitizeDockerRuntimeLogTail({ text: `${result.stdout || ''}\n${result.stderr || ''}`,
      truncated: Boolean(result.error) }, { maxLines: 40, maxBytes: 8192 });
    if (tail?.text) parts.push(`Collector log${tail.truncated ? ' (truncated)' : ''}: ${tail.text}`);
  } catch (error) { parts.push(`Collector logs unavailable: ${error.message}`); }
  return sanitizeDockerRuntimeLogTail(parts.join('\n'), { maxLines: 45, maxBytes: 12288 })?.text || '';
}

function delay(milliseconds) {
  return new Promise((resolve) => setTimeout(resolve, milliseconds));
}

function captureCaDirectory(session) {
  const directory = session?.confdir;
  if (session?.containerMayExist || session?.containerStarted || session?.containerCreationUnknown) {
    throw new Error('capture container cleanup must finish before removing its CA');
  }
  if (session?.stopped !== true || typeof directory !== 'string'
      || path.resolve(directory) !== directory || path.basename(directory) !== 'conf'
      || path.basename(path.dirname(directory)) !== 'http-capture') {
    throw new Error('CA cleanup requires a stopped capture and its exact private conf directory');
  }
  let details;
  try {
    details = fsSync.lstatSync(directory);
  } catch (error) {
    if (error.code === 'ENOENT') return directory;
    throw error;
  }
  const owner = session.caOwner;
  if (!owner || !ATTEMPT_ID.test(owner.attemptId || '')
      || String(details.dev) !== owner.dev || String(details.ino) !== owner.ino) {
    throw new Error('managed HTTP capture CA ownership changed or is unavailable');
  }
  if (!details.isDirectory() || details.isSymbolicLink()
      || details.uid !== process.getuid?.()
      || fsSync.realpathSync(directory) !== directory) {
    throw new Error('managed HTTP capture CA cleanup directory is unsafe');
  }
  const receiptPath = path.join(directory, '.nosh-owner.json');
  const receiptStat = fsSync.lstatSync(receiptPath);
  if (!receiptStat.isFile() || receiptStat.isSymbolicLink() || receiptStat.nlink !== 1
      || receiptStat.uid !== process.getuid?.() || (receiptStat.mode & 0o777) !== 0o600
      || receiptStat.size > 1024 || fsSync.readFileSync(receiptPath, 'utf8') !== JSON.stringify(owner)) {
    throw new Error('managed HTTP capture CA ownership receipt changed');
  }
  return directory;
}

export async function cleanupManagedHttpCaptureCa(session, dependencies = {}) {
  session.caCleanupPending = true;
  const directory = captureCaDirectory(session);
  await (dependencies.removePrivateCaImpl || fs.rm)(directory, { recursive: true, force: true });
  session.caCleanupPending = false;
}

function cleanupManagedHttpCaptureCaSync(session, dependencies) {
  session.caCleanupPending = true;
  const directory = captureCaDirectory(session);
  (dependencies.removePrivateCaSyncImpl || fsSync.rmSync)(directory, { recursive: true, force: true });
  session.caCleanupPending = false;
}

export function managedHttpCaptureCleanupResources(session, containerMayExist = session.containerMayExist === true || session.containerStarted === true) {
  return {
    attemptId: session.attemptId,
    containerId: session.containerId || null,
    containerName: session.containerName,
    containerCreationUnknown: session.containerCreationUnknown === true,
    containerMayExist,
    networkId: session.networkId || null,
    ...(session.networkAttemptId && { networkAttemptId: session.networkAttemptId }),
    networkName: session.networkName,
    networkCreationUnknown: session.networkCreationUnknown === true,
    networkMayExist: session.networkCreated === true,
    caOwner: session.caOwner || null,
    caDirectory: session.confdir,
    caMayExist: session.caCleanupPending !== false,
  };
}

async function secureDirectory(directory) {
  await fs.mkdir(directory, { recursive: true, mode: 0o700 });
  const resolved = path.resolve(directory);
  const canonical = await fs.realpath(resolved);
  const details = await fs.lstat(resolved);
  const expectedUid = typeof process.getuid === 'function' ? process.getuid() : details.uid;
  if (
    canonical !== resolved
    || !details.isDirectory()
    || details.isSymbolicLink()
    || details.uid !== expectedUid
  ) {
    throw new Error(`managed HTTP capture directory is not trusted: ${resolved}`);
  }
  await fs.chmod(resolved, 0o700);
  return resolved;
}

async function assertCaptureDockerfile(dockerfile) {
  const handle = await fs.open(
    dockerfile,
    fsSync.constants.O_RDONLY | (fsSync.constants.O_NOFOLLOW || 0),
  );
  try {
    const details = await handle.stat();
    if (!details.isFile() || details.size > 16 * 1024 * 1024) {
      throw new Error('HTTP capture Dockerfile is not a bounded regular file');
    }
    const content = await handle.readFile('utf8');
    if (!content.split(/\r?\n/).some((line) => (
      line.trim() === `# ${HTTP_CAPTURE_DOCKERFILE_MARKER}`
    ))) {
      throw new Error(
        `managed HTTP capture requires Dockerfile opt-in marker: # ${HTTP_CAPTURE_DOCKERFILE_MARKER}`,
      );
    }
  } finally {
    await handle.close();
  }
}

async function trustedPublicCa(file) {
  const handle = await fs.open(
    file,
    fsSync.constants.O_RDONLY | (fsSync.constants.O_NOFOLLOW || 0),
  );
  try {
    const details = await handle.stat();
    const expectedUid = typeof process.getuid === 'function' ? process.getuid() : details.uid;
    if (
      !details.isFile()
      || details.isSymbolicLink?.()
      || details.nlink !== 1
      || details.uid !== expectedUid
      || details.size < 256
      || details.size > 1024 * 1024
    ) {
      throw new Error('managed HTTP capture public CA is not a trusted regular file');
    }
    const content = await handle.readFile();
    if (!content.includes(Buffer.from('BEGIN CERTIFICATE'))) {
      throw new Error('managed HTTP capture public CA is not PEM encoded');
    }
    return { content, digest: sha256(content) };
  } finally {
    await handle.close();
  }
}

async function waitForReady(session, dependencies, deadline) {
  let lastError = null;
  while (Date.now() < deadline) {
    const inspected = docker([
      'inspect',
      '--format', '{{json .State.Running}}',
      session.containerId,
    ], dependencies, { allowFailure: true, deadline });
    if (inspected.status !== 0 || String(inspected.stdout).trim() !== 'true') {
      throw new Error('managed HTTP capture container exited before readiness');
    }
    try {
      const ca = await trustedPublicCa(session.caPath);
      if (session.purpose === 'inspection') {
        const writer = await fs.lstat(session.evidencePath);
        if (!writer.isFile() || writer.nlink !== 1 || writer.uid !== process.getuid()
          || (writer.mode & 0o077) !== 0) throw new Error('inspection writer is not private and owner-bound');
      }
      const socket = docker([
        'exec', session.containerId,
        'python3', '-c',
        `import socket;s=socket.create_connection(('127.0.0.1',${HTTP_CAPTURE_PROXY_PORT}),1);s.close()`,
      ], dependencies, { allowFailure: true, deadline });
      if (socket.status === 0) return ca;
      lastError = new Error('managed HTTP proxy socket is not accepting connections');
    } catch (error) {
      if (error.code !== 'ENOENT') lastError = error;
    }
    await delay(STARTUP_INTERVAL_MS);
  }
  throw new Error(
    `managed HTTP capture did not become ready${lastError ? `: ${lastError.message}` : ''}`,
  );
}

function repositoryScripts(input) {
  const scriptsDirectory = path.resolve(input.scriptsDirectory);
  const wrapper = path.join(scriptsDirectory, 'nosh-mitmproxy-capture.sh');
  const addon = path.join(scriptsDirectory, 'nosh-mitmproxy-addon.py');
  for (const file of [wrapper, addon]) {
    const details = fsSync.lstatSync(file);
    if (!details.isFile() || details.isSymbolicLink()) {
      throw new Error(`managed HTTP capture component is unsafe: ${file}`);
    }
  }
  return {
    wrapper,
    addon,
    collectorWrapperDigest: sha256(fsSync.readFileSync(wrapper)),
    collectorAddonDigest: sha256(fsSync.readFileSync(addon)),
  };
}

export async function startManagedHttpCapture(input, dependencies = {}) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    throw new TypeError('managed HTTP capture input is required');
  }
  if (!/^[A-Za-z0-9_.-]{1,128}$/.test(input.runId || '')) {
    throw new TypeError('managed HTTP capture runId is invalid');
  }
  const phase = input.phase || 'build';
  const purpose = input.purpose || 'evidence';
  if (!['build', 'dev', 'run'].includes(phase)) {
    throw new TypeError('managed HTTP capture phase must be build, dev, or run');
  }
  if (!['evidence', 'debug', 'inspection'].includes(purpose) || (purpose === 'inspection' && phase === 'build')) {
    throw new TypeError('managed HTTP capture purpose must be evidence, debug, or runtime inspection');
  }
  if (input.pass != null && (phase !== 'build' || !['cold', 'warm'].includes(input.pass))) {
    throw new TypeError('managed HTTP capture pass requires a cold or warm build');
  }
  const upstreamCaPath = input.upstreamCaPath ? path.resolve(input.upstreamCaPath) : null;
  if (upstreamCaPath) {
    if (await fs.realpath(upstreamCaPath) !== upstreamCaPath) {
      throw new Error('managed HTTP upstream CA path contains a symlink');
    }
    const certificate = await trustedPublicCa(upstreamCaPath);
    if (certificate.content.includes(Buffer.from('PRIVATE KEY'))) {
      throw new Error('managed HTTP upstream trust accepts only a public CA certificate');
    }
  }
  if (phase === 'build') await assertCaptureDockerfile(path.resolve(input.dockerfile));
  const root = await secureDirectory(path.join(path.resolve(input.bundleDir), 'http-capture'));
  const attemptId = randomUUID();
  const recovery = input.recoverySession;
  if (recovery && (purpose !== 'inspection' || recovery.runId !== input.runId || recovery.root !== root)) {
    throw new Error('capture recovery requires the same runtime inspection identity');
  }
  const outputName = recovery ? `attempt-${attemptId}` : input.pass;
  const outputRoot = outputName ? await secureDirectory(path.join(root, outputName)) : root;
  const privateOutput = outputName ? `/private/${outputName}` : '/private';
  const casRoot = await secureDirectory(path.join(outputRoot, 'cas'));
  const confdir = path.join(root, 'conf');
  const evidencePath = path.join(outputRoot, 'http.ndjson');
  const caPath = path.join(confdir, 'mitmproxy-ca-cert.pem');
  const archive = purpose === 'debug' || (purpose === 'inspection' && input.archive === true);
  const flowPath = archive ? path.join(outputRoot, 'flows.mitm') : null;
  const debugPath = archive ? path.join(outputRoot, 'debug.ndjson') : null;
  const ownsNetwork = input.networkName == null;
  const networkName = input.networkName || safeName('nosh-http-net', input.runId);
  if (!/^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/.test(networkName)) {
    throw new TypeError('managed HTTP capture networkName is invalid');
  }
  if (input.proxyIpv4 != null && (ownsNetwork || net.isIP(input.proxyIpv4) !== 4)) {
    throw new TypeError('an explicit managed proxy IPv4 requires an existing capture network');
  }
  const containerName = safeName('nosh-http-proxy', `${input.runId}${input.pass ? `-${input.pass}` : ''}`);
  const scripts = repositoryScripts(input);
  const image = input.image || MANAGED_MITMPROXY_IMAGE;
  if (image !== MANAGED_MITMPROXY_IMAGE) {
    throw new TypeError('managed HTTP capture image must match the exact pinned image');
  }
  const collectorIdentity = {
    collectorImageDigest: MANAGED_MITMPROXY_IMAGE.split('@')[1],
    collectorAddonDigest: scripts.collectorAddonDigest,
    collectorWrapperDigest: scripts.collectorWrapperDigest,
  };
  const uid = typeof process.getuid === 'function' ? process.getuid() : 0;
  const gid = typeof process.getgid === 'function' ? process.getgid() : 0;
  const deadline = Date.now() + STARTUP_TIMEOUT_MS;
  const session = {
    runId: input.runId, phase, purpose, pass: input.pass || null,
    preserveCa: Boolean(input.pass), root, casRoot, confdir, evidencePath, caPath, flowPath, debugPath,
    networkName, ownsNetwork, containerName, collectorIdentity,
    attemptId, containerId: null, networkId: null, caOwner: null,
    stopped: false, networkCreated: false, containerStarted: false,
    containerMayExist: false, caCleanupPending: false,
  };
  const onAttempt = input.onAttempt || dependencies.onAttempt;
  const persist = async () => { if (purpose === 'inspection' && onAttempt) await onAttempt(structuredClone(session)); };
  try {
    const imageInspection = docker(
      ['image', 'inspect', MANAGED_MITMPROXY_IMAGE],
      dependencies,
      { allowFailure: true, deadline },
    );
    if (imageInspection.status !== 0) {
      throw new Error(
        `managed HTTP capture image is not locally available: ${MANAGED_MITMPROXY_IMAGE}`,
      );
    }
    if (purpose === 'inspection') {
      session.scriptsDirectory = path.resolve(input.scriptsDirectory);
      session.fixedIpv4 = input.proxyIpv4 || null;
      session.upstreamCaPath = upstreamCaPath;
      await persist();
    }
    if (input.caOwner) {
      if ((!recovery && input.pass !== 'warm') || input.caOwner.runId !== input.runId) {
        throw new Error('shared capture CA requires the same completed cold build run');
      }
      captureCaDirectory({ stopped: true, confdir, caOwner: input.caOwner });
      session.caOwner = input.caOwner;
    } else {
      await fs.mkdir(confdir, { mode: 0o700 });
      const details = await fs.lstat(confdir);
      session.caOwner = { runId: input.runId, attemptId: session.attemptId,
        dev: String(details.dev), ino: String(details.ino) };
      await fs.writeFile(path.join(confdir, '.nosh-owner.json'), JSON.stringify(session.caOwner),
        { flag: 'wx', mode: 0o600 });
    }
    session.caCleanupPending = true;
    if (purpose === 'inspection' && !recovery) {
      const rules = input.scanRules ?? [];
      const names = new Set();
      if (!Array.isArray(rules) || rules.length > 32 || rules.some(rule => {
        if (!rule || typeof rule !== 'object' || Object.keys(rule).sort().join() !== 'id,keyword'
          || typeof rule.id !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/.test(rule.id)
          || names.has(rule.id) || typeof rule.keyword !== 'string'
          || Buffer.byteLength(rule.keyword) > 256 || !rule.keyword || /[\x00-\x1f\x7f]/.test(rule.keyword)) return true;
        names.add(rule.id);
        return false;
      })) throw new Error('runtime inspection requires at most 32 bounded keyword rules with unique IDs');
      await fs.writeFile(path.join(confdir, 'inspection-rules.json'), JSON.stringify(rules), { flag: 'wx', mode: 0o600 });
    }
    await persist();
    if (ownsNetwork) {
      session.networkCreated = true;
      session.networkCreationUnknown = true;
      await persist();
      const created = docker([
        'network', 'create', '--driver', 'bridge',
        '--label', `io.notty.guard.http-run=${input.runId}`,
        '--label', `${OWNERSHIP_LABEL}=${session.attemptId}`, networkName,
      ], dependencies, { deadline });
      session.networkId = String(created.stdout || '').trim();
      if (!RESOURCE_ID.test(session.networkId)) {
        session.networkId = null;
        throw new Error('Docker returned an invalid created capture network identity');
      }
      session.networkCreationUnknown = false;
    } else if (purpose === 'inspection') {
      const inspected = docker(['network', 'inspect', '--format', '{{.Id}}', networkName], dependencies, { deadline });
      session.networkId = String(inspected.stdout).trim();
      if (!RESOURCE_ID.test(session.networkId) || (recovery && session.networkId !== recovery.networkId)) {
        throw new Error('runtime inspection bridge identity is unavailable or changed');
      }
    } else {
      docker(['network', 'inspect', networkName], dependencies, { deadline });
    }
    session.containerMayExist = true;
    session.containerCreationUnknown = true;
    await persist();
    const created = docker([
      'run', '--detach',
      '--pull=never',
      ...(purpose === 'inspection' ? ['--log-driver', 'none'] : []),
      '--name', containerName,
      '--label', `${OWNERSHIP_LABEL}=${session.attemptId}`,
      '--label', `io.notty.guard.http-run=${input.runId}`,
      '--network', networkName,
      ...(input.proxyIpv4 ? ['--ip', input.proxyIpv4] : []),
      ...(recovery ? ['--mac-address', recovery.proxyMac] : []),
      '--network-alias', HTTP_CAPTURE_PROXY_ALIAS,
      '--user', `${uid}:${gid}`,
      '--read-only',
      '--cap-drop', 'ALL',
      '--security-opt', 'no-new-privileges=true',
      '--tmpfs', '/tmp:rw,nosuid,nodev,noexec,size=64m,mode=1777',
      '--mount', `type=bind,src=${root},dst=/private`,
      '--mount', `type=bind,src=${scripts.wrapper},dst=/usr/local/libexec/nosh-mitmproxy-capture,readonly`,
      '--mount', `type=bind,src=${scripts.addon},dst=/usr/local/libexec/nosh-mitmproxy-addon.py,readonly`,
      ...(upstreamCaPath ? [
        '--mount', `type=bind,src=${upstreamCaPath},dst=/upstream-ca.pem,readonly`,
      ] : []),
      '--entrypoint', '/usr/local/libexec/nosh-mitmproxy-capture',
      image,
      '--run-id', input.runId,
      '--run-root', '/private',
      '--evidence', `${privateOutput}/http.ndjson`,
      '--cas-root', `${privateOutput}/cas`,
      '--confdir', '/private/conf',
      '--mode', 'observe',
      '--phase', phase,
      '--purpose', purpose,
      ...(upstreamCaPath ? ['--upstream-ca', '/upstream-ca.pem'] : []),
      ...(purpose === 'inspection' ? ['--scan-rules', '/private/conf/inspection-rules.json'] : []),
      ...(archive ? [
        '--flows', `${privateOutput}/flows.mitm`,
        '--debug-log', `${privateOutput}/debug.ndjson`,
      ] : []),
      '--listen-host', '0.0.0.0',
      '--listen-port', String(HTTP_CAPTURE_PROXY_PORT),
      '--addon', '/usr/local/libexec/nosh-mitmproxy-addon.py',
      '--image-digest', collectorIdentity.collectorImageDigest,
      '--addon-digest', collectorIdentity.collectorAddonDigest,
      '--wrapper-digest', collectorIdentity.collectorWrapperDigest,
    ], dependencies, { deadline });
    session.containerId = String(created.stdout || '').trim();
    if (!RESOURCE_ID.test(session.containerId)) {
      session.containerId = null;
      throw new Error('Docker returned an invalid created capture container identity');
    }
    session.containerCreationUnknown = false;
    session.containerStarted = true;
    await persist();
    const ca = await waitForReady(session, dependencies, deadline);
    const addressResult = docker([
      'inspect', '--format', `{{with index .NetworkSettings.Networks "${networkName}"}}{{.IPAddress}}{{end}}`,
      session.containerId,
    ], dependencies, { deadline });
    const proxyIpv4 = String(addressResult.stdout || '').trim();
    if (net.isIP(proxyIpv4) !== 4) throw new Error('managed HTTP capture did not receive an exact bridge IPv4 address');
    if (purpose === 'inspection') {
      const mac = docker(['inspect', '--format', `{{with index .NetworkSettings.Networks "${networkName}"}}{{.MacAddress}}{{end}}`,
        session.containerId], dependencies, { deadline });
      session.proxyMac = mac.stdout.trim().toLowerCase();
      if (!ETHERNET_ADDRESS.test(session.proxyMac) || (recovery && session.proxyMac !== recovery.proxyMac)) {
        throw new Error('runtime inspection bridge MAC address is unavailable or changed');
      }
    }
    if ((input.proxyIpv4 && proxyIpv4 !== input.proxyIpv4) || (recovery &&
        (proxyIpv4 !== recovery.proxyIpv4 || ca.digest !== recovery.caDigest))) {
      throw new Error('managed HTTP capture bridge IPv4 does not match its reserved address');
    }
    if (recovery?.ownsNetwork) Object.assign(session, {
      ownsNetwork: true, networkCreated: true, networkId: recovery.networkId,
      networkAttemptId: recovery.networkAttemptId || recovery.attemptId,
    });
    return Object.assign(session, { caDigest: ca.digest, proxyAlias: HTTP_CAPTURE_PROXY_ALIAS,
      proxyIpv4, proxyPort: HTTP_CAPTURE_PROXY_PORT });
  } catch (error) {
    const cleanupFailures = [];
    if (session.containerMayExist) {
      try {
        session.containerId ||= resolveOwnedResource(session, 'container', dependencies);
        if (!session.containerId && creationRejected(error)) session.containerCreationUnknown = false;
        const evidence = startupEvidence(session, dependencies);
        if (evidence) error.message += `\n${evidence}`;
        cleanupManagedHttpCaptureContainer(session, dependencies);
      } catch (cleanupError) { cleanupFailures.push(cleanupError); }
    } else {
      session.stopped = true;
    }
    if (!session.containerMayExist && session.networkCreated) {
      try {
        session.networkId ||= resolveOwnedResource(session, 'network', dependencies);
        if (!session.networkId && creationRejected(error)) session.networkCreationUnknown = false;
        removeCaptureNetwork(session, dependencies);
      } catch (cleanupError) { cleanupFailures.push(cleanupError); }
    }
    if (!session.containerMayExist && session.caCleanupPending && !input.caOwner) {
      try { await cleanupManagedHttpCaptureCa(session, dependencies); }
      catch (cleanupError) { cleanupFailures.push(cleanupError); }
    }
    try { await persist(); } catch (receiptError) { cleanupFailures.push(receiptError); }
    throw managedCaptureError(error, cleanupFailures, managedHttpCaptureCleanupResources(session, session.containerMayExist),
      'managed HTTP capture startup and cleanup failed');
  }
}

export async function recoverManagedHttpCapture(session, dependencies = {}) {
  if (session?.purpose !== 'inspection' || !session.caOwner || !session.caDigest || !session.proxyIpv4
    || !ETHERNET_ADDRESS.test(session.proxyMac || '')) {
    throw new Error('recovery requires a previously admitted runtime inspector');
  }
  if (session.ownsNetwork && resolveOwnedResource(session, 'network', dependencies) !== session.networkId) {
    throw new Error('runtime inspection bridge ownership changed during recovery');
  }
  const previous = { ...session };
  cleanupManagedHttpCaptureContainer(previous, dependencies);
  captureCaDirectory(previous);
  if ((await trustedPublicCa(previous.caPath)).digest !== previous.caDigest) {
    throw new Error('runtime inspection public CA changed during recovery');
  }
  const recovered = await startManagedHttpCapture({
    runId: previous.runId, phase: previous.phase, purpose: 'inspection', bundleDir: path.dirname(previous.root),
    networkName: previous.networkName, proxyIpv4: previous.fixedIpv4, archive: Boolean(previous.flowPath),
    caOwner: previous.caOwner, scriptsDirectory: previous.scriptsDirectory, upstreamCaPath: previous.upstreamCaPath,
    recoverySession: previous,
  }, dependencies);
  return recovered;
}

export function managedHttpBuildOptions(session) {
  if (!session || session.stopped) {
    throw new TypeError('active managed HTTP capture session is required');
  }
  const proxyUrl = `http://${session.proxyAlias}:${session.proxyPort}`;
  return {
    networkName: session.networkName,
    secret: { id: 'nosh-http-ca', source: session.caPath },
    buildArgs: [
      `HTTP_PROXY=${proxyUrl}`,
      `HTTPS_PROXY=${proxyUrl}`,
      `FTP_PROXY=${proxyUrl}`,
      `ALL_PROXY=${proxyUrl}`,
      'NO_PROXY=',
      `http_proxy=${proxyUrl}`,
      `https_proxy=${proxyUrl}`,
      `ftp_proxy=${proxyUrl}`,
      `all_proxy=${proxyUrl}`,
      'no_proxy=',
      'NOSH_HTTP_CAPTURE=1',
      'NOSH_HTTP_CAPTURE_CA_FILE=/usr/local/share/ca-certificates/nosh-http-capture.crt',
    ],
  };
}

export function managedHttpRuntimeOptions(session) {
  if (!session || session.stopped || net.isIP(session.proxyIpv4) !== 4) {
    throw new TypeError('active managed HTTP capture session is required');
  }
  const proxyUrl = `http://${session.proxyIpv4}:${session.proxyPort}`;
  const target = '/run/nosh-http-ca.pem';
  return {
    networkName: session.networkName,
    mount: { source: session.caPath, target, readonly: true },
    environment: {
      HTTP_PROXY: proxyUrl, HTTPS_PROXY: proxyUrl, ALL_PROXY: proxyUrl,
      http_proxy: proxyUrl, https_proxy: proxyUrl, all_proxy: proxyUrl,
      NO_PROXY: 'localhost,127.0.0.1,::1', no_proxy: 'localhost,127.0.0.1,::1',
      NODE_EXTRA_CA_CERTS: target,
      NODE_USE_ENV_PROXY: '1',
    },
  };
}

export async function stopManagedHttpCapture(session, dependencies = {}) {
  if (!session || session.stopped) {
    throw new TypeError('active managed HTTP capture session is required');
  }
  try {
    if (!RESOURCE_ID.test(session.containerId || '')
        || resolveOwnedResource(session, 'container', dependencies) !== session.containerId) {
      throw new Error('capture container ownership could not be verified');
    }
  } catch (error) {
    throw managedCaptureError(error, [], managedHttpCaptureCleanupResources(session, true), 'capture cleanup refused');
  }
  let stopped;
  let stopError = null;
  try {
    stopped = docker(
      ['stop', '--time', '15', session.containerId],
      dependencies,
      { allowFailure: true },
    );
  } catch (error) {
    stopError = error;
  }
  if (stopError || stopped.status !== 0) {
    const primary = stopError || commandError(['stop', session.containerId], stopped);
    const details = startupEvidence(session, dependencies);
    if (details) primary.message += `\n${details}`;
    const cleanupError = cleanupDocker(
      ['rm', '--force', session.containerId],
      dependencies,
    );
    const cleanupFailures = cleanupError ? [cleanupError] : [];
    if (!cleanupError) {
      session.stopped = true;
      session.containerStarted = false;
      session.containerMayExist = false;
      if (!session.preserveCa) {
        try {
          await cleanupManagedHttpCaptureCa(session, dependencies);
        } catch (error) {
          cleanupFailures.push(error);
        }
      }
    }
    throw managedCaptureError(primary, cleanupFailures,
      managedHttpCaptureCleanupResources(session), 'managed HTTP capture stop and containment failed');
  }
  session.stopped = true;
  session.containerStarted = false;
  let exitError = null;
  try {
    const state = docker([
      'inspect', '--format', '{{json .State}}', session.containerId,
    ], dependencies, { allowFailure: true });
    const parsed = JSON.parse(state.stdout);
    if (state.status !== 0 || parsed.Running !== false || parsed.ExitCode !== 0) {
      throw new Error(`managed HTTP collector did not exit successfully (exit ${parsed.ExitCode ?? 'unknown'})`);
    }
  } catch (error) {
    exitError = new Error(`managed HTTP collector exit could not be verified: ${error.message}`);
  }
  if (exitError) {
    const details = startupEvidence(session, dependencies);
    if (details) exitError.message += `\n${details}`;
  }
  const removeError = cleanupDocker(['rm', session.containerId], dependencies);
  session.containerMayExist = Boolean(removeError);
  if (exitError || removeError) {
    const cleanupFailures = exitError && removeError ? [removeError] : [];
    if (!session.preserveCa && !session.containerMayExist) {
      try {
        await cleanupManagedHttpCaptureCa(session, dependencies);
      } catch (error) {
        cleanupFailures.push(error);
      }
    }
    throw managedCaptureError(exitError || removeError, cleanupFailures,
      managedHttpCaptureCleanupResources(session, Boolean(removeError)),
      'managed HTTP capture exit verification and cleanup failed');
  }
  let result;
  let readError = null;
  try {
    result = await readManagedHttpCapture(session);
  } catch (error) {
    readError = error;
  }
  let cleanupError = null;
  if (!session.preserveCa) {
    try {
      await cleanupManagedHttpCaptureCa(session, dependencies);
    } catch (error) {
      cleanupError = error;
    }
  }
  if (readError || cleanupError) {
    throw managedCaptureError(readError || cleanupError,
      readError && cleanupError ? [cleanupError] : [], managedHttpCaptureCleanupResources(session),
      'managed HTTP capture evidence and CA cleanup failed');
  }
  return result;
}

async function readManagedHttpCapture(session) {
  const handle = await fs.open(
    session.evidencePath,
    fsSync.constants.O_RDONLY | (fsSync.constants.O_NOFOLLOW || 0),
  );
  let content;
  try {
    const details = await handle.stat();
    if (!details.isFile() || details.nlink !== 1 || details.size > MAX_HTTP_EVIDENCE_BYTES
      || (session.purpose === 'inspection' && (details.uid !== process.getuid() || details.mode & 0o077))) {
      throw new Error('managed HTTP evidence is not a bounded regular file');
    }
    content = await handle.readFile();
  } finally {
    await handle.close();
  }
  const records = parseHttpEvidenceNdjson(content);
  const source = createHttpEvidenceSourceDescriptor({
    file: 'raw/http.ndjson',
    content,
    records,
    required: true,
    expectedCollectorIdentity: session.collectorIdentity,
  });
  const stats = records.at(-1);
  let contentManifest = null;
  let contentManifestPath = null;
  if (stats.contentManifestDigest) {
    const store = new HttpContentStore({
      root: session.casRoot,
      containmentRoot: session.root,
    });
    contentManifest = await store.readManifest(stats.contentManifestDigest);
    if (
      contentManifest.runId !== session.runId
      || contentManifest.mode !== 'offline-replay'
    ) {
      throw new Error('managed HTTP capture manifest identity is invalid');
    }
    const casByExchangeId = captureManifestCas(records, contentManifest);
    for (const entry of contentManifest.entries) {
      await store.verify(entry.response.bodyDigest, {
        expectedBytes: entry.response.bodyBytes,
      });
    }
    if (casByExchangeId.size !== contentManifest.entries.length) {
      throw new Error('managed HTTP capture manifest contains ambiguous entries');
    }
    contentManifestPath = store.manifestPath(contentManifest.contentHash);
  } else if (
    stats.responses > 0
    && stats.contentAssuranceGaps.length === 0
  ) {
    throw new Error('managed HTTP capture omitted its replay manifest without a gap');
  }
  let debugArtifacts = null;
  if (session.flowPath) {
    const detailsByFile = new Map();
    for (const file of [session.flowPath, session.debugPath]) {
      const details = await fs.lstat(file);
      if (!details.isFile() || details.isSymbolicLink() || details.nlink !== 1
          || details.uid !== process.getuid?.() || (details.mode & 0o077) !== 0
          || details.size > HTTP_CAPTURE_DEBUG_MAX_BYTES) {
        throw new Error('managed HTTP debug artifact is not a bounded private regular file');
      }
      detailsByFile.set(file, details);
    }
    const debugContent = await fs.readFile(session.debugPath, 'utf8');
    let stats;
    try {
      stats = JSON.parse(debugContent.trimEnd().split('\n').at(-1));
    } catch {
      throw new Error('managed HTTP debug capture omitted terminal diagnostics');
    }
    if (stats.recordKind !== 'debug-capture-stats' || stats.phase !== session.phase
        || stats.bytes !== detailsByFile.get(session.flowPath).size
        || typeof stats.complete !== 'boolean' || !Array.isArray(stats.issues)) {
      throw new Error('managed HTTP debug terminal diagnostics do not bind the archive');
    }
    debugArtifacts = { flowPath: session.flowPath, debugPath: session.debugPath,
      phase: session.phase, containsSecrets: true, stats };
  }
  return {
    records,
    source,
    contentManifest,
    contentManifestPath,
    debugArtifacts,
  };
}

// This constructs a local, read-only viewer command. The caller owns the
// foreground process; no container, image, or browser is started here.
export async function managedHttpViewerOptions(input, dependencies = {}) {
  const flowPath = path.resolve(input.flowPath);
  const details = await fs.lstat(flowPath);
  if (await fs.realpath(flowPath) !== flowPath || !details.isFile()
      || details.nlink !== 1 || details.uid !== process.getuid?.()
      || (details.mode & 0o077) !== 0 || details.size > HTTP_CAPTURE_DEBUG_MAX_BYTES) {
    throw new Error('HTTP viewer requires a private regular managed flow file');
  }
  const listenPort = input.listenPort ?? 8081;
  if (!Number.isInteger(listenPort) || listenPort < 1 || listenPort > 65535) {
    throw new TypeError('HTTP viewer listenPort must be from 1 to 65535');
  }
  const available = docker(['image', 'inspect', MANAGED_MITMPROXY_IMAGE], dependencies,
    { allowFailure: true });
  if (available.status !== 0) {
    throw new Error(`managed HTTP capture image is not locally available: ${MANAGED_MITMPROXY_IMAGE}`);
  }
  return {
    url: `http://127.0.0.1:${listenPort}`,
    command: 'docker',
    args: [
      'run', '--rm', '--pull=never', '--read-only', '--cap-drop', 'ALL',
      '--security-opt', 'no-new-privileges=true',
      '--user', `${process.getuid?.() ?? 0}:${process.getgid?.() ?? 0}`,
      '--env', 'PYTHONUNBUFFERED=1',
      '--tmpfs', '/tmp:rw,nosuid,nodev,noexec,size=64m,mode=1777',
      '--publish', `127.0.0.1:${listenPort}:8081`,
      '--mount', `type=bind,src=${flowPath},dst=/capture/flows.mitm,readonly`,
      '--entrypoint', 'mitmweb', MANAGED_MITMPROXY_IMAGE,
      '--no-server', '--rfile', '/capture/flows.mitm',
      '--web-host', '0.0.0.0', '--web-port', '8081', '--no-web-open-browser',
      '--set', 'confdir=/tmp/mitmproxy',
    ],
  };
}

function captureManifestCas(records, input) {
  if (!input) return new Map();
  const manifest = verifyHttpContentManifest(input);
  const requests = new Map(records
    .filter((record) => record.recordKind === 'http-request')
    .map((record) => [record.exchangeId, record]));
  const responses = new Map(records
    .filter((record) => record.recordKind === 'http-response')
    .map((record) => [record.exchangeId, record]));
  const redirects = new Map(records
    .filter((record) => record.recordKind === 'http-redirect')
    .map((record) => [record.exchangeId, record]));
  const result = new Map();
  for (const entry of manifest.entries) {
    const request = requests.get(entry.sourceExchangeId);
    const response = responses.get(entry.sourceExchangeId);
    const redirect = redirects.get(entry.sourceExchangeId) || null;
    if (
      !request
      || request.credentialed
      || !response?.bodyComplete
      || response.rangeResponse
      || httpRequestIdentityKey(request) !== entry.requestKey
      || response.status !== entry.response.status
      || response.bodyDigest !== entry.response.bodyDigest
      || response.bodyBytes !== entry.response.bodyBytes
      || response.contentType !== entry.response.contentType
      || response.contentEncoding !== entry.response.contentEncoding
      || (entry.response.locationDigest === null) !== (redirect === null)
      || (redirect && redirect.status !== response.status)
      || (redirect && redirect.locationDigest !== entry.response.locationDigest)
      || result.has(entry.sourceExchangeId)
    ) {
      throw new Error('managed HTTP CAS manifest does not match normalized evidence');
    }
    result.set(entry.sourceExchangeId, {
      objectSha256: entry.response.bodyDigest,
      manifestSha256: manifest.contentHash,
      available: true,
    });
  }
  return result;
}

export function correlateManagedHttpEvidence(records, input = {}) {
  const attempts = Array.isArray(input.networkAttempts) ? input.networkAttempts : [];
  // This collector is scoped to the build cgroup, so this exact join attests
  // only the workload-to-proxy leg. Review keeps that role non-authoritative
  // until a separately scoped proxy-leg collector can attest origin reachability.
  const proxyByExchange = new Map();
  const passByExchange = new Map();
  const roleByExchange = new Map();
  const casByExchange = captureManifestCas(records, input.contentManifest || null);
  for (const record of records) {
    if (record.recordKind !== 'http-request') continue;
    const candidates = attempts.filter((attempt) => {
      if (
        attempt.protocol !== 'tcp'
        || attempt.ip !== input.proxyIpv4
        || attempt.port !== input.proxyPort
      ) return false;
      const firstTimestampNs = attempt.firstTimestampNs
        ?? attempt.firstObservedNs
        ?? attempt.timestampNs;
      const lastTimestampNs = attempt.lastTimestampNs
        ?? attempt.lastObservedNs
        ?? attempt.timestampNs;
      if (
        typeof firstTimestampNs !== 'string'
        || typeof lastTimestampNs !== 'string'
        || !/^(0|[1-9][0-9]*)$/.test(firstTimestampNs)
        || !/^(0|[1-9][0-9]*)$/.test(lastTimestampNs)
      ) return false;
      const hint = httpDownstreamCorrelationHint(record, { pass: attempt.pass });
      if (
        !hint
        || hint.source.address !== attempt.sourceAddress
        || hint.source.port !== attempt.sourcePort
        || hint.destination.ip !== attempt.ip
        || hint.destination.port !== attempt.port
      ) return false;
      const firstTimestamp = BigInt(firstTimestampNs);
      const lastTimestamp = BigInt(lastTimestampNs);
      const requestTimestamp = BigInt(hint.timestampUnixNs);
      return firstTimestamp <= lastTimestamp
        && firstTimestamp <= requestTimestamp
        && requestTimestamp <= lastTimestamp + 30_000_000_000n;
    });
    const identities = new Map();
    for (const candidate of candidates) {
      const identity = JSON.stringify([
        candidate.pass,
        candidate.socketCookie,
        candidate.sourceAddress,
        candidate.sourcePort,
        candidate.ip,
        candidate.port,
      ]);
      const current = identities.get(identity);
      if (
        !current
        || BigInt(
          candidate.lastTimestampNs
          ?? candidate.lastObservedNs
          ?? candidate.timestampNs,
        ) > BigInt(
          current.lastTimestampNs
          ?? current.lastObservedNs
          ?? current.timestampNs,
        )
      ) {
        identities.set(identity, candidate);
      }
    }
    if (identities.size !== 1) continue;
    const matched = [...identities.values()][0];
    proxyByExchange.set(record.exchangeId, {
      ip: matched.ip,
      protocol: 'tcp',
      port: matched.port,
    });
    passByExchange.set(record.exchangeId, matched.pass);
    roleByExchange.set(record.exchangeId, 'workload-to-proxy');
  }
  const observations = createBuildHttpObservations(records, {
    passByExchangeId: passByExchange,
    destinationByExchangeId: proxyByExchange,
    destinationRoleByExchangeId: roleByExchange,
    casByExchangeId: casByExchange,
    required: true,
  });
  const gaps = new Set(observations.gaps);
  const managedRequests = records.filter((record) => record.recordKind === 'http-request');
  if (managedRequests.some((record) => !proxyByExchange.has(record.exchangeId))) {
    gaps.add('managed HTTP request has no exact scoped L4 proxy correlation');
  }
  if (managedRequests.length > 0) {
    gaps.add('managed HTTP origin route lacks independent proxy-leg L4 provenance');
  }
  const managedOriginPorts = new Set(managedRequests.map((record) => record.port));
  const managedHttpsPorts = new Set(managedRequests
    .filter((record) => record.scheme === 'https')
    .map((record) => record.port));
  const directWebBypass = attempts.some((attempt) => {
    const standardWeb = (
      attempt.protocol === 'tcp'
      && (
        attempt.port === 80
        || attempt.port === 443
        || managedOriginPorts.has(attempt.port)
      )
    ) || (
      attempt.protocol === 'udp'
      && (attempt.port === 443 || managedHttpsPorts.has(attempt.port))
    );
    const exactProxy = attempt.protocol === 'tcp'
      && attempt.ip === input.proxyIpv4
      && attempt.port === input.proxyPort;
    return standardWeb && !exactProxy;
  });
  if (directWebBypass) {
    gaps.add('scoped L4 evidence observed direct HTTP(S)/QUIC proxy bypass');
  }
  const selectedGaps = [...gaps].sort();
  return {
    ...observations,
    complete: observations.complete && selectedGaps.length === 0,
    gaps: selectedGaps,
  };
}

function removeCaptureNetwork(session, dependencies) {
  if (!session.networkCreated || session.ownsNetwork === false) return;
  const identity = resolveOwnedResource(session, 'network', dependencies);
  if (!identity) {
    if (session.networkCreationUnknown) throw new Error('capture network creation outcome is unknown; retry inspection');
    session.networkCreated = false;
    return;
  }
  session.networkId = identity;
  const result = docker(['network', 'rm', identity], dependencies, { allowFailure: true });
  if (result.status !== 0 && !/no such network/i.test(result.stderr || '')) {
    throw commandError(['network', 'rm', identity], result);
  }
  session.networkCreated = false;
  session.networkCreationUnknown = false;
}

export function cleanupManagedHttpCaptureNetwork(session, dependencies = {}) {
  if (!session || session.ownsNetwork === false) return;
  const failures = [];
  if (session.containerMayExist || session.containerStarted || session.containerCreationUnknown) {
    throw managedCaptureError(new Error('capture container cleanup must finish before removing its network or CA'), [],
      managedHttpCaptureCleanupResources(session, true), 'managed HTTP cleanup remains pending');
  }
  try { removeCaptureNetwork(session, dependencies); }
  catch (error) { failures.push(error); }
  if (failures.length === 0 && session.preserveCa && session.stopped) {
    try { cleanupManagedHttpCaptureCaSync(session, dependencies); }
    catch (error) { failures.push(error); }
  }
  if (failures.length > 0) {
    throw managedCaptureError(failures[0], failures.slice(1), managedHttpCaptureCleanupResources(session),
      'managed HTTP network and CA cleanup failed');
  }
}
