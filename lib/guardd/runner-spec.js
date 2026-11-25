import { validateAgentMounts, flattenedAgentMounts, validateCodexAliases, workloadName } from './workload.js';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

import {
  GUARD_GATEWAY_PEER_IP_ENV,
  normalizeGuardGatewayPeerIp,
} from '../guardGatewayAuth.js';

import {
  DEFAULT_RESOURCE_LIMITS,
  GUARD_LABEL_PREFIX,
  RUNNER_IMAGE_ABI_LABEL,
  RUNNER_IMAGE_ABI_VERSION,
  RUNNER_RUNTIME_HOME,
  SECURITY_MODES,
} from './constants.js';
import { runnerPublicEnvironment } from './proxy-contract.js';
import { GUARD_PAIR_ROLE, pairRuntimeBinding } from './service-pair-runtime.js';
import { stableStringify } from '../guard/stable.js';

const SAFE_NAME = /[^A-Za-z0-9_.-]+/g;
const RUNNER_AUTH_STATE_DIR = '/var/lib/notty-auth';
export const RUNNER_AUDIT_SOCKET = '/run/nosh-audit.sock';
const AUDIT_PRODUCER_TOKEN_ENV = 'NOSH_AUDIT_PRODUCER_TOKEN';
const AUDIT_ENVIRONMENT_KEYS = new Set([
  'NOSH_AUDIT_REQUIRED',
  'NOSH_AUDIT_RUN_ID',
  'NOSH_AUDIT_SOCKET',
  'NOSH_AUDIT_WORKSPACE_KEY',
  AUDIT_PRODUCER_TOKEN_ENV,
]);

function assertObject(value, label) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new TypeError(`${label} must be an object`);
  }
}

function assertNonEmpty(value, label) {
  if (typeof value !== 'string' || !value.trim()) {
    throw new TypeError(`${label} must be a non-empty string`);
  }
}

function normalizeName(value) {
  assertNonEmpty(value, 'name');
  const normalized = value.replace(SAFE_NAME, '-').replace(/^[^A-Za-z0-9]+/, '');
  if (!normalized) {
    throw new TypeError('name does not contain a usable Docker name');
  }
  return normalized.slice(0, 128);
}

function normalizeWorkdir(value) {
  assertNonEmpty(value, 'workdir');
  const resolved = fs.realpathSync(value);
  if (/[:\r\n]/.test(resolved)) {
    throw new TypeError('workdir contains characters unsupported by Docker bind syntax');
  }
  const stat = fs.statSync(resolved);
  if (!stat.isDirectory()) {
    throw new TypeError(`workdir is not a directory: ${value}`);
  }
  return resolved;
}

function normalizeResolverConfig(value) {
  if (value == null) return null;
  assertNonEmpty(value, 'resolverConfigPath');
  const requested = path.resolve(value);
  const resolved = fs.realpathSync(value);
  if (requested !== resolved) {
    throw new TypeError('resolverConfigPath must not contain symbolic links');
  }
  if (/[:\r\n]/.test(resolved)) {
    throw new TypeError(
      'resolverConfigPath contains characters unsupported by Docker bind syntax',
    );
  }
  const stat = fs.lstatSync(resolved);
  if (!stat.isFile() || stat.isSymbolicLink()) {
    throw new TypeError('resolverConfigPath must be a regular non-symlink file');
  }
  if ((stat.mode & 0o7777) !== 0o644) {
    throw new Error('resolverConfigPath must be root-owned mode 0644');
  }
  if (
    typeof process.geteuid === 'function'
    && process.geteuid() === 0
    && stat.uid !== 0
  ) {
    throw new Error('resolverConfigPath must be root-owned mode 0644');
  }
  return resolved;
}

function currentIdentity(workdir) {
  const stat = fs.statSync(workdir);
  if (stat.uid === 0 || stat.gid === 0) {
    throw new Error(
      'guarded workdir must be owned by a non-root host user and group',
    );
  }
  return {
    uid: stat.uid,
    gid: stat.gid,
  };
}

function normalizeAuthStateDirectory(value, identity) {
  assertNonEmpty(value, 'authStateDir');
  const requested = path.resolve(value);
  const resolved = fs.realpathSync(requested);
  if (requested !== resolved || /[:\r\n]/.test(resolved)) {
    throw new TypeError('authStateDir must be a canonical path supported by Docker binds');
  }
  const stat = fs.lstatSync(resolved);
  if (stat.isSymbolicLink() || !stat.isDirectory()) {
    throw new TypeError('authStateDir must be a real directory');
  }
  if ((stat.mode & 0o7777) !== 0o700 || stat.uid !== identity.uid || stat.gid !== identity.gid) {
    throw new Error('authStateDir must be owned by the runner identity with mode 0700');
  }
  return resolved;
}

function normalizeStringArray(value, label) {
  if (value == null) {
    return [];
  }
  if (!Array.isArray(value) || value.some((item) => typeof item !== 'string')) {
    throw new TypeError(`${label} must be an array of strings`);
  }
  return [...value];
}

function normalizeEnvironment(value) {
  if (value == null) {
    return [];
  }
  assertObject(value, 'environment');
  const forbidden = new Set([
    'NOSH_DIAGNOSTIC_FILE',
    'NOTTY_MCP_SPAWN_OTP',
    'NOTTY_MCP_SPAWN_OTP_TTL_SECONDS',
    'NOTTY_BASIC_AUTH_PASSWORD',
    'NOTTY_BASIC_AUTH_USERNAME',
    'NOTTY_MCP_AUTHORIZATION',
    'NOTTY_AUTH_STATE_DIR',
    'NOTTY_WORKSPACE_ID',
    'NOTTY_GUARD_GATEWAY_PEER_IP',
    'NOTTY_GUARD_GATEWAY_TOKEN',
    'NOTTY_NOAUTH',
    'NOTTY_NO_OAUTH',
    'NOTTY_NO_OTP_AUTH',
    'MCP_SPAWN_OTP',
    'COLLAB_AGENT_SPAWN_OTP',
    'AUTHORIZATION',
    'HTTP_AUTHORIZATION',
    ...AUDIT_ENVIRONMENT_KEYS,
  ]);
  return Object.entries(value)
    .filter(([, entry]) => entry != null)
    .filter(([key]) => !forbidden.has(key) && !key.startsWith('NOTTY_OAUTH_'))
    .map(([key, entry]) => {
      if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(key)) {
        throw new TypeError(`invalid environment key: ${key}`);
      }
      return `${key}=${String(entry)}`;
    })
    .sort();
}

function expectedRunnerIdentity(spec) {
  const match = /^(0|[1-9][0-9]*):(0|[1-9][0-9]*)$/.exec(spec?.User || '');
  if (!match) throw new TypeError('runner spec does not have a numeric user identity');
  return { uid: Number(match[1]), gid: Number(match[2]) };
}

function normalizeAuditSocketPath(value, identity) {
  assertNonEmpty(value, 'auditSocketPath');
  const requested = path.resolve(value);
  const resolved = fs.realpathSync(requested);
  if (requested !== resolved || /[:\r\n]/.test(resolved)) {
    throw new TypeError('auditSocketPath must be a canonical path supported by Docker binds');
  }
  const parent = fs.lstatSync(path.dirname(resolved));
  const daemonUid = typeof process.geteuid === 'function'
    ? process.geteuid()
    : parent.uid;
  if (
    !parent.isDirectory()
    || parent.isSymbolicLink()
    || parent.uid !== daemonUid
    || (parent.mode & 0o022) !== 0
  ) {
    throw new Error('audit socket parent must be a daemon-owned trusted directory');
  }
  const stat = fs.lstatSync(resolved);
  if (
    stat.isSymbolicLink()
    || !stat.isSocket()
    || stat.uid !== identity.uid
    || stat.gid !== identity.gid
    || (stat.mode & 0o7777) !== 0o660
  ) {
    throw new Error(
      'audit socket must be owned by the runner identity with mode 0660',
    );
  }
  return resolved;
}

function normalizedAuditEnvironment(spec) {
  const entries = Array.isArray(spec?.Env) ? spec.Env : [];
  return entries.filter((entry) => {
    const separator = entry.indexOf('=');
    const key = separator === -1 ? entry : entry.slice(0, separator);
    return !AUDIT_ENVIRONMENT_KEYS.has(key);
  });
}

/**
 * Adds the single Guard-created audit capability after tool-policy expansion.
 * This deliberately sits outside policy-provided mounts: the policy engine
 * continues to reject every host socket, while Guard verifies this one socket
 * independently and binds only its exact inode path read-only.
 */
export function installAuditCapability(spec, options = {}) {
  assertObject(spec, 'runner spec');
  assertObject(spec.HostConfig, 'runner HostConfig');
  const identity = expectedRunnerIdentity(spec);
  const socketPath = normalizeAuditSocketPath(options.socketPath, identity);
  assertNonEmpty(options.runId, 'audit runId');
  if (!/^(?!\.{1,2}$)[A-Za-z0-9_.-]{1,255}$/.test(options.runId)) {
    throw new TypeError('audit runId is invalid');
  }
  assertNonEmpty(options.workspaceKey, 'audit workspaceKey');
  if (!/^[a-f0-9]{64}$/.test(options.workspaceKey)) {
    throw new TypeError('audit workspaceKey is invalid');
  }
  const binds = Array.isArray(spec.HostConfig.Binds)
    ? spec.HostConfig.Binds
    : [];
  if (binds.some((entry) => entry.split(':')[1] === RUNNER_AUDIT_SOCKET)) {
    throw new Error('runner spec already contains an audit socket mount');
  }
  spec.HostConfig.Binds = [
    ...binds,
    `${socketPath}:${RUNNER_AUDIT_SOCKET}:ro`,
  ];
  spec.Env = [
    ...normalizedAuditEnvironment(spec),
    `NOSH_AUDIT_REQUIRED=true`,
    `NOSH_AUDIT_RUN_ID=${options.runId}`,
    `NOSH_AUDIT_SOCKET=${RUNNER_AUDIT_SOCKET}`,
    `NOSH_AUDIT_WORKSPACE_KEY=${options.workspaceKey}`,
  ].sort();
  return spec;
}

/**
 * Verifies the live audit mount and returns a copy suitable for the independent
 * tool-policy verifier, whose approved mount digest intentionally excludes all
 * host sockets.
 */
export function verifyAndRemoveAuditCapability(inspected, options = {}) {
  assertObject(inspected, 'inspected runner');
  const socketPath = path.resolve(options.socketPath || '');
  const mounts = Array.isArray(inspected.Mounts) ? inspected.Mounts : [];
  const auditMounts = mounts.filter(
    (mount) => mount.Destination === RUNNER_AUDIT_SOCKET,
  );
  if (
    auditMounts.length !== 1
    || auditMounts[0].Type !== 'bind'
    || path.resolve(auditMounts[0].Source || '') !== socketPath
    || auditMounts[0].RW !== false
  ) {
    throw new Error('runner audit socket mount does not match its Guard capability');
  }
  const expected = new Map([
    ['NOSH_AUDIT_REQUIRED', 'true'],
    ['NOSH_AUDIT_RUN_ID', options.runId],
    ['NOSH_AUDIT_SOCKET', RUNNER_AUDIT_SOCKET],
    ['NOSH_AUDIT_WORKSPACE_KEY', options.workspaceKey],
  ]);
  const actual = new Map();
  for (const entry of inspected.Config?.Env || []) {
    const separator = entry.indexOf('=');
    if (separator === -1) continue;
    const key = entry.slice(0, separator);
    if (key === AUDIT_PRODUCER_TOKEN_ENV) {
      throw new Error('runner audit environment contains a host producer token');
    }
    if (!expected.has(key)) continue;
    if (actual.has(key)) {
      throw new Error(`runner audit environment contains duplicate ${key}`);
    }
    actual.set(key, entry.slice(separator + 1));
  }
  for (const [key, value] of expected) {
    if (actual.get(key) !== value) {
      throw new Error(`runner audit environment does not match ${key}`);
    }
  }
  const sanitized = structuredClone(inspected);
  sanitized.Mounts = mounts.filter(
    (mount) => mount.Destination !== RUNNER_AUDIT_SOCKET,
  );
  if (Array.isArray(sanitized.Config?.Env)) {
    sanitized.Config.Env = normalizedAuditEnvironment(sanitized.Config);
  }
  return sanitized;
}

function runIdFor(input) {
  if (input.runId) {
    assertNonEmpty(input.runId, 'runId');
    return input.runId;
  }
  return crypto.randomUUID();
}

function captureTrustBootstrap() {
  return [
    'test -r /etc/ssl/certs/ca-certificates.crt || { echo "nosh-guard: HTTP(S) capture requires an image with CA certificates" >&2; exit 1; }',
    '/bin/cat /etc/ssl/certs/ca-certificates.crt /run/nosh-http-ca.pem > "$XDG_RUNTIME_DIR/nosh-http-ca-bundle.pem"',
    'export SSL_CERT_FILE="$XDG_RUNTIME_DIR/nosh-http-ca-bundle.pem"',
    'export CURL_CA_BUNDLE="$SSL_CERT_FILE" REQUESTS_CA_BUNDLE="$SSL_CERT_FILE" GIT_SSL_CAINFO="$SSL_CERT_FILE" npm_config_cafile="$SSL_CERT_FILE"',
    'node -e \'if(!process.allowedNodeEnvironmentFlags.has("--use-env-proxy"))throw Error("HTTP(S) capture requires Node with --use-env-proxy support; provide a compatible runner image")\'',
    'export NODE_OPTIONS="${NODE_OPTIONS:+$NODE_OPTIONS }--use-env-proxy"',
  ];
}

export function runtimeHomeBootstrapScript() {
  return [
    'const f=require("node:fs"),p=require("node:path").join(process.env.HOME,".bashrc");',
    'let current;try{current=f.lstatSync(p)}catch(e){if(e.code!=="ENOENT")throw e}',
    'if(current){if(!current.isFile())throw Error("Guard home .bashrc must be a regular file")}else{',
    'let input,output;try{',
    'try{input=f.openSync(process.argv[1],f.constants.O_RDONLY|f.constants.O_NOFOLLOW)}',
    'catch(e){throw Error("Guard image shell template is unavailable; rebuild the image",{cause:e})}',
    'if(!f.fstatSync(input).isFile())throw Error("Guard image is missing its regular shell template; rebuild the image");',
    'output=f.openSync(p,f.constants.O_WRONLY|f.constants.O_CREAT|f.constants.O_EXCL|f.constants.O_NOFOLLOW,0o600);',
    'f.writeFileSync(output,f.readFileSync(input));',
    '}finally{if(output!==undefined)f.closeSync(output);if(input!==undefined)f.closeSync(input)}}',
  ].join('');
}

function buildGateCommand(command, capture = false) {
  const encoded = Buffer.from(JSON.stringify(command), 'utf8').toString('base64url');
  return [
    'set -eu',
    'umask 077',
    "printf '%s\\n' 'nosh-guard: phase=gate-entered'",
    '/bin/mkdir -p "$XDG_CONFIG_HOME" "$XDG_CACHE_HOME" "$XDG_DATA_HOME" "$XDG_STATE_HOME" "$XDG_RUNTIME_DIR"',
    '/bin/chmod 0700 "$HOME" "$XDG_CONFIG_HOME" "$XDG_CACHE_HOME" "$XDG_DATA_HOME" "$XDG_STATE_HOME" "$XDG_RUNTIME_DIR"',
    `node -e '${runtimeHomeBootstrapScript()}' /usr/share/nosh/bashrc`,
    ...(capture ? captureTrustBootstrap() : []),
    "printf '%s\\n' 'nosh-guard: phase=gate-ready'",
    'while [ ! -e /run/nosh-guard/release ]; do /bin/sleep 0.05; done',
    `export NOSH_GUARD_COMMAND_B64=${encoded}`,
    'exec node -e \'const c=JSON.parse(Buffer.from(process.env.NOSH_GUARD_COMMAND_B64,"base64url"));require("node:child_process").spawn(c[0],c.slice(1),{stdio:"inherit"}).on("exit",(n,s)=>process.exitCode=n??(s?128:1))\'',
  ].join('; ');
}

// Add only the public certificate and proxy settings selected by the daemon.
// This runs after tool-policy expansion so a project cannot replace the route.
export function installHttpCaptureCapability(spec, options, command) {
  assertObject(spec, 'runner spec');
  assertObject(options, 'HTTP capture runtime options');
  if (spec.Labels?.[`${GUARD_LABEL_PREFIX}.mode`] !== 'egress-learn') {
    throw new TypeError('HTTP capture is available only for egress-learn');
  }
  const mount = options.mount;
  if (!mount || mount.target !== '/run/nosh-http-ca.pem' || mount.readonly !== true
      || typeof mount.source !== 'string' || /[:\r\n]/.test(mount.source)) {
    throw new TypeError('HTTP capture requires a read-only public CA file mount');
  }
  const source = fs.realpathSync(mount.source);
  const details = fs.lstatSync(mount.source);
  if (source !== mount.source || !details.isFile() || details.isSymbolicLink()
      || details.nlink !== 1 || details.size > 1024 * 1024
      || details.uid !== process.geteuid?.() || (details.mode & 0o022) !== 0
      || (details.mode & 0o004) === 0) {
    throw new Error('HTTP capture public CA must be a trusted readable regular file');
  }
  const certificate = fs.readFileSync(source, 'utf8');
  if (certificate.includes('PRIVATE KEY')) {
    throw new Error('HTTP capture mount must never contain a private key');
  }
  new crypto.X509Certificate(certificate);
  assertObject(options.environment, 'HTTP capture environment');
  const bundlePath = `${RUNNER_RUNTIME_HOME}/.runtime/nosh-http-ca-bundle.pem`;
  // Docker exec starts a fresh process environment, so publish these paths in
  // the spec as well as exporting them from the gated initial process.
  const environment = {
    ...options.environment,
    SSL_CERT_FILE: bundlePath,
    CURL_CA_BUNDLE: bundlePath,
    REQUESTS_CA_BUNDLE: bundlePath,
    GIT_SSL_CAINFO: bundlePath,
    npm_config_cafile: bundlePath,
  };
  if (!/^http:\/\/(?:\d{1,3}\.){3}\d{1,3}:8080$/.test(environment.HTTP_PROXY || '')
      || environment.NODE_EXTRA_CA_CERTS !== mount.target || environment.NODE_USE_ENV_PROXY !== '1') {
    throw new TypeError('HTTP capture requires the managed proxy and public CA environment');
  }
  const keys = new Set(Object.keys(environment));
  spec.Env = [...(spec.Env || []).filter((entry) => !keys.has(entry.split('=', 1)[0])),
    ...normalizeEnvironment(environment)].sort();
  spec.HostConfig.Binds = [...(spec.HostConfig.Binds || []).filter(
    (entry) => entry.split(':')[1] !== mount.target), `${source}:${mount.target}:ro`];
  spec.Cmd = [buildGateCommand(normalizeStringArray(command, 'HTTP capture command'), true)];
  return spec;
}

function defaultRunnerCommand(startApp, appWorkdir) {
  if (startApp) {
    return ['/bin/sh', '-c', 'cd "$1" && MCP_TRANSPORT=sse exec node server.js',
      'nosh-app', appWorkdir];
  }
  return [
    '/bin/bash',
    '-lc',
    "trap 'exit 0' TERM INT; while sleep 3600; do :; done",
  ];
}

// An application launch is data, not shell text. Null retains the legacy
// service runner contract; an empty command preserves the image's CMD.
export function normalizeApplicationLaunch(value) {
  if (value == null) return null;
  assertObject(value, 'applicationLaunch');
  if (Object.keys(value).some((key) => !['command', 'workingDirectory'].includes(key))
    || !Array.isArray(value.command) || value.command.length > 256
    || value.command.some((part) => typeof part !== 'string' || part.includes('\0') || part.length > 65536)
    || (value.command.length && !value.command[0])
    || typeof value.workingDirectory !== 'string'
    || value.workingDirectory.includes('\0')
    || (value.workingDirectory && !path.posix.isAbsolute(value.workingDirectory))) {
    throw new TypeError('applicationLaunch requires an argv command and absolute workingDirectory or empty');
  }
  return { command: [...value.command], workingDirectory: value.workingDirectory };
}

export function resolveApplicationLaunch(value, imageConfig, workspace, workload) {
  const launch = normalizeApplicationLaunch(value);
  if (!launch) return null;
  assertObject(imageConfig, 'inspected image config');
  const entrypoint = normalizeStringArray(imageConfig.Entrypoint, 'image ENTRYPOINT');
  const command = [...entrypoint, ...(launch.command.length
    ? launch.command : normalizeStringArray(imageConfig.Cmd, 'image CMD'))];
  if (!command.length || !command[0] || command.some((part) => part.includes('\0'))) {
    throw new TypeError('selected image and override have no valid application command');
  }
  const workingDirectory = launch.workingDirectory
    || (workload === 'dev' ? workspace : imageConfig.WorkingDir || '/');
  if (!path.posix.isAbsolute(workingDirectory) || workingDirectory.includes('\0')) {
    throw new TypeError('image WORKDIR must be absolute');
  }
  return { command, workingDirectory };
}

export function assertRunnerImageAbi(imageInfo) {
  const actual =
    imageInfo?.Config?.Labels?.[RUNNER_IMAGE_ABI_LABEL];
  if (actual !== RUNNER_IMAGE_ABI_VERSION) {
    const error = new Error(
      `guarded runner image ABI mismatch: expected ${
        RUNNER_IMAGE_ABI_LABEL
      }=${RUNNER_IMAGE_ABI_VERSION}, got ${actual == null ? 'missing' : actual}`,
    );
    error.code = 'GUARD_RUNNER_IMAGE_ABI_MISMATCH';
    error.label = RUNNER_IMAGE_ABI_LABEL;
    error.expected = RUNNER_IMAGE_ABI_VERSION;
    error.actual = actual ?? null;
    error.diagnostic = {
      summary: 'Selected runner image does not support this Guard runtime',
      stage: 'Image verification',
      found: [`Image: ${imageInfo?.Id || '(identity unavailable)'}`,
        `Required: ${RUNNER_IMAGE_ABI_LABEL}=${RUNNER_IMAGE_ABI_VERSION}`,
        `Actual: ${actual ?? '(label missing)'}`],
      why: 'The image must implement the runner contract before Guard can start and verify its workload.',
      next_steps: ['Provide a locally built runner image with the required ABI from the current Nosh recipe.',
        'Select that image in the project configuration, then retry the original command.'],
      expected: 'The selected image should advertise the required ABI and pass image verification.',
    };
    throw error;
  }
  return {
    label: RUNNER_IMAGE_ABI_LABEL,
    version: RUNNER_IMAGE_ABI_VERSION,
  };
}

export function buildRunnerSpec(input) {
  assertObject(input, 'runner request');
  if (!SECURITY_MODES.includes(input.mode)) {
    throw new TypeError(`mode must be one of: ${SECURITY_MODES.join(', ')}`);
  }
  assertNonEmpty(input.image, 'image');

  const workdir = normalizeWorkdir(input.workdir);
  const resolverConfigPath = normalizeResolverConfig(input.resolverConfigPath);
  const name = normalizeName(input.name);
  const runId = runIdFor(input);
  const agentId = input.agentId || name;
  const profileRevision = input.profileRevision || 'candidate';
  const identity = currentIdentity(workdir);
  const pair = input[GUARD_PAIR_ROLE] || null;
  const serviceRole = pair?.role === 'service';
  const authStateDir = input.authStateDir
    ? normalizeAuthStateDirectory(input.authStateDir, identity)
    : null;
  const guardGatewayToken = input.guardGatewayToken == null
    ? null
    : String(input.guardGatewayToken);
  if (guardGatewayToken !== null && !/^[A-Za-z0-9_-]{43}$/.test(guardGatewayToken)) {
    throw new TypeError('guardGatewayToken must be a 256-bit base64url capability');
  }
  const configuredGuardGatewayPeerIp = input.guardGatewayPeerIp == null
    ? null
    : String(input.guardGatewayPeerIp);
  const guardGatewayPeerIp = normalizeGuardGatewayPeerIp(
    configuredGuardGatewayPeerIp,
  );
  if (
    configuredGuardGatewayPeerIp !== null
    && (
      guardGatewayPeerIp === null
      || configuredGuardGatewayPeerIp !== guardGatewayPeerIp
    )
  ) {
    throw new TypeError('guardGatewayPeerIp must be a canonical IP address');
  }
  if (Boolean(guardGatewayToken) !== Boolean(guardGatewayPeerIp)) {
    throw new TypeError(
      'guardGatewayToken and guardGatewayPeerIp must be configured together',
    );
  }
  const workload = workloadName(input.workload);
  const applicationLaunch = normalizeApplicationLaunch(input.applicationLaunch);
  const application = pair?.role === 'workload'
    ? { command: [...pair.policy.roles.workload.command], workingDirectory: pair.policy.roles.workload.workingDirectory }
    : resolveApplicationLaunch(applicationLaunch, input.imageConfig, workdir, workload);
  if (applicationLaunch && input.command) {
    throw new TypeError('applicationLaunch cannot be combined with a legacy command');
  }
  const agentMounts = validateAgentMounts(input.agentMounts, identity, workload, input.workdir);
  validateCodexAliases(agentMounts, [authStateDir, resolverConfigPath]);
  let command = application ? application.command : input.command
    ? normalizeStringArray(input.command, 'command')
    : defaultRunnerCommand(Boolean(input.startApp), input.appWorkdir || '/app');
  if (!pair && (input.startApp || command.includes('/app/scripts/nosh-services.mjs')
      || /^(?:1|true|yes|on)$/i.test(String(input.environment?.NOTTY_COLLAB_ENABLED || '')))) {
    const error = new Error('Guard service launches require paired service/workload admission; refusing an in-workload service fallback');
    error.code = 'GUARD_SERVICE_PAIR_REQUIRED';
    throw error;
  }
  if (!command.length && pair?.role !== 'workload') {
    throw new TypeError('command must not be empty');
  }
  if (pair?.role === 'workload') {
    if (stableStringify(command) !== stableStringify(pair.policy.roles.workload.command)
        || (application?.workingDirectory || workdir) !== pair.policy.roles.workload.workingDirectory) {
      throw new Error('workload command differs from the reviewed service-pair policy');
    }
    command = ['node', '/app/scripts/nosh-workload-broker.mjs', '--socket',
      '/run/notty-workload/broker.sock', '--', ...command];
  }

  const limits = {
    ...DEFAULT_RESOURCE_LIMITS,
    ...(input.resources || {}),
    ...(pair ? pair.policy.roles[pair.role].resources : {}),
  };
  const labels = {
    [`${GUARD_LABEL_PREFIX}.workload`]: workload,
    [`${GUARD_LABEL_PREFIX}.managed`]: 'true',
    [`${GUARD_LABEL_PREFIX}.component`]: 'runner',
    [`${GUARD_LABEL_PREFIX}.run-id`]: runId,
    [`${GUARD_LABEL_PREFIX}.agent-id`]: String(agentId),
    [`${GUARD_LABEL_PREFIX}.mode`]: input.mode,
    [`${GUARD_LABEL_PREFIX}.profile-revision`]: String(profileRevision),
  };
  const codexPolicy = agentMounts.find((mount) => mount.agent === 'codex')?.policy;
  if (codexPolicy) {
    Object.assign(labels, {
      'io.notty.codex.version': '3',
      'io.notty.codex.profile': codexPolicy.codex,
      'io.notty.codex.host-home': codexPolicy.home,
      'io.notty.codex.target-home': codexPolicy.target_home,
      'io.notty.codex.generation': codexPolicy.generation,
      'io.notty.codex.resources': ['skills', 'settings', 'plugins'].map((key) => codexPolicy.modes[key]).join(','),
    });
  }
  if (input.imageDigest) {
    labels[`${GUARD_LABEL_PREFIX}.image-digest`] = String(input.imageDigest);
  }
  if (pair) {
    labels['io.notty.pair.id'] = pair.pairId;
    labels['io.notty.pair.role'] = pair.role;
    labels['io.notty.pair.workspace'] = workdir;
    labels['io.notty.pair.policy'] = pairRuntimeBinding(pair).pairDigest;
  }
  const environment = {
    NOTTY_SECURITY_MODE: input.mode,
    NOSH_WORKLOAD: workload,
    NOSH_GUARD_RUN_ID: runId,
    NOSH_GUARD_AGENT_ID: agentId,
    ...(input.mode === 'egress-enforce'
      ? { NOSH_GUARD_ENFORCEMENT_SCOPE: 'egress-only' }
      : {}),
    NOTTY_WORKDIR: workdir,
    NOTTY_APP_WORKDIR: input.appWorkdir || '/app',
    ...(input.environment || {}),
    ...(agentMounts.some((mount) => mount.agent === 'codex')
      ? { CODEX_HOME: `${RUNNER_RUNTIME_HOME}/.codex` } : {}),
    NOTTY_BASIC_AUTH_ENABLED: 'false',
    NOTTY_GUARD_MTLS: 'true',
    NOTTY_MCP_SPAWN_OTP_ENABLED: 'true',
    HOME: RUNNER_RUNTIME_HOME,
    XDG_CACHE_HOME: `${RUNNER_RUNTIME_HOME}/.cache`,
    XDG_CONFIG_HOME: `${RUNNER_RUNTIME_HOME}/.config`,
    XDG_DATA_HOME: `${RUNNER_RUNTIME_HOME}/.local/share`,
    XDG_RUNTIME_DIR: `${RUNNER_RUNTIME_HOME}/.runtime`,
    XDG_STATE_HOME: `${RUNNER_RUNTIME_HOME}/.local/state`,
    ...(input.gatewayPublicOrigin
      ? runnerPublicEnvironment(input.gatewayPublicOrigin)
      : {}),
  };
  // Protected pair variables and mounts come only from daemon-owned state,
  // never caller environment or a JSON-supplied runner role.
  if (pair) {
    for (const key of Object.keys(environment)) {
      if (/^(?:NOTTY_SERVICE_|NOTTY_COLLAB_CREDENTIAL_|NOTTY_WORKLOAD_BROKER_|NOSH_PAIR_)/.test(key)
          || ['NOTTY_ISOLATED_SERVICE', 'NOTTY_COLLAB_SOCKET', 'COLLAB_CREDENTIAL_FILE'].includes(key)) {
        delete environment[key];
      }
    }
    Object.assign(environment, {
      NOSH_PAIR_ID: pair.pairId,
      ...(serviceRole ? {
        NOTTY_ISOLATED_SERVICE: 'true', NOTTY_SERVICE_STATE_DIR: '/var/lib/notty',
        NOTTY_WORKLOAD_BROKER_SOCKET: '/run/notty-workload/broker.sock',
        NOTTY_COLLAB_SOCKET: '/run/notty-collab/mcp.sock',
      } : { NOSH_PAIR_READY_FILE: '/run/notty-client/ready.json',
        COLLAB_CREDENTIAL_FILE: '/run/notty-client/credential.json', NOTTY_COLLAB_ENABLED: 'false' }),
    });
  }

  const securityOpt = ['no-new-privileges:true'];
  if (input.seccompDocument) {
    securityOpt.push(`seccomp=${JSON.stringify(input.seccompDocument)}`);
  }
  if (input.apparmorProfileName) {
    securityOpt.push(`apparmor=${input.apparmorProfileName}`);
  }

  const tmpfs = {
    '/run': `rw,nosuid,nodev,noexec,size=${64 * 1024 * 1024}`,
    '/tmp': `rw,nosuid,nodev,noexec,size=${limits.tmpBytes}`,
    [RUNNER_RUNTIME_HOME]:
      `rw,nosuid,nodev,noexec,size=${limits.tmpBytes},mode=0700,` +
      `uid=${identity.uid},gid=${identity.gid}`,
  };
  const networkMode = input.network || 'nosh-guard-internal';
  const networkDisabled = networkMode === 'none';

  const spec = {
    Image: input.image,
    Hostname: name,
    WorkingDir: serviceRole ? '/app' : application?.workingDirectory || workdir,
    ...(application ? { OpenStdin: workload === 'dev', StdinOnce: false, Tty: workload === 'dev' } : {}),
    User: `${identity.uid}:${identity.gid}`,
    Env: [
      ...normalizeEnvironment(environment),
      ...(authStateDir
        ? [`NOTTY_AUTH_STATE_DIR=${RUNNER_AUTH_STATE_DIR}`]
        : []),
      ...(guardGatewayPeerIp && pair?.role !== 'workload'
        ? [`${GUARD_GATEWAY_PEER_IP_ENV}=${guardGatewayPeerIp}`]
        : []),
    ].sort(),
    Entrypoint: ['/bin/sh', '-c'],
    Cmd: [buildGateCommand(command)],
    Labels: labels,
    Healthcheck: {
      Test: ['CMD-SHELL', 'test -e /run/nosh-guard/release'],
      Interval: 10_000_000_000,
      Timeout: 2_000_000_000,
      Retries: 3,
      StartPeriod: 30_000_000_000,
    },
    HostConfig: {
      AutoRemove: false,
      Binds: [
        ...(workload === 'run' || serviceRole ? [] : [`${workdir}:${workdir}:rw`]),
        ...flattenedAgentMounts(agentMounts).map((mount) => `${mount.source}:${mount.target}:${mount.mode}`),
        ...(authStateDir ? [`${authStateDir}:${RUNNER_AUTH_STATE_DIR}:rw`] : []),
        ...(pair ? [
          `${pair.paths.broker}:/run/notty-workload:${serviceRole ? 'ro' : 'rw'}`,
          `${pair.paths.collab}:/run/notty-collab:${serviceRole ? 'rw' : 'ro'}`,
          `${pair.paths.client}:/run/notty-client:${serviceRole ? 'rw' : 'ro'}`,
          ...(serviceRole ? [`${pair.paths.state}:/var/lib/notty:rw`] : []),
        ] : []),
        ...(resolverConfigPath
          ? [`${resolverConfigPath}:/etc/resolv.conf:ro`]
          : []),
      ],
      CapDrop: ['ALL'],
      ...(input.cgroupParent ? { CgroupParent: input.cgroupParent } : {}),
      CgroupnsMode: 'private',
      CpuShares: 512,
      Devices: [],
      Dns: resolverConfigPath
        ? []
        : input.managedDns
          ? [input.managedDns]
          : [],
      Init: true,
      Memory: limits.memoryBytes,
      MemorySwap: limits.memoryBytes,
      NanoCpus: limits.nanoCpus,
      NetworkMode: networkMode,
      PidsLimit: limits.pids,
      PortBindings: {},
      Privileged: false,
      PublishAllPorts: false,
      ReadonlyRootfs: true,
      SecurityOpt: securityOpt,
      Tmpfs: tmpfs,
      Ulimits: [
        // RLIMIT_NPROC is cumulative for the real host UID, not scoped to
        // this container. HostConfig.PidsLimit supplies the cgroup-scoped
        // task limit without blocking a shared-UID runner before exec.
        { Name: 'nofile', Soft: 8192, Hard: 8192 },
      ],
    },
    NetworkingConfig: {
      EndpointsConfig: networkDisabled
        ? {}
        : {
          [networkMode]: input.runnerIp
            ? {
                IPAMConfig: {
                  IPv4Address: input.runnerIp,
                  ...(input.runnerIpv6
                    ? { IPv6Address: input.runnerIpv6 }
                    : {}),
                },
              }
            : {},
        },
    },
  };

  return {
    runId,
    name,
    workdir,
    mode: input.mode,
    agentId,
    profileRevision,
    command,
    spec,
  };
}

export function summarizeRunnerSpec(runner) {
  assertObject(runner, 'runner');
  return {
    runId: runner.runId,
    name: runner.name,
    mode: runner.mode,
    image: runner.spec.Image,
    user: runner.spec.User,
    workdir: runner.workdir,
    network: runner.spec.HostConfig.NetworkMode,
    readOnlyRoot: runner.spec.HostConfig.ReadonlyRootfs,
    capabilitiesDropped: runner.spec.HostConfig.CapDrop,
    securityOptions: runner.spec.HostConfig.SecurityOpt.map((entry) =>
      entry.startsWith('seccomp=') ? 'seccomp=<embedded-profile>' : entry,
    ),
    mounts: runner.spec.HostConfig.Binds,
    devices: runner.spec.HostConfig.Devices,
    publishedPorts: runner.spec.HostConfig.PortBindings,
    labels: runner.spec.Labels,
  };
}
