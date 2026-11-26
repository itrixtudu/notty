#!/usr/bin/env node
import { workloadName, resolveAgentHomes, validateAgentMounts, sameAgentMounts, resourceModes, reviewAgentHomes } from '../workload.js';
import { readAgentBaselines, composeAgentBaselines } from '../agent-baselines.js';
import { readNetworkInput, composeNetworkInput } from '../network-inputs.js';

import crypto from 'node:crypto';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs/promises';
import { constants as fsConstants } from 'node:fs';
import { constants as osConstants } from 'node:os';
import net from 'node:net';
import path from 'node:path';
import process from 'node:process';
import { createInterface } from 'node:readline/promises';
import { fileURLToPath } from 'node:url';

import {
  approveArtifactSet,
  assertTrustedCandidateDirectory,
  verifyArtifactSet,
} from '../approval.js';
import { GuardClient } from '../client.js';
import { executeBuildProfile } from '../build-orchestrator.js';
import { managedHttpViewerOptions } from '../http-capture-manager.js';
import { registerHttpCapture, readHttpCapture, authorizeRuntimeCapture } from '../http-capture-index.js';
import { BuildProfileStore } from '../build-profile-store.js';
import {
  createPortableBuildReport,
  renderBuildProfileReport,
} from '../build-profile-report.js';
import {
  DEFAULT_DOCKER_SOCKET,
  DEFAULT_GUARD_PROFILE_DIR,
  DEFAULT_GUARD_SOCKET,
  RUN_ACTIONS,
  SECURITY_MODES,
} from '../constants.js';
import { listenGuardGateway } from '../gateway.js';
import { GrantStore } from '../grants.js';
import { EbpfActivationStore } from '../ebpf-activation-store.js';
import {
  ExecutableBaselineStore,
  executableBaselineDigest,
  validateExecutableBaseline,
} from '../executable-baseline.js';
import {
  DEFAULT_EBPF_EGRESS_RESOLVERS,
  EBPF_EGRESS_BACKEND_ABI,
  normalizeEbpfResolvers,
  readInstalledEbpfBackendHealth,
  validateEbpfTargetContextDocument,
} from '../enforcement-backend.js';
import {
  approveEgressCandidateBundle,
  canonicalWorkspace,
  createEgressCandidateBundle,
  NetProfileRegistry,
  verifyEgressApprovalBundle,
  verifyEgressCandidateBundle,
  workspaceKey,
} from '../net-profile-store.js';
import {
  readCurrentUserMirror,
  reviewCandidateDirectory,
  resolveInvokingUser,
  writeInvokingUserMirror,
} from '../net-profile-mirror.js';
import { PrincipalStore } from '../principals.js';
import { normalizeGatewayPublicOrigin } from '../proxy-contract.js';
import { buildRunnerSpec, summarizeRunnerSpec, normalizeApplicationLaunch } from '../runner-spec.js';
import { listenGuardServer } from '../server.js';
import { commandReview } from '../../guard/review/cli.js';
import { commandPolicy } from '../../guard/review/policy-cli.js';
import { commandGateway } from '../../guard/review/gateway-cli.js';
import { commandDeployment } from '../../guard/review/deployment-cli.js';
import { readTrustedJson } from '../../guard/review/io.js';
import { jcsCanonicalize, sha256Digest } from '../../guard/review/jcs.js';
import {
  ed25519KeyId,
  verifyDsseEnvelope,
} from '../../guard/review/signing.js';
import { stableStringify } from '../../guard/stable.js';
import { assertRoleBinding, servicePairDigest } from '../../guard/service-pair.js';
import {
  AUDIT_CHECKPOINT_PAYLOAD_TYPE,
  AUDIT_EXPORT_MANIFEST_KIND,
  AUDIT_SEGMENT_SEAL_PAYLOAD_TYPE,
  auditCheckpointStatement,
  auditSegmentSealStatement,
  canonicalJsonLine,
  verifyAuditRecord,
} from '../../audit/record.js';
import {
  AUDIT_PAYLOAD_CHUNK_PROTOCOL,
  verifyAuditPayloadChunks,
} from '../../audit/payload-chunks.js';

const DOCTOR_SCRIPT = fileURLToPath(
  new URL('../../../scripts/nosh-guard-doctor.sh', import.meta.url),
);
const PRIVILEGED_BUILD_SOCKET = '/run/nosh-guardd.sock';
const PRIVILEGED_BUILD_STATE_DIR = '/var/lib/nosh-guard';
const MAX_BUILD_EVIDENCE_EXPORT_BYTES = 128 * 1024 * 1024;

const HELP = `Usage: nosh-guard <command> [options]

Commands:
  daemon                     Run the root-owned Unix-socket supervisor
  doctor                     Check Docker, kernel, Tetragon, IG, AppArmor, and nftables
  run                        Start or manage a guarded runner
  runs                       List guarded runners
  workspace reserve|flush|status|release
                             Reset selected workspace policy pointers under a maintenance reservation
  audit status|sessions|view|follow|verify|export
                             Inspect and export the append-only audit ledger
  auth reset                 Reset one workspace's Guard OAuth and spawn-OTP state
  profile compile            Compile evidence into independent candidate artifacts
  profile approve            Approve and hash an artifact set
  profile verify             Verify an approved artifact set
  net learn|audit|approve|enforce|status
                             Learn and audit per-workspace outbound behavior;
                             enforce uses only an active signed guard-ebpf deployment
  build profile|status       Profile a Docker build with BuildKit and eBPF
  build net learn|status     Learn a clean build's outbound network behavior
  capture list|status|open|stop|reconcile
                             Manage inspection sessions, view archives and compare signed audit events
  review bundle|inspect|serve|keygen|approve|sbom
                             Build and inspect the semantic policy-review graph
  policy project             Compile accepted graph decisions for one target
  deployment grant           Issue a short-lived eBPF activation grant
  ebpf status|activate       Inspect or atomically activate signed eBPF policy
  executables status|activate
                             Inspect or activate an advisory executable baseline
  gateway grant              Issue a legacy external-gateway grant
  principal add|list|revoke  Bind a short-lived mTLS identity to one runner
  grant create|list|revoke   Manage audited dependency-fetch egress grants

Run options:
  --mode learn|audit|enforce|egress-learn|egress-audit|egress-enforce
  --action start|attach|stop|rm|recreate
  --image IMAGE
  --name NAME
  --workdir PATH
  --agent-id ID
  --profile ROLE[,ROLE...]
  --profile-dir PATH          Candidate/approved security artifact directory
  --service-profile-dir PATH  Independently compiled service candidate for paired audit
  --resolver IP               Scoped egress resolver; repeatable
  --network INTERNAL_NETWORK
  --socket PATH               Root-owned guard management socket
  --collab | --no-collab
  --workload dev|run        Runtime workload (default: dev)
  --agents auto|none|NAMES  Dev agent homes (default: all existing homes)
  --codex-home PATH         Custom host Codex home
  --agent-skills ro|rw      External agent skills access (default ro)
  --agent-settings rw       Codex settings are shared read/write
  --agent-plugins rw        Codex plugins are shared read/write
  --start-app | --no-start-app
  --persist                   Keep an interactive start after its shell exits
  --dry-run

Principal add options:
  --id ID
  --fingerprint SHA256
  --run RUN_ID | --agent-id AGENT_ID
  --prefix PATH               Narrow the runner route set; repeat as needed
  --ttl-seconds NUMBER

Profile compile options:
  --evidence PATH             Completed evidence-manifest.json or direct fixture;
                              repeat for distinct completed runs
  --output PATH               New candidate artifact directory
  --tetragon-rules PATH       Reviewed JSON hook fragments for Tetragon
  --reviewed-tetragon-enforcement
                              Confirm the supplied blocking actions were reviewed

Environment:
  NOSH_GUARD_SOCKET           Unix socket (default: ${DEFAULT_GUARD_SOCKET})
  NOSH_GUARD_STATE_DIR        Host-owned state directory
  NOSH_GUARD_CONFIG_DIR       Host-owned configuration directory
  NOSH_GUARD_ADAPTER_CONFIG   Sensor/enforcement adapter configuration
  NOSH_GUARD_BUILD_ADAPTER_CONFIG
                              Build-profile sensor configuration
  NOSH_GUARD_PRIVILEGED_BIN   Root-owned helper used only for build sessions
  NOSH_GUARD_GATEWAY_PUBLIC_ORIGIN
                              Exact external HTTPS origin for guarded UI/API
`;

const AUTH_HELP = `Usage: nosh-guard auth reset [options]

Options:
  --workdir PATH             Workspace whose Guard auth state is reset
  --socket PATH              Root-owned guard management socket
  --dry-run                  Validate and print the request without changing state
  -h, --help                 Show this help

The live reset requires root and is performed transactionally by nosh-guardd.
`;

const AUDIT_HELP = `Usage: nosh-guard audit <command> [options]

Commands:
  status                     Show ledger health and the durable head
  sessions                   List sessions recorded for the selected run
  view                       Print matching canonical events as JSON Lines
  follow                     Follow matching events as JSON Lines
  verify                     Verify the hash chain, checkpoints, and seals
  export                     Write a new verified JSON Lines export directory

Selectors:
  --run RUN_ID               Guard run (default: newest run for --workdir)
  --workdir PATH             Canonical workspace (default: current directory)
  --socket PATH              Root-owned guard management socket

View/follow filters:
  --after SEQUENCE           Return records after this decimal sequence
  --limit NUMBER             Page size from 1 to 1000 (default: 100)
  --session SESSION_ID       Match one session
  --source SOURCE            Match one producer source
  --event-type TYPE          Match one event type
  --interval MILLISECONDS    Follow poll interval from 100 to 60000 (default: 1000)

Verify/export options:
  --full                     Request full verification
  --output DIRECTORY         New export directory; never overwritten
  --json                     Emit machine-readable status/session/verify output
  -h, --help                 Show this help

Live audit access uses the root-only Guard management socket and requires root.
`;

const EBPF_HELP = `Usage: nosh-guard ebpf <command> [options]

Commands:
  status                     Show installed backend and activation state
  activate                   Import a reviewed policy using its one-time grant

Status options:
  --json                     Emit machine-readable JSON

Selectors (both commands):
  --workload dev|run         Workload (default: dev)
  --role service|workload    Select the separately signed service-pair role slot
  --workdir DIR             Workspace (required)

Activate options:
  --learn-revision ID       Bind the exact learned launch description
  --bundle DIR               Private DecisionSet projection, approval, and grant
  --target-context FILE      User-owned Guard eBPF target context from profiling

Both commands require root. Activation reads the bundle and target context as
the invoking sudo user, verifies the installed loader object digest, consumes
the signed one-time deployment grant, and advances root-owned state atomically.
`;

const EXECUTABLES_HELP = `Usage: nosh-guard executables <command> [options]

Commands:
  status                     Inspect the active executable baseline
  activate                   Activate a reviewed executable baseline

Selectors (both commands):
  --workdir DIR              Canonical workspace (required)
  --image-digest SHA256      Exact sha256: image digest (required)
  --state-dir DIR            Root-owned Guard state directory

Status options:
  --json                     Include reviewed executable references as JSON

Activate options:
  --baseline FILE            User-owned reviewed baseline JSON (required)
  --baseline-digest SHA256   Exact SHA-256 of FILE (required)

Both commands require root. Activation reads the baseline as the invoking sudo
user, verifies its exact digest, and binds it to the selected workspace and
image. Baselines classify observations as expected or unknown; they do not
authorize or block execution. Unknown executable references remain allowed and are reported.
`;

const BUILD_HELP = `Usage: nosh-guard build <command> [options]

Commands:
  profile [CONTEXT] [-- BUILDX_ARGS...]
                            Capture BuildKit timing plus cgroup-scoped eBPF
                            process, syscall, DNS, and L3/L4 evidence
  status [CONTEXT]          Show build profile state for a project
  net learn [CONTEXT] [-- BUILDX_ARGS...]
                            Learn outbound behavior from a fresh, no-cache build
  net status [CONTEXT]      Show build-network candidate state

Profile and net-learn selectors:
  --file PATH               Dockerfile path (default: CONTEXT/Dockerfile)
  --variant NAME            Select CONTEXT/Dockerfile.NAME
  --tag IMAGE               Output tag; repeatable
  --target STAGE            Dockerfile target
  --platform PLATFORM       Exactly one platform (default: local architecture)
  --build-arg NAME[=VALUE]  Build argument; repeatable and redacted in reports
  --push                    Push the result instead of loading it locally
  --output SPEC             Buildx exporter; repeatable
  --no-load                 Do not inject the default local image load
  --json                    With net learn: print the redacted portable result
  --private-json            Print the full private result; may expose host and
                            observed build details in logs
  --http-capture MODE       none (default), mitmproxy, or burp; private debugging flows
  --dry-run                 Resolve and validate without Docker or elevation

Profile-only options:
  --cache-mode compare|cold|warm
                            Default compare runs a cold pass then a warm pass
  --depth balanced|policy|deep
                            Policy adds required file-open evidence; deep requires separate sensors

Status options:
  --run ID                  Show one run instead of the project history
  --json                    Emit JSON

Build profiles and runtime Guard profiles are independent. Build output
digests are informational only; v1 creates reviewable candidates but does not
approve or enforce them.
`;

const NET_HELP = `Usage: nosh-guard net <command> [options]

Commands:
  learn      Open a network-learning shell, or observe headlessly for a duration,
             then finalize evidence and remember it
  audit      Run the current candidate in non-blocking would-deny mode
  approve    Record a legacy local review acknowledgement (non-activating)
  enforce    Run the active signed guard-ebpf deployment with default-deny egress
  status     Show the current workspace network policy state

Common options:
  --workdir PATH            Workspace to identify (default: cwd)
  --dry-run                 Print the resolved operation without changing state

Learn, audit, and enforce launch options:
  --application-launch JSON Image CMD/ENTRYPOINT launch with {command,workingDirectory}
  --services LIST           Isolated collab and/or notty-mcp services
  --service-image IMAGE     Existing trusted service image (default: nosh-service:latest)
  --service-pair FILE       Explicit reviewed pair policy and per-role artifact selections
  --expected-net-input-digest SHA256  Require the reviewed library composition
  --image IMAGE             Runner image (learn default: nosh)
  --name NAME               Runner name (learn default: workspace plus path hash)
  --agent-id ID             Guard agent identity
  --profile ROLE[,ROLE...]  Guard role metadata to replay with the launch
  --resolver IP             Explicit runtime resolver; repeatable and saved
  --config PATH             Explicit Notty configuration inside the workspace
  --collab | --no-collab
  --workload dev|run        Runtime workload (default: dev)
  --agents auto|none|NAMES  Dev agent homes (default: all existing homes)
  --codex-home PATH         Custom host Codex home
  --agent-skills ro|rw      External agent skills access (default ro)
  --agent-settings rw       Codex settings are shared read/write
  --agent-plugins rw        Codex plugins are shared read/write
  --start-app | --no-start-app
  --socket PATH             Root-owned guard management socket

Learn-only options:
  --net-input FILE@sha256:DIGEST  Pinned reusable network review inputs
  --http-capture MODE       none (default), mitmproxy, or burp; diagnostic-only capture
  --duration SECONDS        Observe headlessly for 1..86400 seconds with
                            periodic runner and adapter health validation
  --json                    With --duration, print exact learned revision,
                            artifact paths, hashes, mirror, evidence, and timing

Timed learn treats the first SIGINT/SIGTERM as an orderly cleanup request.
Repeat the signal only to force an emergency exit from a wedged cleanup RPC.

Approve options:
  --reviewer ID             Reviewer identity (required with non-interactive --yes)
  --revision REVISION       Require this exact current candidate revision
  --yes                     Approve without the interactive confirmation

Learn accepts repeatable --agent-baseline FILE@sha256:DIGEST as review inputs.

Enforce options:
  --revision REVISION       Require this exact learned launch-settings revision;
                            policy authority requires prior 'nosh-guard ebpf activate'
  --expected-deployment DIGEST
                            Require the selected signed deployment through admission

Status options:
  --json                    Print the receipt as JSON
  --repair                  Rebuild the invoking user's non-authoritative mirror
`;

const BOOLEAN_FLAGS = new Set([
  'review-output',
  'all',
  'all-workspaces',
  'allow-incomplete',
  'collab',
  'dry-run',
  'full',
  'help',
  'json',
  'no-collab',
  'no-load',
  'no-start-app',
  'noauth',
  'persist',
  'private-json',
  'push',
  'repair',
  'replace',
  'reviewed-tetragon-enforcement',
  'start-app',
  'yes',
]);
const REPEAT_FLAGS = new Set([
  'channel',
  'agent-baseline',
  'build-arg',
  'evidence',
  'output',
  'prefix',
  'profile',
  'publish',
  'resolver',
  'tag',
]);
const RUN_FLAGS = new Set([
  'workload', 'agents', 'codex-home', 'agent-skills', 'agent-settings', 'agent-plugins', 'tool-mode',
  'action',
  'agent-id',
  'allow-incomplete',
  'collab',
  'config',
  'dry-run',
  'help',
  'image',
  'mode',
  'name',
  'network',
  'no-collab',
  'no-start-app',
  'persist',
  'profile',
  'profile-dir',
  'service-profile-dir',
  'profile-revision',
  'service-pair',
  'services', 'service-image',
  'publish',
  'resolver',
  'socket',
  'start-app',
  'workdir',
]);
const DAEMON_FLAGS = new Set([
  'adapter-config',
  'allow-incomplete',
  'build-adapter-config',
  'gateway-ca',
  'gateway-cert',
  'gateway-host',
  'gateway-key',
  'gateway-port',
  'gateway-public-origin',
  'help',
  'socket',
  'state-dir',
]);

const BUILD_PROFILE_FLAGS = new Set([
  'http-capture',
  'build-arg',
  'cache-mode',
  'depth',
  'dry-run',
  'file',
  'help',
  'no-load',
  'output',
  'platform',
  'private-json',
  'push',
  'tag',
  'target',
  'variant',
]);
const BUILD_NET_LEARN_FLAGS = new Set(
  [
    ...[...BUILD_PROFILE_FLAGS].filter((name) => !['cache-mode', 'depth'].includes(name)),
    'http-capture',
    'json',
  ],
);
const BUILD_STATUS_FLAGS = new Set(['dry-run', 'help', 'json', 'run']);
const BUILD_SESSION_FLAGS = new Set();
const AUTH_RESET_FLAGS = new Set(['dry-run', 'help', 'socket', 'workdir']);
const AUDIT_COMMON_FLAGS = ['help', 'run', 'socket', 'workdir'];
const AUDIT_FILTER_FLAGS = [
  ...AUDIT_COMMON_FLAGS,
  'after',
  'event-type',
  'limit',
  'session',
  'source',
];
const AUDIT_FLAGS = Object.freeze({
  status: new Set([...AUDIT_COMMON_FLAGS, 'json']),
  sessions: new Set([...AUDIT_COMMON_FLAGS, 'json']),
  view: new Set(AUDIT_FILTER_FLAGS),
  follow: new Set([...AUDIT_FILTER_FLAGS, 'interval']),
  verify: new Set([...AUDIT_COMMON_FLAGS, 'full', 'json']),
  export: new Set([...AUDIT_COMMON_FLAGS, 'full', 'output']),
});

const NET_LAUNCH_FLAGS = [
  'service-pair',
  'services', 'service-image',
  'application-launch',
  'expected-net-input-digest',
  'workload', 'agents', 'codex-home', 'agent-skills', 'agent-settings', 'agent-plugins', 'tool-mode',
  'agent-id',
  'collab',
  'config',
  'dry-run',
  'help',
  'image',
  'name',
  'no-collab',
  'no-start-app',
  'profile',
  'resolver',
  'socket',
  'start-app',
  'state-dir',
  'workdir',
];

const NET_FLAGS = Object.freeze({
  learn: new Set([...NET_LAUNCH_FLAGS, 'http-capture', 'net-input', 'agent-baseline', 'duration', 'json', 'review-output']),
  audit: new Set(NET_LAUNCH_FLAGS),
  enforce: new Set([...NET_LAUNCH_FLAGS, 'revision', 'expected-deployment']),
  approve: new Set([
    'role',
    'workload',
    'dry-run',
    'help',
    'reviewer',
    'revision',
    'state-dir',
    'workdir',
    'yes',
  ]),
  status: new Set([
    'role',
    'workload',
    'dry-run',
    'help',
    'json',
    'repair',
    'state-dir',
    'workdir',
  ]),
});

function flagName(value) {
  return value.slice(2).replace(/[A-Z]/g, (letter) => `-${letter.toLowerCase()}`);
}

function parseFlags(argv) {
  const options = {};
  const positionals = [];
  for (let index = 0; index < argv.length; index += 1) {
    const argument = argv[index];
    if (argument === '--') {
      positionals.push(...argv.slice(index + 1));
      break;
    }
    if (!argument.startsWith('--')) {
      positionals.push(argument);
      continue;
    }
    const separator = argument.indexOf('=');
    const name = flagName(separator === -1 ? argument : argument.slice(0, separator));
    if (BOOLEAN_FLAGS.has(name)) {
      if (separator !== -1) {
        throw new TypeError(`--${name} does not take a value`);
      }
      options[name] = true;
      continue;
    }
    let value;
    if (separator !== -1) {
      value = argument.slice(separator + 1);
    } else {
      value = argv[index + 1];
      if (value == null || value.startsWith('--')) {
        throw new TypeError(`--${name} requires a value`);
      }
      index += 1;
    }
    if (REPEAT_FLAGS.has(name)) {
      options[name] ||= [];
      options[name].push(value);
    } else {
      if (['http-capture', 'application-launch', 'net-input', 'expected-net-input-digest'].includes(name)
        && Object.hasOwn(options, name)) {
        throw new TypeError(`--${name} may be supplied only once`);
      }
      options[name] = value;
    }
  }
  return { options, positionals };
}

function requireOption(options, name) {
  const value = options[name];
  if (typeof value !== 'string' || !value) {
    throw new TypeError(`--${name} is required`);
  }
  return value;
}

function requireSingleOption(options, name) {
  const value = options[name];
  if (!Array.isArray(value)) {
    return requireOption(options, name);
  }
  if (value.length !== 1) {
    throw new TypeError(`--${name} must be specified exactly once`);
  }
  return requireOption({ [name]: value[0] }, name);
}

function assertKnownOptions(options, allowed, command) {
  const unknown = Object.keys(options).filter((name) => !allowed.has(name));
  if (unknown.length) {
    throw new TypeError(
      `${command} does not support ${unknown.map((name) => `--${name}`).join(', ')}`,
    );
  }
}

function printJson(value) {
  process.stdout.write(`${JSON.stringify(value, null, 2)}\n`);
}

function profileRoles(options) {
  return (options.profile || [])
    .flatMap((value) => value.split(','))
    .map((value) => value.trim())
    .filter(Boolean);
}

async function ensureConfigVisible(configPath, workdir) {
  if (!configPath) {
    return null;
  }
  const resolved = await fs.realpath(configPath);
  const relative = path.relative(workdir, resolved);
  if (relative.startsWith('..') || path.isAbsolute(relative)) {
    throw new Error(
      'secure runner config must be inside the mounted workdir; copy it into .notty/',
    );
  }
  return resolved;
}

async function runRequest(options) {
  if (options['allow-incomplete']) {
    throw new TypeError('--allow-incomplete is disabled for guarded runners');
  }
  if (options['tool-mode'] && !['read-only', 'implementation'].includes(options['tool-mode'])) throw new Error('Invalid --tool-mode');
  const action = options.action || 'start';
  if (!RUN_ACTIONS.includes(action)) {
    throw new TypeError(`--action must be one of: ${RUN_ACTIONS.join(', ')}`);
  }
  const name = requireOption(options, 'name');
  const requestedPublishes = options.publish || [];
  if (requestedPublishes.length) {
    throw new TypeError(
      'guarded runners cannot publish Docker ports; use the authenticated mTLS gateway',
    );
  }
  const requestedNetwork =
    options.network || process.env.NOSH_GUARD_NETWORK || null;
  if (requestedNetwork) {
    throw new TypeError(
      'guarded runners cannot select a Docker network; the guard creates one isolated network per run',
    );
  }

  if (!['start', 'recreate'].includes(action)) {
    return { action, name, ...(options['tool-mode'] ? { toolMode: options['tool-mode'] } : {}) };
  }

  const mode = requireOption(options, 'mode');
  if (!SECURITY_MODES.includes(mode)) {
    throw new TypeError(`--mode must be one of: ${SECURITY_MODES.join(', ')}`);
  }
  const workdir = path.resolve(requireOption(options, 'workdir'));
  const image = requireOption(options, 'image');

  const workload = workloadName(options.workload);
  if (workload !== 'dev' && options.agents && options.agents !== 'none') {
    throw new Error('--agents requires --workload dev');
  }
  if (workload !== 'dev' && options.collab) {
    throw new Error('Collab requires the dev workload');
  }
  const user = resolveInvokingUser();
  if (options.agentHomes && !options['dry-run']) reviewAgentHomes(options.agentHomes, user);
  const homes = options.agentHomes || resolveAgentHomes({ workload,
    agents: options.agents || 'auto', user,
    codexHome: options['codex-home'] || process.env.CODEX_HOME,
    workspace: workdir, modes: resourceModes(options), prepare: !options['dry-run'], interactiveReview: true });
  validateAgentMounts(homes.mounts, { uid: user.uid }, workload, workdir,
    { allowUnprepared: Boolean(options['dry-run']) });
  options.agentHomes = homes;
  const configPath = await ensureConfigVisible(options.config, workdir);
  const collab = options.collab ? true : options['no-collab'] ? false : false;
  const startApp = options['start-app']
    ? true
    : options['no-start-app']
      ? false
      : workload === 'run';
  const selectedServices = options.services ? String(options.services).split(',')
    : [...(collab ? ['collab'] : []), ...(startApp && !options['application-launch'] ? ['notty-mcp'] : [])];
  if (selectedServices.length && (new Set(selectedServices).size !== selectedServices.length
      || selectedServices.some(name => !['collab', 'notty-mcp'].includes(name)))) {
    throw new TypeError('--services must select collab and/or notty-mcp exactly once');
  }
  const roles = profileRoles(options);
  const resolverInput = options.resolver == null
    ? null
    : Array.isArray(options.resolver)
      ? options.resolver
      : [options.resolver];
  if (resolverInput?.some((value) => !net.isIP(String(value)))) {
    throw new TypeError('--resolver accepts only IPv4 or IPv6 addresses');
  }
  const resolvers = resolverInput
    ? normalizeEbpfResolvers(resolverInput)
    : null;
  const requestedProfileDir =
    options['profile-dir'] || (
      String(mode).startsWith('egress-')
        ? null
        : process.env.NOSH_GUARD_PROFILE_DIR || null
    );
  const environment = {
    ...(process.env.TERM ? { TERM: process.env.TERM } : {}),
    NOTTY_COLLAB_ENABLED: String(collab),
    NOTTY_COLLAB_UNSANDBOXED: 'false',
    NOTTY_NOSH_PROFILES: roles.join(','),
  };
  // The runner lives on an internal network and is reachable only through the
  // mTLS guard gateway. Inner OAuth and Basic are disabled, while terminal
  // creation remains fail-closed until an mTLS-authenticated operator mints an
  // OTP through the gateway.
  environment.NOTTY_BASIC_AUTH_ENABLED = 'false';
  environment.NOTTY_GUARD_MTLS = 'true';
  environment.NOTTY_MCP_SPAWN_OTP_ENABLED = 'true';
  if (configPath) {
    environment.NOTTY_CONFIG = configPath;
  }

  const servicePair = options.servicePairPolicy ? { policy: options.servicePairPolicy }
    : options['service-pair'] ? JSON.parse(await fs.readFile(path.resolve(options['service-pair']), 'utf8'))
      : selectedServices.length ? { selection: { image: options['service-image'] || 'nosh-service:latest',
        services: selectedServices } } : null;
  if (options['service-profile-dir']) {
    if (!servicePair || !requestedProfileDir || !['audit', 'egress-audit'].includes(mode)) {
      throw new TypeError('--service-profile-dir requires paired audit and a workload --profile-dir');
    }
    if (servicePair.profiles) throw new TypeError('profile directories must be supplied through flags or the pair document, not both');
    servicePair.profiles = { workload: path.resolve(requestedProfileDir),
      service: path.resolve(options['service-profile-dir']) };
  }

  return {
    action,
    mode,
    image,
    name,
    workdir,
    workload,
    applicationLaunch: applicationLaunchOption(options),
    ...(servicePair ? { servicePair } : {}),
    ...(options['http-capture'] == null ? {} : { httpCapture: options['http-capture'] }),
    expectedNetworkInputDigest: options['expected-net-input-digest'] || null,
    ...(options['tool-mode'] ? { toolMode: options['tool-mode'] } : {}),
    agentMounts: homes.mounts,
    agentId: options['agent-id'] || name,
    roles,
    ...(resolvers ? { resolvers } : {}),
    profileDir: requestedProfileDir ? path.resolve(requestedProfileDir) : null,
    profileRevision: options['profile-revision'] || null,
    startApp,
    persist: Boolean(options.persist),
    allowIncomplete: Boolean(options['allow-incomplete']),
    environment,
  };
}

function applicationLaunchOption(options) {
  if (options['application-launch'] == null) return null;
  if (typeof options['application-launch'] !== 'string'
    || options['application-launch'].length > 1024 * 1024) {
    throw new TypeError('--application-launch requires bounded JSON');
  }
  return normalizeApplicationLaunch(JSON.parse(options['application-launch']));
}

export function assertRootManagement(geteuid = process.geteuid) {
  if (typeof geteuid === 'function' && geteuid() !== 0) {
    const error = new Error(
      'guard lifecycle control requires explicit root authority for the '
        + 'root-only management socket; re-run nosh or nosh-guard with sudo '
        + '(credentials are not forwarded)',
    );
    error.code = 'GUARD_ROOT_REQUIRED';
    throw error;
  }
}

export function guardClientForOptions(options = {}) {
  return new GuardClient({
    socketPath: options.socket || process.env.NOSH_GUARD_SOCKET,
  });
}

function interactiveTerminal(streams = process) {
  return Boolean(streams.stdin?.isTTY && streams.stdout?.isTTY);
}

function netLearnDuration(options = {}) {
  if (options.duration == null) {
    return null;
  }
  if (
    typeof options.duration !== 'string'
    || !/^[1-9][0-9]*$/.test(options.duration)
  ) {
    throw new TypeError('--duration must be an integer from 1 to 86400');
  }
  const durationSeconds = Number(options.duration);
  if (!Number.isSafeInteger(durationSeconds) || durationSeconds > 86_400) {
    throw new TypeError('--duration must be an integer from 1 to 86400');
  }
  return durationSeconds;
}

function createObservationSignalLifecycle(options = {}) {
  const signalSource = options.signalSource || process;
  const signalNow = options.signalNow || Date.now;
  const duplicateSignalWindowMs = 1_000;
  let signal = null;
  let status = null;
  let committed = false;
  let lateSignal = null;
  let lastSignal = null;
  let lastSignalAt = null;
  let resolveSignal;
  const promise = new Promise((resolve) => {
    resolveSignal = resolve;
  });
  const handlers = new Map();
  const forceExit = options.forceExitImpl || ((exitStatus) => {
    process.exit(exitStatus);
  });
  const removeSignalListener = (name, listener) => {
    if (typeof signalSource.off === 'function') {
      signalSource.off(name, listener);
    } else {
      signalSource.removeListener(name, listener);
    }
  };
  const dispose = () => {
    for (const [name, listener] of handlers) {
      removeSignalListener(name, listener);
    }
    handlers.clear();
  };
  for (const name of ['SIGINT', 'SIGTERM']) {
    const listener = () => {
      const receivedAt = Number(signalNow());
      if (
        name === lastSignal
        && Number.isFinite(receivedAt)
        && Number.isFinite(lastSignalAt)
        && receivedAt >= lastSignalAt
        && receivedAt - lastSignalAt <= duplicateSignalWindowMs
      ) {
        // A foreground terminal signal reaches both this process and the
        // supervising shell's process group. The shell relays it as well;
        // coalesce that immediate duplicate without weakening a later,
        // deliberate second-signal escape.
        return;
      }
      lastSignal = name;
      lastSignalAt = receivedAt;
      const signalNumber = osConstants.signals[name];
      const signalStatus = Number.isInteger(signalNumber)
        ? 128 + signalNumber
        : 1;
      if (committed) {
        if (lateSignal !== null) {
          dispose();
          forceExit(signalStatus, name);
          return;
        }
        lateSignal = name;
        return;
      }
      if (signal !== null) {
        dispose();
        forceExit(signalStatus, name);
        return;
      }
      signal = name;
      status = signalStatus;
      resolveSignal(status);
    };
    handlers.set(name, listener);
    signalSource.on(name, listener);
  }
  return {
    get signal() {
      return signal;
    },
    get status() {
      return status;
    },
    get lateSignal() {
      return lateSignal;
    },
    promise,
    beginCommit() {
      if (status !== null) {
        return false;
      }
      committed = true;
      return true;
    },
    dispose,
  };
}

function monotonicMilliseconds() {
  return Number(process.hrtime.bigint()) / 1_000_000;
}

async function waitForObservationTick(milliseconds, signalLifecycle, options) {
  const setTimeoutImpl = options.setTimeoutImpl || setTimeout;
  const clearTimeoutImpl = options.clearTimeoutImpl || clearTimeout;
  let timer = null;
  const elapsed = new Promise((resolve) => {
    timer = setTimeoutImpl(() => resolve('elapsed'), milliseconds);
  });
  try {
    return await Promise.race([
      elapsed,
      signalLifecycle.promise.then(() => 'signal'),
    ]);
  } finally {
    if (timer != null) {
      clearTimeoutImpl(timer);
    }
  }
}

export async function waitForObservationWindow(durationSeconds, options = {}) {
  if (
    !Number.isSafeInteger(durationSeconds)
    || durationSeconds < 1
    || durationSeconds > 86_400
  ) {
    throw new TypeError('observation duration must be an integer from 1 to 86400');
  }
  const pollIntervalMilliseconds = options.pollIntervalMilliseconds ?? 5_000;
  if (
    !Number.isSafeInteger(pollIntervalMilliseconds)
    || pollIntervalMilliseconds < 1
    || pollIntervalMilliseconds > 60_000
  ) {
    throw new TypeError('observation poll interval must be an integer from 1 to 60000');
  }
  const now = options.monotonicNow || monotonicMilliseconds;
  const ownSignalLifecycle = !options.signalLifecycle;
  const signalLifecycle = options.signalLifecycle
    || createObservationSignalLifecycle(options);
  const startedAt = now();
  const requestedMilliseconds = durationSeconds * 1000;
  try {
    for (;;) {
      const beforeWait = Math.max(0, now() - startedAt);
      if (signalLifecycle.status !== null) {
        return {
          status: signalLifecycle.status,
          signal: signalLifecycle.signal,
          requestedDurationSeconds: durationSeconds,
          observedDurationMilliseconds: Math.floor(beforeWait),
          observationComplete: false,
        };
      }
      const remaining = requestedMilliseconds - beforeWait;
      if (remaining <= 0) {
        return {
          status: 0,
          signal: null,
          requestedDurationSeconds: durationSeconds,
          observedDurationMilliseconds: Math.floor(beforeWait),
          observationComplete: true,
        };
      }
      const outcome = await waitForObservationTick(
        Math.min(remaining, pollIntervalMilliseconds),
        signalLifecycle,
        options,
      );
      if (outcome === 'signal') {
        const observed = Math.max(0, now() - startedAt);
        return {
          status: signalLifecycle.status,
          signal: signalLifecycle.signal,
          requestedDurationSeconds: durationSeconds,
          observedDurationMilliseconds: Math.floor(observed),
          observationComplete: false,
        };
      }
      if (typeof options.revalidate === 'function') {
        // This is deliberately serialized. A signal is latched while the RPC
        // is in flight, but stop never races a pending attach revalidation.
        await options.revalidate();
      }
      const observed = Math.max(0, now() - startedAt);
      if (observed >= requestedMilliseconds) {
        return {
          status: signalLifecycle.status ?? 0,
          signal: signalLifecycle.signal,
          requestedDurationSeconds: durationSeconds,
          observedDurationMilliseconds: Math.floor(observed),
          observationComplete: true,
        };
      }
    }
  } finally {
    if (ownSignalLifecycle) {
      signalLifecycle.dispose();
    }
  }
}

function shellExitStatus(result) {
  if (result.error) {
    throw result.error;
  }
  if (Number.isInteger(result.status)) {
    return result.status;
  }
  if (result.signal) {
    const signalNumber = osConstants.signals[result.signal];
    if (Number.isInteger(signalNumber)) {
      return 128 + signalNumber;
    }
  }
  throw new Error('guarded shell exited without a status');
}

export function execGuardedShell(run, options = {}) {
  if (
    typeof run?.containerId !== 'string'
    || !/^[a-f0-9]{64}$/i.test(run.containerId)
  ) {
    throw new Error('revalidated run did not return an exact Docker container ID');
  }
  if (typeof run.workdir !== 'string' || !path.isAbsolute(run.workdir)) {
    throw new Error('revalidated run did not return an absolute workdir');
  }
  const dockerSocket =
    run.attachment?.dockerSocket || DEFAULT_DOCKER_SOCKET;
  if (
    typeof dockerSocket !== 'string'
    || !path.isAbsolute(dockerSocket)
    || /[\r\n]/.test(dockerSocket)
  ) {
    throw new Error('revalidated run did not return an absolute Docker socket');
  }
  const spawnSyncImpl = options.spawnSyncImpl || spawnSync;
  if (options.applicationLaunch) {
    const status = shellExitStatus(spawnSyncImpl('docker', [
      '--host', `unix://${dockerSocket}`, 'attach', run.containerId,
    ], { stdio: 'inherit' }));
    if (status !== 0) return status;
    // Docker attach's exit status is not the application's exit status.
    const inspected = spawnSyncImpl('docker', ['--host', `unix://${dockerSocket}`,
      'inspect', '--format', '{{json .State}}', run.containerId], { encoding: 'utf8' });
    if (inspected.status !== 0) throw new Error('could not inspect application exit status');
    const state = JSON.parse(inspected.stdout);
    if (state.Running === true) return 0; // explicit detach; lifecycle owner stops it
    if (!Number.isInteger(state.ExitCode) || state.ExitCode < 0) {
      throw new Error('application did not report an exit status');
    }
    return state.ExitCode;
  }
  const shellPlan = spawnSync('python3', ['-I', '-S',
    fileURLToPath(new URL('../../nosh/terminal.py', import.meta.url)), '--shell-json'], { encoding: 'utf8' });
  if (shellPlan.status !== 0) {
    throw new Error(`could not prepare the interactive shell: ${shellPlan.stderr || shellPlan.error || 'terminal helper failed'}`);
  }
  const shellCommand = JSON.parse(shellPlan.stdout);
  if (!Array.isArray(shellCommand) || !shellCommand.length
      || shellCommand.some((value) => typeof value !== 'string' || value.includes('\0'))) {
    throw new Error('terminal helper returned an invalid shell command');
  }
  return shellExitStatus(
    spawnSyncImpl(
      'docker',
      [
        '--host',
        `unix://${dockerSocket}`,
        'exec',
        '-it',
        ...['TERM', 'NOSH_CALLER_TERM'].flatMap((key) => {
          const value = Object.hasOwn(process.env, 'NOSH_CALLER_TERM')
            ? process.env.NOSH_CALLER_TERM : process.env.TERM;
          return ['--env', value === undefined ? key : `${key}=${value}`];
        }),
        '--workdir',
        run.workdir,
        run.containerId,
        ...shellCommand,
      ],
      {
        stdio: 'inherit',
      },
    ),
  );
}

async function removeInteractiveRun(client, runId) {
  let stopError = null;
  try {
    await client.action(runId, 'stop');
  } catch (error) {
    stopError = error;
  }
  try {
    await client.action(runId, 'rm');
  } catch (removeError) {
    if (stopError) {
      throw new AggregateError(
        [stopError, removeError],
        'guarded run stop and removal both failed',
      );
    }
    throw removeError;
  }
  if (stopError) {
    throw stopError;
  }
}

export async function executeRunRequest(request, options = {}) {
  const client = options.client || new GuardClient();
  const interactive =
    options.interactive == null
      ? interactiveTerminal(options.streams || process)
      : Boolean(options.interactive);
  const print = options.print || printJson;
  const spawnSyncImpl = options.spawnSyncImpl || spawnSync;

  if (request.action === 'attach') {
    const attached = await client.action(request.name, 'attach', request.toolMode ? { toolMode: request.toolMode } : {});
    if (!interactive) {
      print(attached);
      return 0;
    }
    return execGuardedShell(attached, { spawnSyncImpl });
  }
  if (request.action === 'stop' || request.action === 'rm') {
    print(await client.action(request.name, request.action));
    return 0;
  }
  if (request.action === 'recreate') {
    try {
      await client.action(request.name, 'rm');
    } catch (error) {
      if (error.statusCode !== 404) {
        throw error;
      }
    }
  }

  const started = await client.startRun(request);
  if (!interactive) {
    print(started);
    return 0;
  }

  let shellStatus = 0;
  let shellError = null;
  try {
    const attached = await client.action(started.runId, 'attach');
    shellStatus = execGuardedShell(attached, { spawnSyncImpl });
  } catch (error) {
    shellError = error;
  }
  if (!request.persist) {
    try {
      await removeInteractiveRun(client, started.runId);
    } catch (cleanupError) {
      if (shellError) {
        throw new AggregateError(
          [shellError, cleanupError],
          'guarded shell failed and lifecycle cleanup was incomplete',
        );
      }
      throw cleanupError;
    }
  }
  if (shellError) {
    throw shellError;
  }
  return shellStatus;
}

async function commandRun(argv) {
  const { options, positionals } = parseFlags(argv);
  assertKnownOptions(options, RUN_FLAGS, 'run');
  if (options.help || positionals.length) {
    process.stdout.write(HELP);
    return options.help && !positionals.length ? 0 : 2;
  }
  const request = await runRequest(options);
  if (options['dry-run']) {
    const runner = !request.servicePair && ['start', 'recreate'].includes(request.action)
      ? buildRunnerSpec(request)
      : null;
    printJson({
      dryRun: true,
      action: request.action,
      name: request.name,
      runner: runner ? summarizeRunnerSpec(runner) : undefined,
      ...(request.servicePair ? { servicePair: request.servicePair, admission: 'both roles require independent Guard verification' } : {}),
    });
    return 0;
  }
  assertRootManagement();
  return executeRunRequest(request, {
    client: guardClientForOptions(options),
  });
}

export async function commandPair(argv, dependencies = {}) {
  const [action, ...rest] = argv;
  if (!action || ['help', '--help', '-h'].includes(action)) {
    (dependencies.write || (value => process.stdout.write(value)))(
      'Usage: nosh-guard pair detail|collab-issue|collab-revoke|collab-list|bridge|bridge-descriptor --workdir PATH [--name NAME] [--agent LABEL --channel NAME --session ID --principal UUID]\n');
    return 0;
  }
  if (!['detail', 'collab-issue', 'collab-revoke', 'collab-list', 'bridge', 'bridge-descriptor'].includes(action)) {
    throw new Error('Unknown Guard pair operation');
  }
  const { options, positionals } = parseFlags(rest);
  assertKnownOptions(options, new Set(['workdir', 'name', 'agent', 'channel', 'session', 'principal', 'json']), 'pair');
  if (positionals.length) throw new Error('Guard pair operations do not accept arbitrary commands');
  assertRootManagement(dependencies.geteuid || process.geteuid);
  const client = dependencies.client || new GuardClient();
  const result = await client.request('POST', '/v1/pair-control', {
    action: action === 'bridge' ? 'bridge-descriptor' : action,
    workdir: path.resolve(requireOption(options, 'workdir')), name: options.name,
    agent: options.agent, channels: options.channel, session: options.session, principal: options.principal,
  });
  if (action === 'bridge') {
    const principal = options.principal;
    if (principal && !/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/.test(principal)) {
      throw new Error('Invalid bridge principal');
    }
    const command = ['node', '/app/collab.cjs', 'mcp', '--credential-file',
      principal ? `/run/notty-client/agents/${principal}.json` : '/run/notty-client/credential.json',
      '--socket', '/run/notty-collab/mcp.sock'];
    if (!/^[a-f0-9]{64}$/.test(result.containerId || '') || stableStringify(result.command) !== stableStringify(command)) {
      throw new Error('Guard returned an invalid paired bridge descriptor');
    }
    const launched = (dependencies.spawnSync || spawnSync)('/usr/bin/docker',
      ['--host', `unix://${DEFAULT_DOCKER_SOCKET}`, 'exec', '-i', result.containerId, ...command], { stdio: 'inherit' });
    if (launched.error?.code === 'ENOENT') throw new Error('/usr/bin/docker is missing; provide the Docker CLI to use the Guard stdio bridge');
    if (launched.error) throw launched.error;
    return launched.status ?? 1;
  }
  (dependencies.print || printJson)(result);
  return action === 'detail' && result.services?.some(entry => entry.status !== 'running') ? 1 : 0;
}

export async function commandAuth(argv, dependencies = {}) {
  const [subcommand, ...rest] = argv;
  if (!subcommand || ['help', '--help', '-h'].includes(subcommand)) {
    (dependencies.write || ((value) => process.stdout.write(value)))(AUTH_HELP);
    return subcommand ? 0 : 2;
  }
  if (subcommand !== 'reset') {
    throw new TypeError('auth command must be reset');
  }

  const { options, positionals } = parseFlags(rest);
  assertKnownOptions(options, AUTH_RESET_FLAGS, 'auth reset');
  if (options.help) {
    (dependencies.write || ((value) => process.stdout.write(value)))(AUTH_HELP);
    return 0;
  }
  if (positionals.length) {
    throw new TypeError('auth reset does not accept positional arguments');
  }

  const workdir = path.resolve(requireOption(options, 'workdir'));
  const printResult = dependencies.print || printJson;
  if (options['dry-run']) {
    printResult({
      dryRun: true,
      command: 'auth reset',
      workdir,
      socket: options.socket || process.env.NOSH_GUARD_SOCKET || DEFAULT_GUARD_SOCKET,
    });
    return 0;
  }

  assertRootManagement(dependencies.geteuid || process.geteuid);
  const client = dependencies.client || guardClientForOptions(options);
  printResult(await client.resetAuth(workdir));
  return 0;
}

function commandDoctor(argv) {
  const result = spawnSync('bash', [DOCTOR_SCRIPT, ...argv], {
    stdio: 'inherit',
  });
  if (result.error) {
    throw result.error;
  }
  if (Number.isInteger(result.status)) {
    return result.status;
  }
  const signalNumber = result.signal
    ? osConstants.signals[result.signal]
    : null;
  if (Number.isInteger(signalNumber)) {
    return 128 + signalNumber;
  }
  throw new Error(
    `nosh-guard doctor terminated by ${result.signal || 'an unknown signal'}`,
  );
}

async function commandDaemon(argv) {
  const { options, positionals } = parseFlags(argv);
  assertKnownOptions(options, DAEMON_FLAGS, 'daemon');
  if (options.help) {
    process.stdout.write(HELP);
    return 0;
  }
  if (positionals.length) {
    throw new TypeError('daemon does not accept positional arguments');
  }
  assertRootManagement();
  if (
    options['allow-incomplete']
    || process.env.NOSH_GUARD_ALLOW_INCOMPLETE === '1'
  ) {
    throw new TypeError('allow-incomplete is disabled for the guard daemon');
  }
  const gatewayPaths = {
    certPath:
      options['gateway-cert'] || process.env.NOSH_GUARD_GATEWAY_CERT || null,
    keyPath: options['gateway-key'] || process.env.NOSH_GUARD_GATEWAY_KEY || null,
    caPath: options['gateway-ca'] || process.env.NOSH_GUARD_GATEWAY_CA || null,
  };
  const configuredGatewayPaths = Object.values(gatewayPaths).filter(Boolean);
  const configuredPublicOrigin =
    options['gateway-public-origin'] ||
    process.env.NOSH_GUARD_GATEWAY_PUBLIC_ORIGIN ||
    null;
  if (configuredGatewayPaths.length && configuredGatewayPaths.length !== 3) {
    throw new Error(
      'mTLS gateway requires NOSH_GUARD_GATEWAY_CERT, NOSH_GUARD_GATEWAY_KEY, and NOSH_GUARD_GATEWAY_CA',
    );
  }
  if (configuredGatewayPaths.length === 3 && !configuredPublicOrigin) {
    throw new Error(
      'mTLS gateway requires NOSH_GUARD_GATEWAY_PUBLIC_ORIGIN',
    );
  }
  if (!configuredGatewayPaths.length && configuredPublicOrigin) {
    throw new Error(
      'NOSH_GUARD_GATEWAY_PUBLIC_ORIGIN requires an enabled mTLS gateway',
    );
  }
  const gatewayPublicOrigin = configuredPublicOrigin
    ? normalizeGatewayPublicOrigin(configuredPublicOrigin).origin
    : null;
  const instance = await listenGuardServer({
    codexSessionsRoot: process.env.NOSH_GUARD_CODEX_SESSIONS_ROOT || null,
    socketPath: options.socket || process.env.NOSH_GUARD_SOCKET,
    stateDir: options['state-dir'] || process.env.NOSH_GUARD_STATE_DIR,
    adapterConfig:
      options['adapter-config'] || process.env.NOSH_GUARD_ADAPTER_CONFIG,
    buildAdapterConfig:
      options['build-adapter-config']
      || process.env.NOSH_GUARD_BUILD_ADAPTER_CONFIG,
    gatewayPublicOrigin,
  });
  process.stderr.write(`nosh-guardd listening on ${instance.socketPath}\n`);
  let gateway = null;
  try {
    if (configuredGatewayPaths.length) {
      gateway = await listenGuardGateway({
        ...gatewayPaths,
        service: instance.service,
        stateDir: options['state-dir'] || process.env.NOSH_GUARD_STATE_DIR,
        publicOrigin: gatewayPublicOrigin,
        host:
          options['gateway-host'] ||
          process.env.NOSH_GUARD_GATEWAY_HOST ||
          '127.0.0.1',
        port: Number(
          options['gateway-port'] ||
            process.env.NOSH_GUARD_GATEWAY_PORT ||
            3443,
        ),
      });
      process.stderr.write(
        `nosh-guard mTLS gateway listening on ${
          options['gateway-host'] ||
          process.env.NOSH_GUARD_GATEWAY_HOST ||
          '127.0.0.1'
        }:${options['gateway-port'] || process.env.NOSH_GUARD_GATEWAY_PORT || 3443}\n`,
      );
    }
  } catch (error) {
    await new Promise((resolve) => instance.server.close(resolve));
    throw error;
  }
  let shuttingDown = false;
  const shutdown = async () => {
    if (shuttingDown) {
      return;
    }
    shuttingDown = true;
    try {
      await Promise.all([
        instance.service.shutdown(),
        instance.buildService.shutdown(),
      ]);
    } catch (error) {
      process.stderr.write(
        `nosh-guard shutdown quarantine failed: ${error.message}\n`,
      );
    } finally {
      gateway?.server.close();
      instance.server.close();
    }
  };
  process.once('SIGINT', () => void shutdown());
  process.once('SIGTERM', () => void shutdown());
  await new Promise((resolve, reject) => {
    instance.server.once('close', resolve);
    instance.server.once('error', reject);
  });
  return 0;
}

function expiryFrom(options) {
  if (options.expires) {
    const parsed = new Date(options.expires);
    if (!Number.isFinite(parsed.getTime())) {
      throw new TypeError('--expires must be an ISO timestamp');
    }
    return parsed.toISOString();
  }
  const ttlSeconds = Number(options['ttl-seconds'] || 3600);
  if (!Number.isSafeInteger(ttlSeconds) || ttlSeconds <= 0 || ttlSeconds > 86_400) {
    throw new TypeError('--ttl-seconds must be an integer from 1 to 86400');
  }
  return new Date(Date.now() + ttlSeconds * 1000).toISOString();
}

async function commandPrincipal(argv) {
  const [subcommand, ...rest] = argv;
  const { options, positionals } = parseFlags(rest);
  if (positionals.length) {
    throw new TypeError(`unexpected principal arguments: ${positionals.join(' ')}`);
  }
  const allowed = {
    add: new Set([
      'agent-id',
      'expires',
      'fingerprint',
      'id',
      'prefix',
      'run',
      'state-dir',
      'ttl-seconds',
    ]),
    list: new Set(['state-dir']),
    revoke: new Set(['id', 'state-dir']),
  }[subcommand];
  if (!allowed) {
    throw new TypeError('principal command must be add, list, or revoke');
  }
  assertKnownOptions(options, allowed, `principal ${subcommand}`);
  assertRootManagement();
  const store = new PrincipalStore({
    stateDir: options['state-dir'] || process.env.NOSH_GUARD_STATE_DIR,
  });
  await store.initialize();
  if (subcommand === 'list') {
    printJson({ principals: await store.read() });
    return 0;
  }
  if (subcommand === 'add') {
    printJson(
      await store.add({
        id: requireOption(options, 'id'),
        certificateFingerprint: requireOption(options, 'fingerprint'),
        runId: options.run || null,
        agentId: options['agent-id'] || null,
        allowedPrefixes: options.prefix,
        expiresAt: expiryFrom(options),
      }),
    );
    return 0;
  }
  if (subcommand === 'revoke') {
    const id = requireOption(options, 'id');
    printJson({ id, revoked: await store.revoke(id) });
    return 0;
  }
  throw new TypeError('principal command must be add, list, or revoke');
}

async function commandGrant(argv) {
  const [subcommand, ...rest] = argv;
  const { options, positionals } = parseFlags(rest);
  if (positionals.length) {
    throw new TypeError(`unexpected grant arguments: ${positionals.join(' ')}`);
  }
  const allowed = {
    create: new Set([
      'actor',
      'destination',
      'icmp-code',
      'icmp-type',
      'ports',
      'protocol',
      'reason',
      'run',
      'state-dir',
      'ttl-seconds',
    ]),
    list: new Set(['all', 'state-dir']),
    revoke: new Set(['actor', 'id', 'reason', 'state-dir']),
  }[subcommand];
  if (!allowed) {
    throw new TypeError('grant command must be create, list, or revoke');
  }
  assertKnownOptions(options, allowed, `grant ${subcommand}`);
  assertRootManagement();
  const store = new GrantStore({
    stateDir: options['state-dir'] || process.env.NOSH_GUARD_STATE_DIR,
  });
  await store.initialize();
  if (subcommand === 'list') {
    printJson({
      grants: await store.list({ includeExpired: Boolean(options.all) }),
    });
    return 0;
  }
  if (subcommand === 'create') {
    printJson(
      await store.create({
        runId: options.run || null,
        destination: requireOption(options, 'destination'),
        protocol: requireOption(options, 'protocol'),
        ports: options.ports,
        icmpType: options['icmp-type'],
        icmpCode: options['icmp-code'],
        ttlSeconds: Number(options['ttl-seconds'] || 3600),
        actor:
          options.actor ||
          process.env.SUDO_USER ||
          process.env.USER ||
          'unknown',
        reason: requireOption(options, 'reason'),
      }),
    );
    return 0;
  }
  if (subcommand === 'revoke') {
    const revoked = await store.revoke(
      requireOption(options, 'id'),
      options.actor || process.env.SUDO_USER || process.env.USER || 'unknown',
      requireOption(options, 'reason'),
    );
    printJson({ revoked });
    return revoked ? 0 : 1;
  }
  throw new TypeError('grant command must be create, list, or revoke');
}

async function commandRuns(argv) {
  const { options, positionals } = parseFlags(argv);
  assertKnownOptions(options, new Set(['socket']), 'runs');
  if (positionals.length) {
    throw new TypeError('runs does not accept positional arguments');
  }
  assertRootManagement();
  printJson(
    await guardClientForOptions(options).listRuns(),
  );
  return 0;
}

function auditUnsigned(value, label, minimum, maximum) {
  if (value == null) return null;
  if (!/^(?:0|[1-9][0-9]*)$/.test(String(value))) {
    throw new TypeError(`${label} must be an unsigned decimal integer`);
  }
  const selected = Number(value);
  if (!Number.isSafeInteger(selected) || selected < minimum || selected > maximum) {
    throw new TypeError(`${label} must be between ${minimum} and ${maximum}`);
  }
  return selected;
}

async function resolveAuditRunId(client, options, dependencies = {}) {
  if (options.run) return options.run;
  const selectedWorkdir = await (dependencies.realpath || fs.realpath)(
    path.resolve(options.workdir || process.cwd()),
  );
  const selectedWorkspaceKey = await (dependencies.workspaceKey || workspaceKey)(
    selectedWorkdir,
  );
  const result = typeof client.auditRuns === 'function'
    ? await client.auditRuns(selectedWorkspaceKey)
    : await client.listRuns();
  const runs = Array.isArray(result) ? result : result?.runs;
  if (!Array.isArray(runs)) {
    throw new Error('Guard returned an invalid run listing');
  }
  const matching = runs
    .filter((run) => run && typeof run.runId === 'string' && (
      run.workspaceKey === selectedWorkspaceKey
      || run.workdir === selectedWorkdir
      || run.workspacePath === selectedWorkdir
    ))
    .sort((left, right) => {
      const byTime = String(right.updatedAt || right.createdAt || '')
        .localeCompare(String(left.updatedAt || left.createdAt || ''));
      return byTime || right.runId.localeCompare(left.runId);
    });
  if (!matching.length) {
    throw new Error(`no Guard run exists for workspace ${selectedWorkdir}; use --run RUN_ID`);
  }
  return matching[0].runId;
}

function auditFilters(options) {
  if (options.after != null && !/^(?:0|[1-9][0-9]*)$/.test(options.after)) {
    throw new TypeError('--after must be an unsigned decimal sequence');
  }
  const limit = auditUnsigned(options.limit ?? '100', '--limit', 1, 1_000);
  return {
    after: options.after || '0',
    limit,
    ...(options.session ? { sessionId: options.session } : {}),
    ...(options.source ? { source: options.source } : {}),
    ...(options['event-type'] ? { eventType: options['event-type'] } : {}),
  };
}

function writeAuditEvents(result, write) {
  if (!result || !Array.isArray(result.events)) {
    throw new Error('Guard returned an invalid audit event page');
  }
  for (const event of result.events) {
    write(`${stableStringify(event)}\n`);
  }
}

async function writeNewAuditFile(filePath, content) {
  const handle = await fs.open(
    filePath,
    fsConstants.O_WRONLY
      | fsConstants.O_CREAT
      | fsConstants.O_EXCL
      | (fsConstants.O_NOFOLLOW || 0),
    0o600,
  );
  try {
    await handle.writeFile(content, 'utf8');
    await handle.sync();
  } finally {
    await handle.close();
  }
}

function dropAuditExportPrivileges(user) {
  const currentUid = process.geteuid?.();
  const currentGid = process.getegid?.();
  if (!Number.isSafeInteger(currentUid) || !Number.isSafeInteger(currentGid)) {
    throw new Error('audit export requires Unix process identities');
  }
  if (currentUid !== 0) return;
  if (user.uid === 0 && user.gid === 0) return;
  process.setgroups([]);
  process.setgid(user.gid);
  process.setuid(user.uid);
  if (process.geteuid?.() !== user.uid || process.getegid?.() !== user.gid) {
    throw new Error('audit export failed to drop to the invoking user');
  }
  if ((process.getgroups?.() || []).some((group) => group !== user.gid)) {
    throw new Error('audit export retained supplementary groups');
  }
}

const AUDIT_EXPORT_MANIFEST_FIELDS = new Set([
  'checkpointCount',
  'eventCount',
  'exportedAt',
  'keyId',
  'kind',
  'lastRecordHash',
  'lastSequence',
  'publicKeyPem',
  'payloadChunks',
  'runId',
  'schemaVersion',
  'segmentCount',
  'workspaceKey',
]);
const AUDIT_EXPORT_LEGACY_EVENT_FIELDS = new Set([
  'agentId',
  'eventId',
  'eventType',
  'kind',
  'observedAt',
  'payload',
  'payloadState',
  'previousHash',
  'project',
  'receivedAt',
  'recordHash',
  'runId',
  'schemaVersion',
  'sequence',
  'sessionId',
  'source',
  'traceId',
  'turnId',
]);
const AUDIT_EXPORT_EVENT_FIELDS = new Set([
  ...AUDIT_EXPORT_LEGACY_EVENT_FIELDS,
  'producerTrust',
]);
const AUDIT_EXPORT_ENVELOPE_FIELDS = new Set([
  'envelope',
  'kind',
  'schemaVersion',
]);
const AUDIT_EXPORT_DIGEST = /^sha256:[a-f0-9]{64}$/;
const AUDIT_EXPORT_WORKSPACE_KEY = /^[a-f0-9]{64}$/;
const AUDIT_EXPORT_RUN_ID = /^(?!\.{1,2}$)[A-Za-z0-9_.-]{1,255}$/;
const AUDIT_EXPORT_SEGMENT = /^(\d{6})\.events\.jsonl$/;
const AUDIT_PAYLOAD_SUMMARY_FIELDS = new Set([
  'committedGroupCount',
  'complete',
  'pendingChunkCount',
  'pendingGroupCount',
  'protocol',
  'schemaVersion',
]);

function assertAuditExportObject(value, label, fields) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new Error(`${label} must be an object`);
  }
  const keys = Object.keys(value);
  if (keys.length !== fields.size || keys.some((key) => !fields.has(key))) {
    throw new Error(`${label} has missing or unsupported fields`);
  }
  return value;
}

function auditExportCount(value, label) {
  if (!Number.isSafeInteger(value) || value < 0) {
    throw new Error(`${label} must be a non-negative safe integer`);
  }
  return value;
}

function auditPayloadSummary(value, label) {
  assertAuditExportObject(value, label, AUDIT_PAYLOAD_SUMMARY_FIELDS);
  if (
    value.schemaVersion !== 1
    || value.protocol !== AUDIT_PAYLOAD_CHUNK_PROTOCOL
    || typeof value.complete !== 'boolean'
  ) {
    throw new Error(`${label} has an unsupported schema`);
  }
  auditExportCount(value.committedGroupCount, `${label} committed group count`);
  auditExportCount(value.pendingGroupCount, `${label} pending group count`);
  auditExportCount(value.pendingChunkCount, `${label} pending chunk count`);
  if (
    value.complete !== (value.pendingGroupCount === 0)
    || (value.pendingGroupCount === 0 && value.pendingChunkCount !== 0)
    || value.pendingChunkCount < value.pendingGroupCount
  ) {
    throw new Error(`${label} has inconsistent completeness counts`);
  }
  return value;
}

function auditExportIsoTimestamp(value, label) {
  const milliseconds = Date.parse(value);
  if (
    typeof value !== 'string'
    || !Number.isFinite(milliseconds)
    || new Date(milliseconds).toISOString() !== value
  ) {
    throw new Error(`${label} must be a normalized ISO timestamp`);
  }
  return value;
}

function auditExportSnapshotError() {
  const error = new Error('Guard audit export does not match the verified ledger head');
  error.code = 'AUDIT_EXPORT_SNAPSHOT_CHANGED';
  return error;
}

function auditExportEnvelope(entry, kind, label) {
  assertAuditExportObject(entry, label, AUDIT_EXPORT_ENVELOPE_FIELDS);
  if (entry.schemaVersion !== 1 || entry.kind !== kind) {
    throw new Error(`${label} has an unsupported schema`);
  }
  return entry.envelope;
}

function normalizedAuditStatement(verified, normalize, label) {
  const statement = normalize(verified.statement);
  if (jcsCanonicalize(statement) !== jcsCanonicalize(verified.statement)) {
    throw new Error(`${label} is not normalized`);
  }
  return statement;
}

export function validateAuditExportBundle(raw, verification) {
  if (typeof raw !== 'string' || !raw.endsWith('\n')) {
    throw new Error('Guard returned an incomplete audit export');
  }
  const lines = raw.slice(0, -1).split('\n');
  let entries;
  try {
    entries = lines.map((line) => JSON.parse(line));
  } catch {
    throw new Error('Guard returned malformed audit JSON Lines');
  }
  if (!entries.length) {
    throw new Error('Guard audit export is empty');
  }
  try {
    entries.forEach((entry, index) => {
      if (canonicalJsonLine(entry) !== `${lines[index]}\n`) {
        throw new Error(`line ${index + 1} is not canonical JSON`);
      }
    });
  } catch (error) {
    throw new Error(`Guard returned a non-canonical audit export: ${error.message}`);
  }

  const manifest = entries[0];
  assertAuditExportObject(
    manifest,
    'Guard audit export manifest',
    AUDIT_EXPORT_MANIFEST_FIELDS,
  );
  if (manifest.schemaVersion !== 1 || manifest.kind !== AUDIT_EXPORT_MANIFEST_KIND) {
    throw new Error('Guard audit export is missing its manifest');
  }
  auditExportIsoTimestamp(manifest.exportedAt, 'audit export timestamp');
  if (!AUDIT_EXPORT_RUN_ID.test(manifest.runId || '')) {
    throw new Error('Guard audit export has an invalid run ID');
  }
  if (!AUDIT_EXPORT_WORKSPACE_KEY.test(manifest.workspaceKey || '')) {
    throw new Error('Guard audit export has an invalid workspace key');
  }
  if (!AUDIT_EXPORT_DIGEST.test(manifest.keyId || '')) {
    throw new Error('Guard audit export has an invalid signing key ID');
  }
  if (
    typeof manifest.publicKeyPem !== 'string'
    || Buffer.byteLength(manifest.publicKeyPem, 'utf8') > 16 * 1024
    || ed25519KeyId(manifest.publicKeyPem) !== manifest.keyId
  ) {
    throw new Error('Guard audit export public key does not match its key ID');
  }
  if (
    verification?.ok !== true
    || verification.schemaVersion !== 1
    || verification.runId !== manifest.runId
    || verification.workspaceKey !== manifest.workspaceKey
    || verification.keyId !== manifest.keyId
  ) {
    throw new Error('Guard audit export did not match a successful verification');
  }
  auditExportCount(manifest.eventCount, 'audit export event count');
  auditExportCount(manifest.checkpointCount, 'audit export checkpoint count');
  auditExportCount(manifest.segmentCount, 'audit export segment count');
  auditPayloadSummary(manifest.payloadChunks, 'audit export payload chunk summary');
  if (
    verification.eventCount !== manifest.eventCount
    || verification.checkpointCount !== manifest.checkpointCount
    || verification.segmentCount !== manifest.segmentCount
    || verification.lastSequence !== manifest.lastSequence
    || verification.lastRecordHash !== manifest.lastRecordHash
  ) {
    throw auditExportSnapshotError();
  }

  const events = [];
  const checkpoints = [];
  const seals = [];
  let phase = 'events';
  for (const entry of entries.slice(1)) {
    if (entry?.kind === 'NoshAuditEvent') {
      if (phase !== 'events') {
        throw new Error('Guard audit export event records are out of order');
      }
      events.push(entry);
    } else if (entry?.kind === 'NoshAuditCheckpointEnvelope') {
      if (phase === 'seals') {
        throw new Error('Guard audit export checkpoints are out of order');
      }
      phase = 'checkpoints';
      checkpoints.push(entry);
    } else if (entry?.kind === 'NoshAuditSegmentSealEnvelope') {
      phase = 'seals';
      seals.push(entry);
    } else {
      throw new Error('Guard audit export contains an unsupported record kind');
    }
  }
  if (
    events.length !== manifest.eventCount
    || checkpoints.length !== manifest.checkpointCount
    || checkpoints.length !== events.length
  ) {
    throw new Error('Guard audit export record counts do not match its manifest');
  }

  let previousHash = null;
  for (let index = 0; index < events.length; index += 1) {
    const eventFields = Object.hasOwn(events[index], 'producerTrust')
      ? AUDIT_EXPORT_EVENT_FIELDS
      : AUDIT_EXPORT_LEGACY_EVENT_FIELDS;
    const event = assertAuditExportObject(
      events[index],
      `audit event ${index + 1}`,
      eventFields,
    );
    assertAuditExportObject(
      event.project,
      `audit event ${index + 1} project`,
      new Set(['dev', 'ino', 'workspaceKey']),
    );
    verifyAuditRecord(event, {
      sequence: BigInt(index + 1),
      previousHash,
      runId: manifest.runId,
      workspaceKey: manifest.workspaceKey,
    });
    previousHash = event.recordHash;
  }
  const lastEvent = events.at(-1) || null;
  if (
    manifest.lastSequence !== (lastEvent?.sequence || '0')
    || manifest.lastRecordHash !== (lastEvent?.recordHash || null)
  ) {
    throw new Error('Guard audit export manifest does not match its event chain head');
  }
  const { summary: payloadChunks } = verifyAuditPayloadChunks(events);
  auditPayloadSummary(
    verification.payloadChunks,
    'Guard audit verification payload chunk summary',
  );
  if (
    jcsCanonicalize(payloadChunks) !== jcsCanonicalize(manifest.payloadChunks)
    || jcsCanonicalize(payloadChunks) !== jcsCanonicalize(verification.payloadChunks)
  ) {
    throw new Error('Guard audit export payload chunk summary does not match its events');
  }

  const trustedKeys = [{
    publicKeyPem: manifest.publicKeyPem,
    keyId: manifest.keyId,
  }];
  const segments = new Map();
  let currentSegment = null;
  for (let index = 0; index < checkpoints.length; index += 1) {
    const envelope = auditExportEnvelope(
      checkpoints[index],
      'NoshAuditCheckpointEnvelope',
      `audit checkpoint envelope ${index + 1}`,
    );
    const verified = verifyDsseEnvelope(envelope, {
      payloadType: AUDIT_CHECKPOINT_PAYLOAD_TYPE,
      trustedKeys,
    });
    const statement = normalizedAuditStatement(
      verified,
      auditCheckpointStatement,
      `audit checkpoint ${index + 1}`,
    );
    const event = events[index];
    if (
      statement.workspaceKey !== manifest.workspaceKey
      || statement.runId !== manifest.runId
      || statement.sequence !== event.sequence
      || statement.recordHash !== event.recordHash
      || !AUDIT_EXPORT_SEGMENT.test(statement.segment)
    ) {
      throw new Error(`audit checkpoint ${index + 1} does not match its event`);
    }
    if (statement.segment !== currentSegment) {
      const expected = `${String(segments.size + 1).padStart(6, '0')}.events.jsonl`;
      if (statement.segment !== expected || segments.has(statement.segment)) {
        throw new Error(`audit checkpoint ${index + 1} has a discontinuous segment`);
      }
      currentSegment = statement.segment;
      segments.set(currentSegment, {
        name: currentSegment,
        records: [],
        content: '',
      });
    }
    const segment = segments.get(currentSegment);
    const eventLine = canonicalJsonLine(event);
    segment.records.push(event);
    segment.content += eventLine;
    if (statement.segmentBytes !== String(Buffer.byteLength(segment.content, 'utf8'))) {
      throw new Error(`audit checkpoint ${index + 1} has an invalid segment offset`);
    }
  }
  if (segments.size !== manifest.segmentCount) {
    throw new Error('Guard audit export segment count does not match its manifest');
  }

  const segmentList = [...segments.values()];
  if (
    seals.length < Math.max(0, segmentList.length - 1)
    || seals.length > segmentList.length
  ) {
    throw new Error('Guard audit export has an invalid segment seal count');
  }
  for (let index = 0; index < seals.length; index += 1) {
    const envelope = auditExportEnvelope(
      seals[index],
      'NoshAuditSegmentSealEnvelope',
      `audit segment seal envelope ${index + 1}`,
    );
    const verified = verifyDsseEnvelope(envelope, {
      payloadType: AUDIT_SEGMENT_SEAL_PAYLOAD_TYPE,
      trustedKeys,
    });
    const statement = normalizedAuditStatement(
      verified,
      auditSegmentSealStatement,
      `audit segment seal ${index + 1}`,
    );
    const segment = segmentList[index];
    const first = segment?.records[0];
    const last = segment?.records.at(-1);
    const bytes = Buffer.byteLength(segment?.content || '', 'utf8');
    if (
      !segment
      || statement.workspaceKey !== manifest.workspaceKey
      || statement.runId !== manifest.runId
      || statement.segment !== segment.name
      || statement.firstSequence !== first.sequence
      || statement.lastSequence !== last.sequence
      || statement.recordCount !== String(segment.records.length)
      || statement.lastRecordHash !== last.recordHash
      || statement.segmentDigest !== sha256Digest(Buffer.from(segment.content, 'utf8'))
      || statement.segmentBytes !== String(bytes)
    ) {
      throw new Error(`audit segment seal ${index + 1} does not match its segment`);
    }
  }

  return {
    manifest,
    eventLines: events.map((entry) => canonicalJsonLine(entry)).join(''),
    checkpointLines: [...checkpoints, ...seals]
      .map((entry) => canonicalJsonLine(entry))
      .join(''),
  };
}

async function writeAuditExport(directory, raw, verification) {
  const { manifest, eventLines, checkpointLines } = validateAuditExportBundle(
    raw,
    verification,
  );
  const output = path.resolve(directory);
  await fs.mkdir(output, { mode: 0o700 });
  await writeNewAuditFile(path.join(output, 'bundle.jsonl'), raw);
  await writeNewAuditFile(path.join(output, 'events.jsonl'), eventLines);
  await writeNewAuditFile(
    path.join(output, 'manifest.json'),
    `${stableStringify(manifest, 2)}\n`,
  );
  await writeNewAuditFile(
    path.join(output, 'checkpoints.dsse.jsonl'),
    checkpointLines,
  );
  return {
    output,
    runId: manifest.runId,
    files: {
      bundle: 'bundle.jsonl',
      events: 'events.jsonl',
      manifest: 'manifest.json',
      checkpoints: 'checkpoints.dsse.jsonl',
    },
    eventCount: manifest.eventCount,
    checkpointCount: manifest.checkpointCount,
    segmentCount: manifest.segmentCount,
    lastSequence: manifest.lastSequence,
    payloadChunks: manifest.payloadChunks,
  };
}

function writeAuditSummary(command, result, write) {
  if (command === 'status') {
    write(`Audit run: ${result.runId}\n`);
    write(`Ledger: ${result.available === false ? 'unavailable' : result.healthy ? 'healthy' : 'unhealthy'}\n`);
    write(`Events: ${result.eventCount ?? 0}; sessions: ${result.sessionCount ?? 0}; checkpoints: ${result.checkpointCount ?? 0}\n`);
    write(`Durable sequence: ${result.durableHeadSequence || result.lastSequence || '0'}\n`);
    if (result.keyId) write(`Signing key: ${result.keyId}\n`);
    if (result.payloadChunks) {
      write(`Chunked payloads: ${result.payloadChunks.complete ? 'complete' : 'incomplete'}; pending groups: ${result.payloadChunks.pendingGroupCount}\n`);
    }
    if (result.integrity?.message) write(`Integrity: ${result.integrity.message}\n`);
    return;
  }
  if (command === 'sessions') {
    write(`Audit run: ${result.runId}\n`);
    for (const session of result.sessions || []) {
      write(`${session.sessionId || '(unscoped)'}\t${session.firstSequence}-${session.lastSequence}\t${session.eventCount}\t${(session.sources || []).join(',')}\n`);
    }
    return;
  }
  write(`Audit run: ${result.runId}\n`);
  write(`Verified: ${result.ok === true ? 'yes' : 'no'}\n`);
  write(`Events: ${result.eventCount ?? 0}; segments: ${result.segmentCount ?? 0}; checkpoints: ${result.checkpointCount ?? 0}\n`);
  write(`Last sequence: ${result.lastSequence || '0'}\n`);
  if (result.payloadChunks) {
    write(`Chunked payloads: ${result.payloadChunks.complete ? 'complete' : 'incomplete'}; pending groups: ${result.payloadChunks.pendingGroupCount}\n`);
  }
}

export async function commandAudit(argv, dependencies = {}) {
  const [subcommand, ...rest] = argv;
  const write = dependencies.write || ((value) => process.stdout.write(value));
  if (!subcommand || ['help', '--help', '-h'].includes(subcommand)) {
    write(AUDIT_HELP);
    return subcommand ? 0 : 2;
  }
  if (!Object.hasOwn(AUDIT_FLAGS, subcommand)) {
    throw new TypeError('audit command must be status, sessions, view, follow, verify, or export');
  }
  const { options, positionals } = parseFlags(rest);
  assertKnownOptions(options, AUDIT_FLAGS[subcommand], `audit ${subcommand}`);
  if (options.help) {
    write(AUDIT_HELP);
    return 0;
  }
  if (positionals.length) {
    throw new TypeError(`audit ${subcommand} does not accept positional arguments`);
  }
  assertRootManagement(dependencies.geteuid || process.geteuid);
  const client = dependencies.client || guardClientForOptions(options);
  const runId = await resolveAuditRunId(client, options, dependencies);

  if (subcommand === 'status') {
    const result = await client.auditStatus(runId);
    if (options.json) (dependencies.print || printJson)(result);
    else writeAuditSummary(subcommand, result, write);
    return result.available === true && result.healthy === true ? 0 : 1;
  }
  if (subcommand === 'sessions') {
    const result = await client.auditSessions(runId);
    if (options.json) (dependencies.print || printJson)(result);
    else writeAuditSummary(subcommand, result, write);
    return 0;
  }
  if (subcommand === 'verify') {
    const result = await client.verifyAudit(runId, { full: true });
    if (options.json) (dependencies.print || printJson)(result);
    else writeAuditSummary(subcommand, result, write);
    return result.ok === true ? 0 : 1;
  }
  if (subcommand === 'export') {
    const outputOption = requireSingleOption(options, 'output');
    const invokingUser = dependencies.invokingUser || resolveInvokingUser();
    let verification;
    let raw;
    for (let attempt = 0; attempt < 3; attempt += 1) {
      verification = await client.verifyAudit(runId, { full: true });
      if (verification?.ok !== true) {
        throw new Error('Guard refused audit export because full verification failed');
      }
      raw = await client.exportAudit(runId, {
        eventCount: verification.eventCount,
        checkpointCount: verification.checkpointCount,
        segmentCount: verification.segmentCount,
        lastSequence: verification.lastSequence,
        lastRecordHash: verification.lastRecordHash,
      });
      try {
        validateAuditExportBundle(raw, verification);
        break;
      } catch (error) {
        if (error.code !== 'AUDIT_EXPORT_SNAPSHOT_CHANGED' || attempt === 2) throw error;
      }
    }
    (dependencies.dropPrivileges || dropAuditExportPrivileges)(invokingUser);
    const result = await writeAuditExport(outputOption, raw, verification);
    (dependencies.print || printJson)(result);
    return 0;
  }

  const filters = auditFilters(options);
  if (subcommand === 'view') {
    const result = await client.auditEvents(runId, filters);
    writeAuditEvents(result, write);
    return 0;
  }

  const interval = auditUnsigned(options.interval ?? '1000', '--interval', 100, 60_000);
  const wait = dependencies.wait || ((milliseconds) => new Promise(
    (resolve) => setTimeout(resolve, milliseconds),
  ));
  const maximumPolls = dependencies.maximumPolls ?? Number.POSITIVE_INFINITY;
  const stopWhenCaughtUp = dependencies.stopWhenCaughtUp === true;
  let polls = 0;
  let cursor = filters.after;
  while (polls < maximumPolls) {
    const result = await client.auditEvents(runId, { ...filters, after: cursor });
    writeAuditEvents(result, write);
    cursor = result.nextAfter || cursor;
    polls += 1;
    if (result.hasMore !== true) {
      if (stopWhenCaughtUp) break;
      await wait(interval);
    }
  }
  return 0;
}

function netStateDir(options = {}) {
  return options['state-dir'] || process.env.NOSH_GUARD_STATE_DIR;
}

function netTrustedRoot(options = {}) {
  const stateDir = netStateDir(options);
  return stateDir
    ? path.join(path.resolve(stateDir), 'profiles', 'net')
    : path.join(DEFAULT_GUARD_PROFILE_DIR, 'net');
}

function netRegistry(options = {}) {
  return new NetProfileRegistry({ stateDir: netStateDir(options), workload: options.workload, role: options.role });
}

async function sha256Path(filePath) {
  if (!filePath) {
    return null;
  }
  const content = await fs.readFile(filePath);
  return `sha256:${crypto.createHash('sha256').update(content).digest('hex')}`;
}

function sameStrings(left = [], right = []) {
  return JSON.stringify([...left].sort()) === JSON.stringify([...right].sort());
}

function selectedBoolean(options, positive, negative) {
  if (options[positive]) {
    return true;
  }
  if (options[negative]) {
    return false;
  }
  return undefined;
}

async function defaultConfirm(message, options = {}) {
  if (!interactiveTerminal(options.streams || process)) {
    return false;
  }
  const input = options.input || process.stdin;
  const output = options.output || process.stderr;
  const reader = createInterface({ input, output });
  try {
    const answer = (await reader.question(message)).trim().toLowerCase();
    return answer === 'y' || answer === 'yes' || answer === 'approve';
  } finally {
    reader.close();
  }
}

function netName(workdir) {
  return path.basename(workdir)
    .replace(/[^A-Za-z0-9_.-]/g, '-')
    .replace(/^[^A-Za-z0-9]+|[^A-Za-z0-9]+$/g, '') || 'workspace';
}

async function learnedLaunchConfig(options, started, workdir) {
  const configPath = options.config
    ? await ensureConfigVisible(options.config, workdir)
    : null;
  return {
    workload: workloadName(options.workload),
    ...(started.roleBinding ? { roleBinding: started.roleBinding } : {}),
    ...(started.pair?.policy ? { servicePairPolicy: started.pair.policy } : {}),
    applicationLaunch: started.applicationLaunch || applicationLaunchOption(options),
    networkInputDigest: options.networkInput?.digest || null,
    networkInputs: options.networkInput?.inputs || [],
    workdir,
    agentHomes: options.agentHomes || { agents: [], mounts: [] },
    agentBaselines: options.agentBaselines || [],
    image: options.image || 'nosh',
    imageReference: started.imageReference || null,
    imageDigest: started.imageDigest,
    name: started.name,
    agentId: options['agent-id'] || started.agentId || started.name,
    roles: profileRoles(options),
    resolvers: normalizeEbpfResolvers(
      started.egress?.resolvers
        || (options.resolver == null
          ? null
          : Array.isArray(options.resolver)
            ? options.resolver
            : [options.resolver])
        || DEFAULT_EBPF_EGRESS_RESOLVERS,
    ),
    configPath,
    configHash: await sha256Path(configPath),
    collab: selectedBoolean(options, 'collab', 'no-collab') === true,
    startApp: selectedBoolean(options, 'start-app', 'no-start-app') ?? options.workload === 'run',
    ...(options.duration == null
      ? {}
      : { observationDurationSeconds: netLearnDuration(options) }),
  };
}

async function launchMismatches(options, stored) {
  const mismatches = [];
  const compare = (label, requested, learned) => {
    if (requested !== undefined && requested !== learned) {
      mismatches.push({ label, requested, learned });
    }
  };
  if (workloadName(options.workload) !== workloadName(stored.workload)) {
    throw new Error('saved profile belongs to another workload; learn this workload first');
  }
  if (options.agents || options['codex-home'] || resourceModes(options)) {
    const homes = resolveAgentHomes({ workload: options.workload, agents: options.agents || 'auto',
      interactiveReview: true,
      user: resolveInvokingUser(), codexHome: options['codex-home'] || process.env.CODEX_HOME,
      workspace: stored.workdir, modes: resourceModes(options) || (() => {
        const policy = stored.agentHomes?.mounts?.find((m) => m.agent === 'codex')?.policy;
        return policy?.modes;
      })() });
    if (!sameAgentMounts(homes.mounts, stored.agentHomes?.mounts)) {
      throw new Error('agent selection or homes changed; learn the dev workload again');
    }
  }
  compare('image', options.image, stored.image);
  if (options['application-launch'] !== undefined) {
    compare('application launch', stableStringify(applicationLaunchOption(options)),
      stableStringify(normalizeApplicationLaunch(stored.applicationLaunch)));
  }
  if (options['application-launch'] !== undefined || options['expected-net-input-digest'] !== undefined) {
    compare('network input composition', options['expected-net-input-digest'] || null,
      stored.networkInputDigest || null);
  }
  compare('name', options.name, stored.name);
  compare('agent-id', options['agent-id'], stored.agentId);
  const requestedRoles = profileRoles(options);
  if (requestedRoles.length && !sameStrings(requestedRoles, stored.roles)) {
    mismatches.push({
      label: 'profile roles',
      requested: requestedRoles.join(','),
      learned: (stored.roles || []).join(','),
    });
  }
  if (options.resolver != null) {
    const requestedResolvers = normalizeEbpfResolvers(
      Array.isArray(options.resolver) ? options.resolver : [options.resolver],
    );
    if (!sameStrings(requestedResolvers, stored.resolvers || [])) {
      mismatches.push({
        label: 'resolvers',
        requested: requestedResolvers.join(','),
        learned: (stored.resolvers || []).join(','),
      });
    }
  }
  compare('config', options.config ? path.resolve(options.config) : undefined, stored.configPath);
  compare(
    'collab',
    selectedBoolean(options, 'collab', 'no-collab'),
    stored.collab,
  );
  compare(
    'start-app',
    selectedBoolean(options, 'start-app', 'no-start-app'),
    stored.startApp,
  );
  if (stored.configPath) {
    let currentHash = null;
    try {
      currentHash = await sha256Path(stored.configPath);
    } catch (error) {
      mismatches.push({
        label: 'config contents',
        requested: error.code === 'ENOENT' ? 'missing' : error.message,
        learned: stored.configHash,
        fatal: true,
      });
    }
    if (currentHash && currentHash !== stored.configHash) {
      mismatches.push({
        label: 'config contents',
        requested: currentHash,
        learned: stored.configHash,
        fatal: true,
      });
    }
  }
  return mismatches;
}

function storedLaunchOptions(stored, workdir, profileDir) {
  return {
    ...(stored.servicePairPolicy ? { servicePairPolicy: stored.servicePairPolicy } : {}),
    workload: workloadName(stored.workload),
    ...(stored.applicationLaunch ? { 'application-launch': JSON.stringify(
      normalizeApplicationLaunch(stored.applicationLaunch)) } : {}),
    ...(stored.networkInputDigest ? { 'expected-net-input-digest': stored.networkInputDigest } : {}),
    agentHomes: stored.agentHomes || { agents: [], mounts: [] },
    mode: null,
    action: 'start',
    image: stored.imageReference || stored.image,
    name: stored.name,
    workdir,
    'agent-id': stored.agentId,
    profile: stored.roles || [],
    resolver: stored.resolvers || DEFAULT_EBPF_EGRESS_RESOLVERS,
    ...(stored.configPath ? { config: stored.configPath } : {}),
    ...(stored.collab ? { collab: true } : { 'no-collab': true }),
    ...(stored.startApp ? { 'start-app': true } : { 'no-start-app': true }),
    ...(profileDir ? { 'profile-dir': profileDir } : {}),
  };
}

async function resolveReplay(options, reference, workdir, dependencies = {}) {
  const stored = reference?.launchConfig;
  if (!stored) {
    throw new Error('remembered network profile has no launch configuration; learn again');
  }
  const inspectImage = dependencies.inspectImage || ((image) => {
      const result = spawnSync('docker', ['--host', `unix://${DEFAULT_DOCKER_SOCKET}`,
        'image', 'inspect', '--format', '{{.Id}}', '--', image], {
        encoding: 'utf8', timeout: 10000, maxBuffer: 64 * 1024,
      });
      if (result.status !== 0 || result.error) {
        throw new Error('could not verify the selected local application image; nothing was launched');
      }
      return result.stdout.trim();
    });
  if (options.services !== undefined) {
    const requested = String(options.services).split(',').sort();
    const learned = stored.servicePairPolicy?.roles.service.services;
    if (!learned || !sameStrings(requested, learned)) {
      throw new Error('selected services changed; relearn and review both roles');
    }
  }
  if (options['service-image'] !== undefined) {
    const expected = stored.servicePairPolicy?.roles.service.imageDigest;
    if (!expected || await inspectImage(options['service-image']) !== expected) {
      throw new Error('selected service image changed; relearn and review both roles');
    }
  }
  if (options['service-pair'] !== undefined) {
    const supplied = JSON.parse(await fs.readFile(path.resolve(options['service-pair']), 'utf8'));
    if (!supplied.policy || !stored.servicePairPolicy
        || servicePairDigest(supplied.policy) !== servicePairDigest(stored.servicePairPolicy)) {
      throw new Error('selected pair policy changed; relearn and review both roles');
    }
  }
  if (options['application-launch'] !== undefined && options.image !== undefined) {
    const currentDigest = await inspectImage(options.image);
    if (!/^sha256:[a-f0-9]{64}$/.test(currentDigest)
      || currentDigest !== stored.imageDigest) {
      throw new Error('selected application image changed; relearn and review this workload');
    }
  }
  const mismatches = await launchMismatches(options, stored);
  if (mismatches.length) {
    const details = mismatches
      .map((entry) => `  ${entry.label}: requested ${entry.requested}; learned ${entry.learned}`)
      .join('\n');
    process.stderr.write(`nosh net: incompatible launch overrides:\n${details}\n`);
    if (options['application-launch'] !== undefined || options['expected-net-input-digest'] !== undefined) {
      throw new Error('application launch settings changed; relearn and review this workload');
    }
    if (mismatches.some((entry) => entry.fatal)) {
      throw new Error('learned configuration changed; run nosh net learn again');
    }
    const confirm = dependencies.confirm || defaultConfirm;
    const replay = await confirm(
      'Discard those overrides and replay the learned settings? [y/N] ',
      dependencies,
    );
    if (!replay) {
      throw new Error('network launch cancelled; relearn with the new settings');
    }
  }
  return storedLaunchOptions(stored, workdir, reference.directory);
}

function assertExactObservationAttachment(started, attached, previous = null) {
  if (attached?.runId !== started.runId || attached.status !== 'running') {
    throw new Error('timed observation revalidation returned a different or stopped run');
  }
  if (
    typeof attached.containerId !== 'string'
    || !/^[a-f0-9]{64}$/i.test(attached.containerId)
    || attached.containerId !== started.containerId
    || (previous && attached.containerId !== previous.containerId)
  ) {
    throw new Error('timed observation revalidation changed container identity');
  }
  for (const field of ['name', 'imageDigest', 'imageReference']) {
    if (
      typeof started[field] === 'string'
      && attached[field] !== started[field]
    ) {
      throw new Error(`timed observation revalidation changed ${field}`);
    }
  }
  if (
    attached.attachment?.validated !== true
    || attached.attachment.containerId !== attached.containerId
    || !Array.isArray(attached.attachment.adapters)
    || attached.attachment.adapters.some(
      (adapter) => adapter?.required !== false && adapter?.ok !== true,
    )
  ) {
    throw new Error('timed observation runner or adapter health was not validated');
  }
  return attached;
}

function normalizeObservationResult(result, durationSeconds) {
  if (result == null || Number.isSafeInteger(result)) {
    const status = result ?? 0;
    if (status < 0 || status > 255) {
      throw new Error('observation wait returned an invalid exit status');
    }
    return {
      status,
      signal: null,
      requestedDurationSeconds: durationSeconds,
      observedDurationMilliseconds: status === 0 ? durationSeconds * 1000 : 0,
      observationComplete: status === 0,
    };
  }
  if (
    typeof result !== 'object'
    || !Number.isSafeInteger(result.status)
    || result.status < 0
    || result.status > 255
    || result.requestedDurationSeconds !== durationSeconds
    || !Number.isSafeInteger(result.observedDurationMilliseconds)
    || result.observedDurationMilliseconds < 0
    || typeof result.observationComplete !== 'boolean'
    || (
      result.observationComplete
      && result.observedDurationMilliseconds < durationSeconds * 1000
    )
    || (!result.observationComplete && result.status === 0)
  ) {
    throw new Error('observation wait returned an invalid result');
  }
  return {
    status: result.status,
    signal: result.signal || null,
    requestedDurationSeconds: durationSeconds,
    observedDurationMilliseconds: result.observedDurationMilliseconds,
    observationComplete: result.observationComplete,
  };
}

export async function executeNetShellRun(request, finalize, options = {}) {
  const client = options.client || new GuardClient();
  const spawnSyncImpl = options.spawnSyncImpl || spawnSync;
  const durationSeconds = options.durationSeconds ?? null;
  if (
    durationSeconds !== null
    && (
      !Number.isSafeInteger(durationSeconds)
      || durationSeconds < 1
      || durationSeconds > 86_400
    )
  ) {
    throw new TypeError('observation duration must be an integer from 1 to 86400');
  }
  const waitForDuration = options.waitForDuration || waitForObservationWindow;
  const signalLifecycle = durationSeconds === null
    ? null
    : createObservationSignalLifecycle(options);
  try {
    const started = await client.startRun(request);
    let shellStatus = 0;
    let shellError = null;
    let attached = false;
    let observation = null;
    try {
      if (durationSeconds !== null && signalLifecycle.status !== null) {
        observation = {
          status: signalLifecycle.status,
          signal: signalLifecycle.signal,
          requestedDurationSeconds: durationSeconds,
          observedDurationMilliseconds: 0,
          observationComplete: false,
        };
        shellStatus = observation.status;
      } else {
        let attachmentResult = await client.action(started.runId, 'attach');
        attached = true;
        if (durationSeconds === null) {
          shellStatus = execGuardedShell(attachmentResult, { spawnSyncImpl,
            applicationLaunch: request.applicationLaunch });
        } else {
          attachmentResult = assertExactObservationAttachment(
            started,
            attachmentResult,
          );
          const revalidate = async () => {
            const checked = await client.action(started.runId, 'attach');
            attachmentResult = assertExactObservationAttachment(
              started,
              checked,
              attachmentResult,
            );
          };
          observation = normalizeObservationResult(
            await waitForDuration(durationSeconds, {
              ...options,
              signalLifecycle,
              revalidate,
            }),
            durationSeconds,
          );
          shellStatus = observation.status;
        }
      }
    } catch (error) {
      shellError = error;
    }

    let stopped;
    if (shellError) {
      try {
        stopped = await client.action(started.runId, 'stop');
      } catch (stopError) {
        const failure = new AggregateError(
          [shellError, stopError],
          `network shell and evidence finalization both failed for run ${started.runId}: `
            + `runtime: ${shellError.message}; finalization: ${stopError.message}`,
        );
        failure.code = 'GUARD_NET_RUNTIME_AND_FINALIZATION_FAILED';
        failure.runId = started.runId;
        throw failure;
      }
    } else {
      stopped = await client.action(started.runId, 'stop');
    }

    if (typeof options.onStopped === 'function') {
      await options.onStopped({ started, stopped, shellStatus, observation });
    }

    if (shellError) {
      const retained = new Error(
        `guarded shell failed: ${shellError.message}; stopped run ${started.runId} retained for diagnostics${
          stopped?.evidenceManifest
            ? ` (${stopped.evidenceManifest})`
            : ''
        }`,
        { cause: shellError },
      );
      retained.code = shellError.code || 'GUARD_NET_SHELL_FAILED';
      retained.runId = started.runId;
      retained.evidenceManifest = stopped?.evidenceManifest || null;
      throw retained;
    }

    if (observation) {
      const mayCommit =
        observation.observationComplete === true
        && observation.status === 0
        && signalLifecycle.status === null
        && signalLifecycle.beginCommit();
      if (!mayCommit) {
        observation = {
          ...observation,
          status: signalLifecycle.status ?? observation.status,
          signal: signalLifecycle.signal || observation.signal,
          observationComplete: false,
        };
        shellStatus = observation.status;
      }
    }
    if (
      attached
      && (!observation || observation.observationComplete === true)
      && typeof finalize === 'function'
    ) {
      await finalize({
        started,
        stopped,
        shellStatus,
        shellError,
        observation,
      });
    }
    const finalStatus = signalLifecycle?.status ?? shellStatus;
    const completed = {
      status: finalStatus,
      started,
      stopped,
      observation: observation
        ? {
            ...observation,
            status: finalStatus,
            signal: signalLifecycle?.signal || observation.signal,
          }
        : null,
    };
    if (observation && observation.observationComplete !== true) {
      return completed;
    }
    await client.action(started.runId, 'rm');
    return completed;
  } finally {
    signalLifecycle?.dispose();
  }
}

function requireEvidenceManifest(stopped) {
  if (typeof stopped?.evidenceManifest !== 'string' || !stopped.evidenceManifest) {
    throw new Error(
      `network evidence was not finalized for ${stopped?.runId || 'the run'}; `
        + 'the stopped run was retained for diagnostics',
    );
  }
  return stopped.evidenceManifest;
}

function bundleReference(bundle, launchConfig, evidenceManifest) {
  return {
    runId: bundle.revision,
    revision: bundle.revision,
    directory: bundle.directory,
    workspaceKey: bundle.workspaceKey,
    imageDigest: bundle.profile?.spec?.target?.imageDigest || launchConfig.imageDigest,
    imageReference: launchConfig.imageReference,
    manifestHash: bundle.manifestHash || null,
    profileHash: bundle.artifacts?.['egress-profile.json'] || null,
    policyHash: bundle.artifacts?.['egress-policy.json'] || bundle.policyHash || null,
    rulesHash: bundle.rulesHash || null,
    evidenceManifestHash:
      bundle.profile?.spec?.evidence?.manifestHash || null,
    evidenceManifest: evidenceManifest || null,
    launchConfig,
    createdAt: bundle.profile?.metadata?.createdAt || new Date().toISOString(),
  };
}

async function policyText(reference) {
  if (!reference?.directory) {
    return null;
  }
  try {
    return await fs.readFile(path.join(reference.directory, 'egress-policy.json'), 'utf8');
  } catch (error) {
    if (error.code === 'ENOENT') {
      return null;
    }
    throw error;
  }
}

function receiptFor(workdir, state) {
  return {
    apiVersion: 'notty.dev/v1alpha1',
    kind: 'NoshEgressProfileReceipt',
    authoritative: false,
    workload: state?.workload || state?.latestCandidate?.launchConfig?.workload || 'dev',
    ...(state?.role ? { role: state.role } : {}),
    workspace: {
      id: state?.workspaceKey || null,
      path: workdir,
    },
    enforcementScope: 'egress-only',
    latestCandidate: state?.latestCandidate || null,
    approved: state?.approved || null,
    audits: state?.audits || [],
    lastLaunch: state?.lastLaunch || null,
    limitations: [
      'outbound policy only',
      'inbound traffic receives baseline isolation but no compiled ingress policy',
      'saved launch settings are replay guidance, not policy authority',
      'this user-owned receipt is never an enforcement authority',
    ],
    updatedAt: new Date().toISOString(),
  };
}

function assertVerifiedReference(reference, verification, kind) {
  if (verification?.ok !== true) {
    throw new Error(`${kind} bundle verification returned no success result`);
  }
  const expected = {
    directory: verification.directory,
    revision: verification.revision,
    workspaceKey: verification.workspaceKey,
    imageDigest: verification.imageDigest,
    policyHash: verification.policyHash,
    manifestHash: verification.manifestHash,
    rulesHash: verification.rulesHash,
    launchConfig: verification.profile?.spec?.launch?.config,
    ...(kind === 'approved'
      ? {
          approvalHash:
            verification.approvalHash
            || verification.approval?.contentHash,
        }
      : {}),
  };
  const mismatches = Object.entries(expected).filter(([field, value]) => {
    if (value == null) return false;
    if (field === 'directory') {
      return path.resolve(reference?.[field] || '') !== path.resolve(value);
    }
    if (field === 'launchConfig') {
      return stableStringify(reference?.[field]) !== stableStringify(value);
    }
    return reference?.[field] !== value;
  });
  if (mismatches.length) {
    throw new Error(
      `${kind} workspace reference does not match its verified bundle: ${
        mismatches.map(([field]) => field).join(', ')
      }`,
    );
  }
  return verification;
}

async function updateNetMirror(registry, workdir, dependencies = {}) {
  const state = await registry.readWorkspace(workdir);
  if (!state) {
    return null;
  }
  const writer = dependencies.mirrorWriter || writeInvokingUserMirror;
  try {
    return await writer({
      workdir,
      receipt: receiptFor(workdir, state),
      candidatePolicy: await policyText(state.latestCandidate),
      approvedPolicy: await policyText(state.approved),
      ...(dependencies.reviewCandidate
        ? { reviewCandidate: dependencies.reviewCandidate }
        : {}),
    }, dependencies);
  } catch (error) {
    if (dependencies.requireMirror) {
      throw error;
    }
    process.stderr.write(
      `nosh net: warning: ${error.message}; run sudo nosh net status --repair\n`,
    );
    return null;
  }
}

async function readReviewCandidateSources(
  reference,
  stopped,
  evidenceManifestPath,
  dependencies = {},
) {
  if (dependencies.reviewCandidateSources) {
    return dependencies.reviewCandidateSources({
      reference,
      stopped,
      evidenceManifestPath,
    });
  }
  const returnedTargetContext = stopped?.egress?.targetContextPath || '';
  const targetContextPath = path.resolve(returnedTargetContext);
  const evidenceDirectory = path.dirname(path.resolve(evidenceManifestPath));
  if (
    !path.isAbsolute(returnedTargetContext)
    || path.basename(targetContextPath) !== 'guard-ebpf-target-context.json'
    || path.dirname(targetContextPath) !== evidenceDirectory
  ) {
    throw new Error(
      'stopped egress run did not return its exact Guard eBPF target context',
    );
  }
  const expectedUid = (dependencies.geteuid || process.geteuid)?.();
  const readJson = dependencies.readTrustedJson || readTrustedJson;
  const sources = await Promise.all([
    ['profileSource', path.join(reference.directory, 'egress-profile.json')],
    ['policySource', path.join(reference.directory, 'egress-policy.json')],
    ['manifestSource', path.join(reference.directory, 'manifest.json')],
    ['targetContextSource', targetContextPath],
  ].map(async ([field, sourcePath]) => {
    const trusted = await readJson(sourcePath, {
      expectedUid,
      maximumBytes: 16 * 1024 * 1024,
    });
    return [field, trusted.content.toString('utf8')];
  }));
  return Object.fromEntries(sources);
}

function auditWouldDeny(manifest) {
  return Number(
    manifest?.egressEvaluation?.wouldDenyCount ??
      manifest?.auditEvaluation?.backends?.network?.wouldDenyCount ??
      0,
  );
}

function auditDnsWouldDeny(manifest) {
  return Number(manifest?.egressEvaluation?.dnsWouldDenyCount ?? 0);
}

function auditDenied(manifest) {
  return Number(manifest?.egressEvaluation?.deniedCount ?? 0);
}

function displayRule(rule) {
  const ports = Array.isArray(rule.ports) && rule.ports.length
    ? `:${rule.ports.join(',')}`
    : '';
  return `${rule.protocol} ${rule.destination}${ports}`;
}

function displayRules(verification, previous = null) {
  const lines = (verification.rules || []).map((rule) => {
    return `  ${displayRule(rule)}`;
  });
  const previousRules = new Map(
    (previous?.rules || []).map((rule) => [JSON.stringify(rule), rule]),
  );
  const currentRules = new Map(
    (verification.rules || []).map((rule) => [JSON.stringify(rule), rule]),
  );
  const additions = [...currentRules]
    .filter(([key]) => !previousRules.has(key))
    .map(([, rule]) => `  + ${displayRule(rule)}`);
  const removals = [...previousRules]
    .filter(([key]) => !currentRules.has(key))
    .map(([, rule]) => `  - ${displayRule(rule)}`);
  const changes = previous
    ? [
        `Changes from approved ${previous.revision}:`,
        ...(
          additions.length || removals.length
            ? [...additions, ...removals]
            : ['  (no rule changes)']
        ),
      ]
    : [];
  const unresolved = verification.policy?.spec?.unresolvedObservations || [];
  const unresolvedLines = unresolved.slice(0, 10).map((observation) =>
    `    - ${observation.reason || 'unresolved network observation'}`,
  );
  const wildcardRules = (verification.rules || []).filter((rule) =>
    String(rule.destination || '').startsWith('*.'),
  );
  process.stderr.write(
    [
      `Outbound policy ${verification.revision}:`,
      ...(lines.length ? lines : ['  (empty: all outbound traffic will be denied)']),
      ...changes,
      ...(unresolved.length
        ? [
            `  warning: ${unresolved.length} unresolved observation(s):`,
            ...unresolvedLines,
            ...(unresolved.length > unresolvedLines.length
              ? [`    - ... ${unresolved.length - unresolvedLines.length} more`]
              : []),
          ]
        : []),
      ...(wildcardRules.length
        ? ['  warning: wildcard rules match exactly one DNS label']
        : []),
      '  limitation: ingress policy is not enforced',
      '  limitation: saved launch settings are replay guidance, not policy authority',
      '',
    ].join('\n'),
  );
}

function humanNetStatus(receipt) {
  const candidate = receipt.latestCandidate;
  const approved = receipt.approved;
  const lastProfile = [approved, candidate].find(
    (reference) =>
      reference?.revision && reference.revision === receipt.lastLaunch?.revision,
  );
  const launch = candidate?.launchConfig || approved?.launchConfig || {};
  const audits = Array.isArray(receipt.audits)
    ? receipt.audits.filter(
        (audit) => !candidate?.revision || audit.revision === candidate.revision,
      )
    : [];
  const completeAudits = audits.filter((audit) => audit.complete === true);
  const wouldDeny = audits.reduce(
    (total, audit) => total + Number(audit.wouldDenyCount || 0),
    0,
  );
  const dnsWouldDeny = audits.reduce(
    (total, audit) => total + Number(audit.dnsWouldDenyCount || 0),
    0,
  );
  const denied = audits.reduce(
    (total, audit) => total + Number(audit.deniedCount || 0),
    0,
  );
  return [
    `Workspace: ${receipt.workspace?.path || 'unknown'}`,
    `Workload: ${receipt.workload || 'dev'}`,
    `Scope: ${receipt.enforcementScope || 'egress-only'}`,
    `Candidate: ${candidate?.revision || 'none'}`,
    `Approved: ${approved?.revision || 'none'}`,
    `Applied for future runs: ${receipt.activation?.learnRevision || (receipt.activation ? receipt.activation.leafBundleDigest : 'none (or not checked in user mirror)')}`,
    `Image: ${candidate?.imageDigest || approved?.imageDigest || 'unknown'}`,
    `Learned roles: ${launch.roles?.length ? launch.roles.join(', ') : 'none'}`,
    `Agent homes: ${launch.agentHomes?.agents?.join(', ') || 'none'}`,
    `Agent baselines: ${launch.agentBaselines?.map((entry) => `${entry.agent}@${entry.revision}`).join(', ') || 'none'}`,
    `Learned collab/start-app: ${Boolean(launch.collab)}/${Boolean(launch.startApp)}`,
    `Learned observation: ${
      Number.isSafeInteger(launch.observationDurationSeconds)
        ? `${launch.observationDurationSeconds}s headless window`
        : 'interactive shell'
    }`,
    `Candidate audits: ${completeAudits.length}/${audits.length} complete, ${wouldDeny} network would-deny, ${dnsWouldDeny} DNS would-deny, ${denied} invariant deny decision(s)`,
    `Last launch: ${receipt.lastLaunch?.mode || 'none'}${
      receipt.lastLaunch?.revision ? ` (${receipt.lastLaunch.revision})` : ''
    }${receipt.lastLaunch?.runId ? `, run ${receipt.lastLaunch.runId}` : ''}`,
    `Last profile bundle: ${
      receipt.lastLaunch?.profileDirectory
      || lastProfile?.directory
      || 'none'
    }`,
    `Authoritative integrity: ${
      receipt.integrity?.ok === true
        ? 'verified'
        : receipt.integrity?.ok === false
          ? 'FAILED'
          : 'not checked (user receipt)'
    }`,
    'Ingress policy: not enforced (baseline isolation only)',
  ].join('\n');
}

async function authoritativeIntegrity(state, workdir, options, dependencies) {
  const checks = {};
  const failures = [];
  for (const [label, reference, verifier] of [
    [
      'candidate',
      state.latestCandidate,
      dependencies.verifyCandidate || verifyEgressCandidateBundle,
    ],
    [
      'approved',
      state.approved,
      dependencies.verifyApproval || verifyEgressApprovalBundle,
    ],
  ]) {
    if (!reference) {
      checks[label] = { present: false, ok: true };
      continue;
    }
    try {
      const verified = await verifier(reference.directory, {
        trustedRoot: netTrustedRoot(options),
        workdir,
      });
      assertVerifiedReference(reference, verified, label);
      checks[label] = {
        present: true,
        ok: verified?.ok === true,
        revision: reference.revision,
      };
    } catch (error) {
      checks[label] = {
        present: true,
        ok: false,
        revision: reference.revision,
        error: error.message,
      };
      failures.push(`${label}: ${error.message}`);
    }
  }
  return { ok: failures.length === 0, checks, failures };
}

async function learnPairServiceCandidate({ options, requestOptions, started, stopped, workdir, dependencies }) {
  if (!stopped || stopped.runId !== started.runId || stopped.pair?.role !== 'service'
      || stopped.pair.pairId !== started.pair?.pairId) {
    throw new Error('service-pair learning requires the exact stopped service evidence');
  }
  const evidenceManifestPath = requireEvidenceManifest(stopped);
  const manifest = JSON.parse(await fs.readFile(evidenceManifestPath, 'utf8'));
  if (manifest.complete !== true) throw new Error('service-role network evidence is incomplete; both runs are retained');
  const compiler = await import('../../guard/index.js');
  const loaded = await (dependencies.loadEvidenceInputs || compiler.loadEvidenceInputs)([evidenceManifestPath]);
  const network = (dependencies.compileNetworkArtifact || compiler.compileNetworkArtifact)(loaded.records, {
    name: `${path.basename(workdir)}-service`, runProvenance: loaded.runProvenance, ingestion: loaded.ingestion,
  });
  const serviceOptions = { ...requestOptions, image: started.imageDigest, config: null,
    'application-launch': undefined, agentHomes: { agents: [], mounts: [] }, agentBaselines: [],
    networkInput: null, 'start-app': false, 'no-start-app': true,
    collab: started.pair.policy.roles.service.services.includes('collab'),
  };
  const launchConfig = await learnedLaunchConfig(serviceOptions, started, workdir);
  const bundle = await (dependencies.createCandidate || createEgressCandidateBundle)({
    stateDir: netStateDir(options), workdir, runId: stopped.runId,
    imageDigest: stopped.imageDigest, imageReference: stopped.imageReference,
    evidenceManifestPath, rules: network.spec?.egress || [],
    unresolvedObservations: (network.spec?.unresolvedObservations || []).filter(entry => entry.direction !== 'ingress'),
    launchConfig,
  });
  const reference = bundleReference(bundle, launchConfig, evidenceManifestPath);
  const registry = dependencies.serviceRegistry || netRegistry({ ...options, role: 'service' });
  if (bundle.registryRegistered !== true) await registry.setLatestCandidate(workdir, reference);
  await registry.recordLastLaunch(workdir, { mode: 'egress-learn', revision: reference.revision,
    profileDirectory: reference.directory, runId: stopped.runId, at: new Date().toISOString() });
  const reviewCandidate = await readReviewCandidateSources(reference, stopped, evidenceManifestPath, dependencies);
  const mirrorDirectory = await updateNetMirror(registry, workdir, { ...dependencies, requireMirror: true, reviewCandidate });
  const reviewDirectory = reviewCandidateDirectory(mirrorDirectory, reference.workspaceKey, reference.revision);
  return { runId: stopped.runId, role: 'service', revision: reference.revision,
    imageDigest: reference.imageDigest, profileDirectory: reference.directory,
    mirrorDirectory, reviewCandidateDirectory: reviewDirectory,
    reviewTargetContext: path.join(reviewDirectory, 'guard-ebpf-target-context.json'),
    evidenceManifest: evidenceManifestPath, roleBinding: started.roleBinding };
}

async function commandNetLearn(options, dependencies = {}, durationSeconds = null) {
  const workdir = await canonicalWorkspace(options.workdir || process.cwd());
  const key = await workspaceKey(workdir);
  const registry = dependencies.registry || netRegistry(options);
  await registry.initialize();
  const requestOptions = {
    ...options,
    mode: 'egress-learn',
    action: 'start',
    image: options.image || 'nosh',
    name: options.name || netName(workdir),
    workdir,
  };
  const request = await runRequest(requestOptions);
  requestOptions.agentBaselines = await readAgentBaselines(options['agent-baseline'] || [], {
    workload: options.workload, agents: requestOptions.agentHomes.agents, uid: resolveInvokingUser().uid,
  });
  requestOptions.networkInput = options['net-input']
    ? await readNetworkInput(options['net-input'], { uid: resolveInvokingUser().uid }) : null;
  let learnedResult = null;
  let captureStatus = 0;
  const captureStopped = ['mitmproxy', 'burp'].includes(request.httpCapture)
    ? async ({ started, stopped, observation }) => {
        const capture = { ...stopped.httpCapture, runId: stopped.httpCapture?.captureId || stopped.runId };
        captureStatus = capture.status === 'failed' || (request.httpCapture !== 'burp' && !capture.flowPath) ? 1 : 0;
        if (request.httpCapture !== 'burp' && capture.flowPath && capture.metadataPath) {
          await (dependencies.registerHttpCapture || registerHttpCapture)(capture);
        }
        learnedResult = {
          apiVersion: 'notty.dev/v1alpha1', kind: 'NoshEgressCaptureResult',
          runId: stopped.runId, imageDigest: stopped.imageDigest || started.imageDigest,
          evidenceManifest: stopped.evidenceManifest || null, httpCapture: capture,
          policyEligible: false, durationSeconds,
          observedDurationMilliseconds: observation?.observedDurationMilliseconds ?? null,
          observationComplete: observation?.observationComplete ?? null,
        };
        process.stderr.write(`nosh net: diagnostic HTTPS capture ${stopped.runId}; no policy candidate was created\n`);
        process.stderr.write(`Inspect private traffic: sudo nosh capture open ${capture.runId}\n`);
      }
    : null;
  const result = await executeNetShellRun(
    request,
    async ({ started, stopped, observation }) => {
      if (durationSeconds !== null && observation?.observationComplete !== true) {
        return;
      }
      const evidenceManifestPath = requireEvidenceManifest(stopped);
      if (['mitmproxy', 'burp'].includes(request.httpCapture)) return;
      const evidenceManifest = JSON.parse(
        await fs.readFile(evidenceManifestPath, 'utf8'),
      );
      if (evidenceManifest.complete !== true) {
        throw new Error(
          `network evidence is incomplete: ${evidenceManifestPath}; stopped run retained`,
        );
      }
      const compiler = await import('../../guard/index.js');
      const loadEvidence = dependencies.loadEvidenceInputs || compiler.loadEvidenceInputs;
      const compileNetwork = dependencies.compileNetworkArtifact || compiler.compileNetworkArtifact;
      const loaded = await loadEvidence([evidenceManifestPath]);
      const policy = compileNetwork(loaded.records, {
        name: `${path.basename(workdir)}-${key.slice(0, 12)}`,
        runProvenance: loaded.runProvenance,
        ingestion: loaded.ingestion,
      });
      const launchConfig = await learnedLaunchConfig(requestOptions, started, workdir);
      const createCandidate = dependencies.createCandidate || createEgressCandidateBundle;
      const bundle = await createCandidate({
        stateDir: netStateDir(options),
        workdir,
        runId: stopped.runId,
        imageDigest: stopped.imageDigest || started.imageDigest,
        imageReference: stopped.imageReference || started.imageReference,
        evidenceManifestPath,
        rules: composeNetworkInput(composeAgentBaselines(policy.spec?.egress || [],
          requestOptions.agentBaselines, launchConfig.imageDigest), requestOptions.networkInput),
        unresolvedObservations: (policy.spec?.unresolvedObservations || [])
          .filter((entry) => entry.direction !== 'ingress'),
        launchConfig,
      });
      const reference = bundleReference(bundle, launchConfig, evidenceManifestPath);
      if (bundle.registryRegistered !== true) {
        await registry.setLatestCandidate(workdir, reference);
      }
      await registry.recordLastLaunch(workdir, {
        mode: 'egress-learn',
        revision: reference.revision,
        profileDirectory: reference.directory,
        runId: stopped.runId,
        at: new Date().toISOString(),
      });
      const reviewCandidate = (options.json || options['review-output'])
        ? await readReviewCandidateSources(
            reference,
            stopped,
            evidenceManifestPath,
            dependencies,
          )
        : null;
      const mirrorDirectory = await updateNetMirror(registry, workdir, {
        ...dependencies,
        requireMirror: Boolean(options.json || options['review-output']) || dependencies.requireMirror,
        ...(reviewCandidate ? { reviewCandidate } : {}),
      });
      const authoritativePolicy = path.join(
        reference.directory,
        'egress-policy.json',
      );
      const mirrorPolicy = typeof mirrorDirectory === 'string'
        ? path.join(mirrorDirectory, 'candidate-egress-policy.json')
        : null;
      const exportedReviewCandidate = reviewCandidate && mirrorDirectory
        ? reviewCandidateDirectory(
            mirrorDirectory,
            reference.workspaceKey,
            reference.revision,
          )
        : null;
      const exportedTargetContext = exportedReviewCandidate
        ? path.join(
            exportedReviewCandidate,
            'guard-ebpf-target-context.json',
          )
        : null;
      learnedResult = {
        apiVersion: 'notty.dev/v1alpha1',
        kind: 'NoshEgressLearnResult',
        runId: stopped.runId,
        revision: reference.revision,
        imageDigest: reference.imageDigest,
        imageReference: reference.imageReference,
        profileDirectory: reference.directory,
        mirrorDirectory,
        authoritativePolicy,
        mirrorPolicy,
        candidatePolicy: mirrorPolicy,
        reviewCandidateDirectory: exportedReviewCandidate,
        reviewTargetContext: exportedTargetContext,
        evidenceManifest: evidenceManifestPath,
        durationSeconds,
        requestedDurationSeconds: durationSeconds,
        observedDurationMilliseconds:
          observation?.observedDurationMilliseconds ?? null,
        observationComplete:
          durationSeconds === null ? null : observation?.observationComplete === true,
        policyHash: reference.policyHash,
        profileHash: reference.profileHash,
        manifestHash: reference.manifestHash,
      };
      if (started.pairService) {
        learnedResult.service = await learnPairServiceCandidate({
          options, requestOptions, started: started.pairService, stopped: stopped.pairService,
          workdir, dependencies,
        });
        learnedResult.pairPolicy = started.pair.policy;
      }
      if (options.json) {
        if (
          learnedResult.runId !== learnedResult.revision
          || typeof learnedResult.runId !== 'string'
          || !learnedResult.runId
          || /[\0\r\n]/.test(learnedResult.runId)
          || typeof learnedResult.profileDirectory !== 'string'
          || !path.isAbsolute(learnedResult.profileDirectory)
          || typeof learnedResult.evidenceManifest !== 'string'
          || !path.isAbsolute(learnedResult.evidenceManifest)
          || typeof learnedResult.authoritativePolicy !== 'string'
          || learnedResult.authoritativePolicy
            !== path.join(learnedResult.profileDirectory, 'egress-policy.json')
          || typeof learnedResult.mirrorPolicy !== 'string'
          || learnedResult.mirrorPolicy
            !== path.join(
              learnedResult.mirrorDirectory || '',
              'candidate-egress-policy.json',
            )
          || typeof learnedResult.reviewCandidateDirectory !== 'string'
          || !path.isAbsolute(learnedResult.reviewCandidateDirectory)
          || typeof learnedResult.reviewTargetContext !== 'string'
          || learnedResult.reviewTargetContext !== path.join(
            learnedResult.reviewCandidateDirectory,
            'guard-ebpf-target-context.json',
          )
        ) {
          throw new Error('learned network result has invalid identity or paths');
        }
        for (const [label, value] of [
          ['policyHash', learnedResult.policyHash],
          ['profileHash', learnedResult.profileHash],
          ['manifestHash', learnedResult.manifestHash],
          ['imageDigest', learnedResult.imageDigest],
        ]) {
          if (!/^sha256:[a-f0-9]{64}$/.test(value || '')) {
            throw new Error(`learned network result is missing exact ${label}`);
          }
        }
        if (
          typeof learnedResult.mirrorDirectory !== 'string'
          || !path.isAbsolute(learnedResult.mirrorDirectory)
          || typeof learnedResult.mirrorPolicy !== 'string'
        ) {
          throw new Error('learned network result is missing its user mirror');
        }
      }
      process.stderr.write(
        `nosh net: learned ${reference.revision}; reopen with nosh net review --revision ${reference.revision}\n`,
      );
    },
    {
      client: guardClientForOptions(options),
      ...dependencies,
      durationSeconds,
      ...(captureStopped ? { onStopped: captureStopped } : {}),
    },
  );
  if (durationSeconds !== null && result.observation?.observationComplete !== true) {
    process.stderr.write(
      `nosh net: timed observation ended before ${durationSeconds} seconds; `
        + `no candidate was created and stopped run ${result.started.runId} `
        + 'was retained for diagnostics\n',
    );
    if (options.json && learnedResult) (dependencies.print || printJson)(learnedResult);
    return result.status || 1;
  }
  if (options.json) {
    if (!learnedResult) {
      throw new Error('network learning completed without a structured result');
    }
    (dependencies.print || printJson)(learnedResult);
  }
  return result.status || captureStatus;
}

async function currentReference(registry, workdir, kind, revision) {
  const state = await registry.readWorkspace(workdir);
  const reference = state?.[kind] || null;
  if (!reference) {
    throw new Error(
      kind === 'approved'
        ? 'this workspace has no approved outbound policy'
        : 'this workspace has no learned outbound policy; run nosh net learn',
    );
  }
  if (revision && reference.revision !== revision) {
    throw new Error(
      `revision ${revision} is not the workspace's current ${kind} revision`,
    );
  }
  return { state, reference };
}

async function commandNetAudit(options, dependencies = {}) {
  const workdir = await canonicalWorkspace(options.workdir || process.cwd());
  const registry = dependencies.registry || netRegistry(options);
  await registry.initialize();
  const { reference } = await currentReference(
    registry,
    workdir,
    'latestCandidate',
    null,
  );
  const verifyCandidate = dependencies.verifyCandidate || verifyEgressCandidateBundle;
  const verification = await verifyCandidate(reference.directory, {
    trustedRoot: netTrustedRoot(options),
    workdir,
  });
  assertVerifiedReference(reference, verification, 'candidate');
  const replay = await resolveReplay(options, reference, workdir, dependencies);
  const request = await runRequest({ ...replay, 'tool-mode': options['tool-mode'], mode: 'egress-audit' });
  await populatePairAdmission(request, options, dependencies);
  const result = await executeNetShellRun(
    request,
    async ({ stopped }) => {
      const evidenceManifestPath = requireEvidenceManifest(stopped);
      const manifest = JSON.parse(await fs.readFile(evidenceManifestPath, 'utf8'));
      await registry.recordAudit(workdir, {
        revision: reference.revision,
        runId: stopped.runId,
        evidenceManifest: evidenceManifestPath,
        complete:
          manifest.complete === true
          && manifest.egressEvaluation?.complete === true,
        wouldDenyCount: auditWouldDeny(manifest),
        dnsWouldDenyCount: auditDnsWouldDeny(manifest),
        deniedCount: auditDenied(manifest),
        at: new Date().toISOString(),
      });
      await registry.recordLastLaunch(workdir, {
        mode: 'egress-audit',
        revision: reference.revision,
        profileDirectory: reference.directory,
        runId: stopped.runId,
        at: new Date().toISOString(),
      });
      await updateNetMirror(registry, workdir, dependencies);
    },
    { client: guardClientForOptions(options), ...dependencies },
  );
  return result.status;
}

async function commandNetApprove(options, dependencies = {}) {
  const workdir = await canonicalWorkspace(options.workdir || process.cwd());
  const registry = dependencies.registry || netRegistry(options);
  await registry.initialize();
  const { state, reference } = await currentReference(
    registry,
    workdir,
    'latestCandidate',
    options.revision,
  );
  const verifyCandidate = dependencies.verifyCandidate || verifyEgressCandidateBundle;
  const verification = await verifyCandidate(reference.directory, {
    trustedRoot: netTrustedRoot(options),
    workdir,
  });
  assertVerifiedReference(reference, verification, 'candidate');
  if (state.approved?.directory === reference.directory) {
    throw new Error(`outbound policy ${reference.revision} is already approved`);
  }
  const verifyApproval = dependencies.verifyApproval || verifyEgressApprovalBundle;
  let existingApproval = null;
  try {
    existingApproval = await verifyApproval(reference.directory, {
      trustedRoot: netTrustedRoot(options),
      workdir,
    });
  } catch (error) {
    if (error.code !== 'ENOENT') {
      throw error;
    }
  }
  if (
    existingApproval?.approval
    && /^sha256:[a-f0-9]{64}$/.test(
      existingApproval.approvalHash
        || existingApproval.approval.contentHash
        || '',
    )
  ) {
    const recoveredReference = {
      ...reference,
      revision: existingApproval.revision,
      approvalHash:
        existingApproval.approvalHash || existingApproval.approval?.contentHash,
      approvedAt: existingApproval.approval?.approvedAt,
      reviewer: existingApproval.approval?.reviewer,
    };
    await registry.setApproved(workdir, recoveredReference);
    await updateNetMirror(registry, workdir, dependencies);
    printJson({ approved: recoveredReference, recovered: true });
    return 0;
  }
  let previous = null;
  if (state.approved) {
    previous = await verifyApproval(state.approved.directory, {
      trustedRoot: netTrustedRoot(options),
      workdir,
    });
    assertVerifiedReference(state.approved, previous, 'approved');
  }
  displayRules(verification, previous);
  const interactive = dependencies.interactive == null
    ? interactiveTerminal(dependencies.streams || process)
    : Boolean(dependencies.interactive);
  let reviewer = options.reviewer;
  if (!reviewer && interactive) {
    reviewer = (dependencies.invokingUser || resolveInvokingUser()).username;
  }
  if (!interactive && (!options.yes || !reviewer)) {
    throw new Error('non-interactive approval requires --yes and --reviewer');
  }
  if (!options.yes) {
    const confirm = dependencies.confirm || defaultConfirm;
    if (!await confirm('Approve this egress-only policy? [y/N] ', dependencies)) {
      throw new Error('network policy approval cancelled');
    }
  }
  const approveCandidate = dependencies.approveCandidate || approveEgressCandidateBundle;
  const approval = await approveCandidate(reference.directory, {
    trustedRoot: netTrustedRoot(options),
    reviewer,
    revision: reference.revision,
    workdir,
  });
  const approvedReference = {
    ...reference,
    approvalHash: approval.contentHash,
    approvedAt: approval.approvedAt,
    reviewer: approval.reviewer,
  };
  if (approval.registryRegistered !== true) {
    await registry.setApproved(workdir, approvedReference);
  }
  await updateNetMirror(registry, workdir, dependencies);
  printJson({ approved: approvedReference });
  return 0;
}

async function activeNetworkDeployment(options, dependencies) {
  if (dependencies.readActiveDeployment) return dependencies.readActiveDeployment();
  const store = new EbpfActivationStore({ stateDir: netStateDir(options), workload: options.workload, role: options.role,
    workspaceKey: await workspaceKey(options.workdir || process.cwd()) });
  try { return (await store.readState()).current; }
  catch (error) { if (error.code === 'ENOENT') return null; throw error; }
}

async function populatePairAdmission(request, options, dependencies = {}) {
  if (!request.servicePair) return;
  const policy = request.servicePair.policy;
  if (!policy) throw new Error('audit/enforce requires learned service-pair policy metadata; learn both roles first');
  const pairDigest = servicePairDigest(policy);
  if (request.mode === 'egress-audit') {
    const registry = dependencies.serviceRegistry || netRegistry({ ...options, role: 'service' });
    const state = await registry.readWorkspace(request.workdir);
    const reference = state?.latestCandidate;
    if (!reference) throw new Error('service-role candidate is missing; provide a complete paired learning result');
    assertRoleBinding(reference.launchConfig?.roleBinding, { role: 'service', pairDigest });
    request.servicePair.profiles = { workload: request.profileDir, service: reference.directory,
      ...(request.servicePair.profiles || {}) };
  } else if (request.mode === 'egress-enforce') {
    const deployments = {};
    for (const role of ['workload', 'service']) {
      const active = await activeNetworkDeployment({ ...options, workdir: request.workdir, role },
        dependencies.readRoleDeployment ? { readActiveDeployment: () => dependencies.readRoleDeployment(role) } : {});
      if (!active) throw new Error(`signed ${role} deployment is missing; provide and activate the reviewed role policy`);
      assertRoleBinding(active.roleBinding, { role, pairDigest });
      deployments[role] = active.leafBundleDigest;
    }
    request.servicePair.deployments = { ...deployments, ...(request.servicePair.deployments || {}) };
  }
}

async function commandNetEnforce(options, dependencies = {}) {
  const workdir = await canonicalWorkspace(options.workdir || process.cwd());
  const registry = dependencies.registry || netRegistry(options);
  await registry.initialize();
  const state = await registry.readWorkspace(workdir);
  const active = await activeNetworkDeployment({ ...options,
    role: state?.latestCandidate?.launchConfig?.roleBinding?.role || options.role }, dependencies);
  if (options['expected-deployment'] && (
    !/^sha256:[a-f0-9]{64}$/.test(options['expected-deployment'])
    || active?.leafBundleDigest !== options['expected-deployment']
  )) {
    throw new Error('The applied deployment changed. Run nosh again to confirm the current policy.');
  }
  if (active && active.workspaceKey !== await workspaceKey(workdir)) {
    throw new Error('The active policy belongs to another workspace. Apply this workspace\'s saved profile first.');
  }
  const reference = active?.launchReference || state?.latestCandidate;
  if (!reference) {
    throw new Error(
      'this workspace has no learned launch settings; run nosh net learn before signed activation',
    );
  }
  if (options.revision && options.revision !== reference.revision) {
    throw new Error(
      `revision ${options.revision} is not the applied launch-settings revision ${reference.revision}`,
    );
  }
  const verifyCandidate = dependencies.verifyCandidate || verifyEgressCandidateBundle;
  const verification = await verifyCandidate(reference.directory, {
    trustedRoot: netTrustedRoot(options),
    workdir,
  });
  assertVerifiedReference(reference, verification, 'candidate');
  const replay = await resolveReplay(options, reference, workdir, dependencies);
  // The candidate is consulted only for its verified launch configuration.
  // A caller-selected or legacy locally approved profile must never cross the
  // Guard boundary for egress-enforce; the root activation store is the sole
  // policy authority.
  delete replay['profile-dir'];
  const request = await runRequest({ ...replay, 'tool-mode': options['tool-mode'], mode: 'egress-enforce' });
  await populatePairAdmission(request, options, dependencies);
  if (options['expected-deployment']) {
    request.expectedDeploymentDigest = options['expected-deployment'];
  }
  const interactive = dependencies.interactive == null
    ? interactiveTerminal(dependencies.streams || process)
    : Boolean(dependencies.interactive);
  if (!interactive) {
    const client = dependencies.client || guardClientForOptions(options);
    const started = await client.startRun(request);
    try {
      await registry.recordLastLaunch(workdir, {
        mode: 'egress-enforce',
        revision: reference.revision,
        activationRevision: started.profileRevision || null,
        launchCandidateRevision: reference.revision,
        profileDirectory: null,
        runId: started.runId,
        status: 'running',
        at: new Date().toISOString(),
      });
      await updateNetMirror(registry, workdir, dependencies);
    } catch (recordError) {
      try {
        await client.action(started.runId, 'stop');
      } catch (stopError) {
        throw new AggregateError(
          [recordError, stopError],
          'network launch registration failed and the runner could not be stopped',
        );
      }
      throw recordError;
    }
    (dependencies.print || printJson)(started);
    return 0;
  }
  const result = await executeNetShellRun(
    request,
    async ({ stopped }) => {
      const evidenceManifestPath = requireEvidenceManifest(stopped);
      await registry.recordLastLaunch(workdir, {
        mode: 'egress-enforce',
        revision: reference.revision,
        activationRevision: stopped.profileRevision || null,
        launchCandidateRevision: reference.revision,
        profileDirectory: null,
        runId: stopped.runId,
        evidenceManifest: evidenceManifestPath,
        at: new Date().toISOString(),
      });
      await updateNetMirror(registry, workdir, dependencies);
    },
    { client: guardClientForOptions(options), ...dependencies },
  );
  return result.status;
}

async function commandNetStatus(options, dependencies = {}) {
  const workdir = await canonicalWorkspace(options.workdir || process.cwd());
  const geteuid = dependencies.geteuid || process.geteuid;
  const isRoot = typeof geteuid !== 'function' || geteuid() === 0;
  let receipt;
  let status = 0;
  if (isRoot) {
    const registry = dependencies.registry || netRegistry(options);
    await registry.initialize();
    const state = await registry.readWorkspace(workdir);
    if (!state) {
      throw new Error('this workspace has no learned outbound policy');
    }
    const integrity = await authoritativeIntegrity(
      state,
      workdir,
      options,
      dependencies,
    );
    const active = await activeNetworkDeployment(options, dependencies);
    receipt = { ...receiptFor(workdir, state), integrity,
      activation: active?.workspaceKey === await workspaceKey(workdir) ? {
        activatedAt: active.activatedAt, leafBundleDigest: active.leafBundleDigest,
        imageDigest: active.imageDigest, learnRevision: active.launchReference?.revision || null,
      } : null };
    status = integrity.ok ? 0 : 1;
    if (options.repair) {
      if (!integrity.ok) {
        throw new Error(
          `cannot repair a mirror from failed authoritative state: ${integrity.failures.join('; ')}`,
        );
      }
      await updateNetMirror(registry, workdir, {
        ...dependencies,
        requireMirror: true,
      });
    }
  } else {
    if (options.repair) {
      throw new Error('nosh net status --repair requires root');
    }
    const readMirror = dependencies.readMirror || readCurrentUserMirror;
    ({ receipt } = await readMirror(workdir, { ...dependencies, workload: options.workload, role: options.role }));
  }
  if (options.json) {
    printJson(receipt);
  } else {
    process.stdout.write(`${humanNetStatus(receipt)}\n`);
  }
  return status;
}

export async function executeNetCommand(subcommand, options, dependencies = {}) {
  options = { ...options, workload: workloadName(options.workload || 'dev') };
  if (options['http-capture'] != null
      && (subcommand !== 'learn' || !['none', 'mitmproxy', 'burp'].includes(options['http-capture']))) {
    throw new TypeError('--http-capture is supported only by net learn and must be none, mitmproxy, or burp');
  }
  if (options['expected-net-input-digest'] != null
    && !/^sha256:[a-f0-9]{64}$/.test(options['expected-net-input-digest'])) {
    throw new TypeError('--expected-net-input-digest requires a SHA-256 digest');
  }
  if (subcommand === 'learn' && options['expected-net-input-digest']) {
    throw new Error('learn accepts --net-input; expected input digests are for audit/enforce');
  }
  applicationLaunchOption(options);
  if (subcommand !== 'learn' && options.duration != null) {
    throw new TypeError('--duration is supported only by nosh net learn');
  }
  if (options.workload !== 'dev' && (options['agent-baseline']?.length || options['codex-home'] || (options.agents && options.agents !== 'none'))) {
    throw new Error('agent options require the dev workload');
  }
  const durationSeconds = subcommand === 'learn'
    ? netLearnDuration(options)
    : null;
  if (subcommand === 'learn' && options.json && durationSeconds === null) {
    throw new TypeError('nosh net learn --json requires --duration');
  }
  if (options['dry-run']) {
    (dependencies.print || printJson)({
      dryRun: true,
      command: `net ${subcommand}`,
      workdir: path.resolve(options.workdir || process.cwd()),
      workload: options.workload,
      scope: 'egress-only',
      ...(options['http-capture'] == null ? {} : { httpCapture: options['http-capture'] }),
      ...(options.resolver == null
        ? {}
        : {
            resolvers: normalizeEbpfResolvers(
              Array.isArray(options.resolver)
                ? options.resolver
                : [options.resolver],
            ),
          }),
      ...(durationSeconds === null ? {} : { durationSeconds }),
    });
    return 0;
  }
  if (subcommand !== 'status') {
    assertRootManagement(dependencies.geteuid || process.geteuid);
  }
  if (['learn', 'audit'].includes(subcommand)) {
    const interactive = dependencies.interactive == null
      ? interactiveTerminal(dependencies.streams || process)
      : Boolean(dependencies.interactive);
    if (!interactive && !(subcommand === 'learn' && durationSeconds !== null)) {
      throw new Error(`nosh net ${subcommand} requires an interactive terminal`);
    }
  }
  if (subcommand === 'learn') {
    return commandNetLearn(options, dependencies, durationSeconds);
  }
  if (subcommand === 'audit') {
    return commandNetAudit(options, dependencies);
  }
  if (subcommand === 'approve') {
    return commandNetApprove(options, dependencies);
  }
  if (subcommand === 'enforce') {
    return commandNetEnforce(options, dependencies);
  }
  if (subcommand === 'status') {
    return commandNetStatus(options, dependencies);
  }
  throw new TypeError('net command must be learn, audit, approve, enforce, or status');
}

async function commandNet(argv) {
  const [subcommand, ...rest] = argv;
  const allowed = NET_FLAGS[subcommand];
  if (!allowed) {
    if (!subcommand || subcommand === 'help' || subcommand === '--help') {
      process.stdout.write(NET_HELP);
      return 0;
    }
    throw new TypeError('net command must be learn, audit, approve, enforce, or status');
  }
  const { options, positionals } = parseFlags(rest);
  assertKnownOptions(options, allowed, `net ${subcommand}`);
  if (positionals.length) {
    throw new TypeError(`unexpected net arguments: ${positionals.join(' ')}`);
  }
  if (options.help) {
    process.stdout.write(NET_HELP);
    return 0;
  }
  return executeNetCommand(subcommand, options);
}

function splitBuildArguments(argv) {
  const separator = argv.indexOf('--');
  const owned = separator === -1 ? argv : argv.slice(0, separator);
  const passthrough = separator === -1 ? [] : argv.slice(separator + 1);
  const parsed = parseFlags(owned);
  if (parsed.positionals.length > 1) {
    throw new TypeError('nosh build accepts exactly one build context');
  }
  return {
    options: parsed.options,
    context: parsed.positionals[0] || '.',
    passthrough,
  };
}

function buildProfileInput(mode, context, options, passthrough) {
  return {
    mode,
    context,
    file: options.file,
    variant: options.variant,
    tag: options.tag || [],
    target: options.target,
    platform: options.platform,
    buildArg: options['build-arg'] || [],
    cacheMode: options['cache-mode'],
    depth: options.depth,
    push: Boolean(options.push),
    output: options.output || [],
    noLoad: Boolean(options['no-load']),
    httpCapture: options['http-capture'],
    dryRun: Boolean(options['dry-run']),
    passthrough,
  };
}

async function executeBuildStatus(mode, context, options, dependencies = {}) {
  const resolved = await fs.realpath(path.resolve(context));
  if (options['dry-run']) {
    printJson({
      dryRun: true,
      command: mode === 'build-profile' ? 'build status' : 'build net status',
      context: resolved,
      runId: options.run || null,
      independentFromRuntimeProfiles: true,
    });
    return 0;
  }
  const store = dependencies.store || new BuildProfileStore();
  if (options.run) {
    const selected = await store.read(resolved, options.run, { mode });
    if (options.json) {
      printJson(selected);
    } else {
      process.stdout.write(renderBuildProfileReport(
        selected.manifest,
        selected.candidate,
      ));
      process.stdout.write(`Private bundle: ${selected.directory}\n`);
      process.stdout.write(`Portable bundle: ${selected.portableDirectory}\n`);
      if (mode === 'build-net-learn') {
        process.stdout.write(
          `Editable policy draft: ${path.join(selected.directory, 'build-network-policy-draft.json')}\n`,
        );
      }
    }
    return selected.manifest.complete ? 0 : 1;
  }
  const runs = await store.list(resolved, { mode });
  if (options.json) {
    printJson({ context: resolved, mode, runs });
  } else if (!runs.length) {
    process.stdout.write('No build profiles recorded for this context.\n');
  } else {
    for (const run of runs) {
      process.stdout.write(
        `${run.runId}\t${run.complete ? 'complete' : 'incomplete'}\t${run.generatedAt}\n`,
      );
    }
  }
  return runs.some((run) => !run.complete) ? 1 : 0;
}

export async function executeBuildCommand(
  subcommand,
  options,
  context,
  passthrough = [],
  dependencies = {},
) {
  const printResult = (result) => {
    if (result.dryRun) {
      printJson(result);
      return;
    }
    if (options.json) {
      printJson(createPortableBuildReport(result.manifest, result.candidate));
      return;
    }
    if (options['private-json']) {
      printJson(result);
      return;
    }
    process.stdout.write(renderBuildProfileReport(result.manifest, result.candidate));
    process.stdout.write(`Private bundle: ${result.bundleDir}\n`);
    process.stdout.write(`Portable bundle: ${result.portableBundleDir}\n`);
    for (const capture of result.captures || []) {
      process.stdout.write(`HTTPS capture (${capture.pass || capture.phase}, ${capture.status}): nosh capture open ${capture.runId}\n`);
    }
    if (result.mode === 'build-net-learn') {
      process.stdout.write(
        `Editable policy draft: ${path.join(result.bundleDir, 'build-network-policy-draft.json')}\n`,
      );
    }
  };
  if (subcommand === 'profile' || subcommand === 'net-learn') {
    try {
      const result = await (dependencies.executeProfile || executeBuildProfile)(
        buildProfileInput(subcommand === 'profile' ? 'build-profile' : 'build-net-learn', context, options, passthrough),
        dependencies,
      );
      printResult(result);
      return result.status || 0;
    } catch (error) {
      // Private machine consumers can retain diagnostic evidence on failed runs.
      // Never put these host paths in the redacted --json stream.
      if (options['private-json'] && !options.json && typeof error.bundleDir === 'string' && path.isAbsolute(error.bundleDir)) {
        printJson({ kind: 'NoshBuildCaptureFailure', bundleDir: error.bundleDir,
          portableBundleDir: path.join(error.bundleDir, 'portable'), captures: error.captures || [] });
      }
      throw error;
    }
  }
  if (subcommand === 'status') {
    return executeBuildStatus('build-profile', context, options, dependencies);
  }
  if (subcommand === 'net-status') {
    return executeBuildStatus('build-net-learn', context, options, dependencies);
  }
  throw new TypeError('build command must be profile, status, net learn, or net status');
}

export async function commandInspection(argv, dependencies = {}) {
  const [action, ...args] = argv;
  const user = dependencies.invokingUser || resolveInvokingUser();
  const client = dependencies.client || new GuardClient({ requestTimeoutMs: 175_000 });
  let input;
  if (action === 'prepare' && args.length === 2 && args[0] === '--json-input') {
    input = JSON.parse(args[1]);
    if (!input || typeof input !== 'object' || Array.isArray(input)) throw new TypeError('inspection preparation requires a JSON object');
  } else if (['bind', 'status', 'stop'].includes(action) && args[0] === '--id'
      && (action === 'bind' ? args.length === 4 && args[2] === '--container-id' : args.length === 2)) {
    input = { captureId: args[1], ...(action === 'bind' ? { containerId: args[3] } : {}) };
  } else {
    throw new TypeError('usage: inspection prepare --json-input JSON | bind --id ID --container-id ID | status|stop --id ID');
  }
  printJson(await client.request('POST', '/v1/inspection/' + action, {
    ...input, ownerUid: user.uid, ownerGid: user.gid, ownerHome: user.home,
  }));
  return 0;
}

export async function commandCapture(argv, dependencies = {}) {
  const action = argv[0];
  const json = argv.includes('--json');
  const allOwners = argv.includes('--all-owners');
  const withPackets = action === 'reconcile' && argv.includes('--packet-summary-stdin');
  const argumentsOnly = argv.filter(value => value !== '--json' && value !== '--all-owners'
    && !(withPackets && value === '--packet-summary-stdin'));
  const uid = (dependencies.getuid || process.getuid)();
  const user = dependencies.invokingUser || resolveInvokingUser();
  if (allOwners && (uid !== 0 || !['list', 'stop'].includes(action))) throw new TypeError('--all-owners requires root capture list or stop');
  if (action === 'reconcile' || argumentsOnly[1]?.startsWith('inspection-')) {
    const selectAttempt = action === 'open' && argumentsOnly.length === 4 && argumentsOnly[2] === '--attempt'
      && /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(argumentsOnly[3]);
    if (!['reconcile', 'open', 'stop', 'status'].includes(action) || (argumentsOnly.length !== 2 && !selectAttempt)) {
      throw new TypeError('usage: nosh capture reconcile|open|stop|status CAPTURE_ID [--json]; open accepts --attempt ATTEMPT_ID');
    }
    if (uid !== 0) throw new Error('ordinary inspection is managed by Guard; use sudo nosh capture ' + action + ' ' + argumentsOnly[1]);
    const client = dependencies.client || new GuardClient();
    const id = argumentsOnly[1];
    let ownerUid = user.uid;
    if (allOwners) {
      const { captures } = await client.listCaptures({ ownerUid, allOwners: true });
      const capture = captures.find(item => item.captureId === id);
      if (!capture) throw new Error('capture is absent from Guard inventory');
      ownerUid = capture.ownerUid;
    }
    const operation = { reconcile: 'reconcileCapture', status: 'captureStatus', open: 'openCapture', stop: 'stopCapture' }[action];
    const options = { ownerUid };
    if (selectAttempt) options.attemptId = argumentsOnly[3];
    if (withPackets) {
      const chunks = [];
      let size = 0;
      for await (const chunk of dependencies.stdin || process.stdin) {
        size += Buffer.byteLength(chunk);
        if (size > 512 * 1024) throw new Error('packet summary exceeds 512 KiB');
        chunks.push(Buffer.from(chunk));
      }
      options.packetSummary = JSON.parse(Buffer.concat(chunks).toString('utf8'));
    }
    const result = await client[operation](id, options);
    if (action === 'open' && !json) process.stdout.write(result.url + '\n');
    else printJson(result);
    return 0;
  }
  if (['list', 'status', 'stop'].includes(action) || (action === 'open' && !argv.includes('--port') && !dependencies.readHttpCapture)) {
    if (action === 'list' ? argumentsOnly.length !== 1 : argumentsOnly.length !== 2) {
      throw new TypeError('usage: nosh capture list [--json] | status|open|stop ID [--json]');
    }
    const manager = dependencies.burpCaptureManager || await import('../burp-capture-manager.js');
    const context = { ownerUid: user.uid, ownerGid: user.gid, home: user.home, ...(uid === 0 && action === 'list' ? { allOwners: true } : {}) };
    try {
      if (allOwners && action === 'stop') {
        const selected = (await manager.listManagedBurpCaptures({ ...context, allOwners: true }, dependencies)).find(item => item.captureId === argumentsOnly[1]);
        if (!selected) throw new Error('capture is not present in the trusted owner inventory');
        context.ownerUid = selected.ownerUid; context.ownerGid = selected.ownerGid;
      }
      let result;
      if (action === 'list' && uid === 0) result = await (dependencies.client || new GuardClient()).listCaptures({
        ownerUid: user.uid, allOwners,
      });
      else if (action === 'list') result = { captures: await manager.listManagedBurpCaptures(context, dependencies) };
      else if (action === 'status') result = await manager.readManagedBurpCapture(argumentsOnly[1], context, dependencies);
      else if (action === 'stop' && uid === 0) result = await (dependencies.client || new GuardClient()).stopCapture(argumentsOnly[1], context);
      else if (action === 'stop') {
        const stopper = dependencies.stopAttachedBurpBuild || (await import('../burp-build-owner.js')).stopAttachedBurpBuild;
        result = await manager.stopManagedBurpCapture(argumentsOnly[1], context, { ...dependencies, stopProfile: session => stopper(session, dependencies) });
      }
      else result = await manager.openManagedBurpCapture(argumentsOnly[1], context, dependencies);
      if (action === 'open' && result.viewer === 'mitmproxy' && !result.url && !json) {
        const viewer = await (dependencies.managedHttpViewerOptions || managedHttpViewerOptions)({ flowPath: result.flowPath }, dependencies);
        const completed = (dependencies.spawnSyncImpl || spawnSync)(viewer.command, viewer.args, { stdio: 'inherit' });
        if (completed.error) throw completed.error;
        return completed.status ?? 1;
      }
      if (json || action !== 'open') printJson(result);
      else process.stdout.write(`Private ${result.viewer === 'burp' ? 'Burp desktop' : 'capture archive'}: ${result.url}\nStop with: nosh capture stop ${argumentsOnly[1]}\n`);
      return 0;
    } catch (error) {
      if (action !== 'open' || error.code !== 'ENOENT') throw error;
      // An absent Burp session may be an existing mitmproxy archive. Unsafe
      // ownership and malformed records must never fall through this boundary.
    }
  }
  if (argv[0] !== 'open' || !argv[1] || argv.length > 4
      || (argv.length > 2 && (argv[2] !== '--port' || !/^\d+$/.test(argv[3] || '')))) {
    throw new TypeError('usage: nosh capture open RUN_ID [--port PORT]');
  }
  const capture = await (dependencies.readHttpCapture || readHttpCapture)(argv[1]);
  // The caller controls the index, including its phase. Never let a forged
  // build descriptor bypass the daemon's runtime ownership receipt under sudo.
  if (capture.phase === 'build' && uid !== user.uid) {
    throw new Error('open build captures as their owner without sudo');
  }
  if (capture.phase !== 'build' && uid !== 0) {
    throw new Error(`guarded capture is private to the daemon; open with sudo nosh capture open ${capture.runId}`);
  }
  if (capture.phase !== 'build') {
    await (dependencies.authorizeRuntimeCapture || authorizeRuntimeCapture)(capture);
  }
  const viewer = await (dependencies.managedHttpViewerOptions || managedHttpViewerOptions)({
    flowPath: capture.flowPath, ...(argv[3] ? { listenPort: Number(argv[3]) } : {}),
  }, dependencies);
  process.stderr.write(`Private traffic viewer: ${viewer.url} (authentication token printed by mitmweb)\n`);
  const result = (dependencies.spawnSyncImpl || spawnSync)(viewer.command, viewer.args, { stdio: 'inherit' });
  if (result.error) throw result.error;
  return result.status ?? 1;
}

async function commandBuild(argv) {
  let subcommand = argv[0];
  let rest = argv.slice(1);
  if (subcommand === 'net') {
    const netCommand = rest[0];
    rest = rest.slice(1);
    if (netCommand === 'learn') {
      subcommand = 'net-learn';
    } else if (netCommand === 'status') {
      subcommand = 'net-status';
    } else if (!netCommand || ['help', '--help'].includes(netCommand)) {
      process.stdout.write(BUILD_HELP);
      return 0;
    } else {
      throw new TypeError('build net command must be learn or status');
    }
  }
  if (!subcommand || ['help', '--help', '-h'].includes(subcommand)) {
    process.stdout.write(BUILD_HELP);
    return 0;
  }
  const { options, context, passthrough } = splitBuildArguments(rest);
  const allowed = {
    profile: BUILD_PROFILE_FLAGS,
    status: BUILD_STATUS_FLAGS,
    'net-learn': BUILD_NET_LEARN_FLAGS,
    'net-status': BUILD_STATUS_FLAGS,
  }[subcommand];
  if (!allowed) {
    throw new TypeError('build command must be profile, status, net learn, or net status');
  }
  assertKnownOptions(options, allowed, `build ${subcommand.replace('-', ' ')}`);
  if (options.help) {
    process.stdout.write(BUILD_HELP);
    return 0;
  }
  if (['status', 'net-status'].includes(subcommand) && passthrough.length) {
    throw new TypeError('build status does not accept Buildx passthrough arguments');
  }
  return executeBuildCommand(subcommand, options, context, passthrough);
}

async function readBoundedStdin(maximumBytes = 1024 * 1024) {
  const chunks = [];
  let bytes = 0;
  for await (const chunk of process.stdin) {
    bytes += chunk.length;
    if (bytes > maximumBytes) {
      throw new Error('build session request exceeds the input limit');
    }
    chunks.push(chunk);
  }
  const raw = Buffer.concat(chunks).toString('utf8');
  if (!raw.trim()) {
    throw new TypeError('build session request body is required');
  }
  return JSON.parse(raw);
}

async function assertTrustedBuildExportRoot() {
  const exportRoot = '/tmp';
  const resolved = await fs.realpath(exportRoot);
  const stat = await fs.lstat(exportRoot);
  if (
    resolved !== exportRoot
    || !stat.isDirectory()
    || stat.isSymbolicLink()
    || stat.uid !== 0
    || (stat.mode & 0o1000) === 0
    || (stat.mode & 0o002) === 0
  ) {
    throw new Error('temporary build evidence root is not root-owned and sticky');
  }
  return exportRoot;
}

async function stageBuildEvidenceForUser(run, invokingUser) {
  if (
    run?.client?.uid !== invokingUser.uid
    || run?.client?.gid !== invokingUser.gid
  ) {
    throw new Error('build session owner does not match the invoking user');
  }
  const source = await fs.realpath(path.resolve(run.evidenceDir || ''));
  const expectedSource = path.join(
    PRIVILEGED_BUILD_STATE_DIR,
    'build-evidence',
    run.runId,
  );
  const sourceStat = await fs.lstat(source);
  if (
    source !== expectedSource
    || !sourceStat.isDirectory()
    || sourceStat.isSymbolicLink()
    || sourceStat.uid !== 0
    || path.basename(source) !== run.runId
  ) {
    throw new Error('daemon returned an invalid build evidence directory');
  }
  const exportRoot = await assertTrustedBuildExportRoot();
  const temporary = await fs.mkdtemp(path.join(exportRoot, 'nosh-build-evidence-'));
  await fs.chmod(temporary, 0o700);
  try {
    for (const entry of await fs.readdir(source, { withFileTypes: true })) {
      if (!entry.isFile()) {
        throw new Error(`unsupported entry in daemon build evidence: ${entry.name}`);
      }
      const sourceFile = path.join(source, entry.name);
      const sourceFileStat = await fs.lstat(sourceFile);
      if (
        sourceFileStat.isSymbolicLink()
        || !sourceFileStat.isFile()
        || sourceFileStat.nlink !== 1
        || sourceFileStat.uid !== 0
        || sourceFileStat.size > MAX_BUILD_EVIDENCE_EXPORT_BYTES
      ) {
        throw new Error(`daemon build evidence file is not trusted: ${entry.name}`);
      }
      const destinationFile = path.join(temporary, entry.name);
      await fs.copyFile(sourceFile, destinationFile, fsConstants.COPYFILE_EXCL);
      await fs.chmod(destinationFile, 0o600);
      await fs.chown(destinationFile, invokingUser.uid, invokingUser.gid);
    }
    await fs.chmod(temporary, 0o700);
    await fs.chown(temporary, invokingUser.uid, invokingUser.gid);
  } catch (error) {
    await fs.rm(temporary, { recursive: true, force: true }).catch(() => {});
    throw error;
  }
  return path.join(temporary, 'build-evidence-manifest.json');
}

async function assertOwnedBuildSession(client, runId, invokingUser) {
  const listed = await client.listBuildRuns();
  const run = listed?.runs?.find((entry) => entry.runId === runId);
  if (
    !run
    || run.client?.uid !== invokingUser.uid
    || run.client?.gid !== invokingUser.gid
  ) {
    throw new Error('build session owner does not match the invoking user');
  }
}

async function assertTrustedBuildManagementSocket() {
  const socket = await fs.lstat(PRIVILEGED_BUILD_SOCKET);
  const parent = await fs.lstat(path.dirname(PRIVILEGED_BUILD_SOCKET));
  if (
    !socket.isSocket()
    || socket.uid !== 0
    || (socket.mode & 0o7777) !== 0o600
    || !parent.isDirectory()
    || parent.isSymbolicLink()
    || parent.uid !== 0
    || (parent.mode & 0o022) !== 0
  ) {
    throw new Error('build-session management socket is not root-owned and private');
  }
}

async function commandBuildSession(argv) {
  const [action, ...rest] = argv;
  if (!['begin', 'finish', 'abort', 'exported'].includes(action)) {
    throw new TypeError('build-session action must be begin, finish, abort, or exported');
  }
  const { options, positionals } = parseFlags(rest);
  assertKnownOptions(options, BUILD_SESSION_FLAGS, 'build-session');
  if (positionals.length) {
    throw new TypeError('build-session does not accept positional arguments');
  }
  assertRootManagement();
  await assertTrustedBuildManagementSocket();
  const input = await readBoundedStdin();
  const invokingUser = resolveInvokingUser();
  const client = new GuardClient({ socketPath: PRIVILEGED_BUILD_SOCKET });
  let result;
  if (action === 'begin') {
    if (
      Number(input.clientUid) !== invokingUser.uid
      || Number(input.clientGid) !== invokingUser.gid
    ) {
      throw new Error('build session request does not match the invoking user');
    }
    result = await client.startBuildRun(input);
  } else {
    if (typeof input.runId !== 'string' || !input.runId) {
      throw new TypeError('build session finalization requires runId');
    }
    await assertOwnedBuildSession(client, input.runId, invokingUser);
    if (action === 'exported') {
      if (input.exportEvidence === true) {
        throw new TypeError('build-session exported does not export root evidence');
      }
      result = await client.acknowledgeBuildExport(input.runId, {
        portableBundleHash: input.portableBundleHash,
      });
    } else {
      result = action === 'finish'
        ? await client.finishBuildRun(input.runId, input.result || {})
        : await client.abortBuildRun(input.runId, { reason: input.reason });
    }
    if (input.exportEvidence === true) {
      result.userEvidenceManifest = await stageBuildEvidenceForUser(
        result,
        invokingUser,
      );
    }
  }
  printJson(result);
  return 0;
}

async function commandProfileCompile(options) {
  const evidencePaths = Array.isArray(options.evidence)
    ? options.evidence
    : typeof options.evidence === 'string'
      ? [options.evidence]
      : [];
  if (!evidencePaths.length) {
    throw new TypeError('--evidence is required');
  }
  const outputDir = path.resolve(requireSingleOption(options, 'output'));
  const compiler = await import('../../guard/index.js');
  const loaded = await compiler.loadEvidenceInputs(evidencePaths);
  const reviewedTetragon = Boolean(options['reviewed-tetragon-enforcement']);
  if (Boolean(options['tetragon-rules']) !== reviewedTetragon) {
    throw new TypeError(
      '--tetragon-rules and --reviewed-tetragon-enforcement must be supplied together',
    );
  }
  let tetragon = undefined;
  if (reviewedTetragon) {
    const rulesPath = await fs.realpath(
      path.resolve(options['tetragon-rules']),
    );
    const rules = JSON.parse(await fs.readFile(rulesPath, 'utf8'));
    tetragon = {
      reviewedEnforcement: true,
      enforcementRules: rules.spec || rules,
    };
  }
  const result = compiler.compileGuardProfile(loaded.records, {
    name: options.name || path.basename(outputDir),
    imageDigest: options['image-digest'],
    role: options.role,
    architecture: options.architecture || process.arch,
    kernel: options.kernel,
    runProvenance: loaded.runProvenance,
    ingestion: loaded.ingestion,
    tetragon,
  });
  if (typeof compiler.writeCompiledProfile !== 'function') {
    throw new Error('profile compiler does not export writeCompiledProfile');
  }
  const written = await compiler.writeCompiledProfile(outputDir, result);
  printJson({
    outputDir,
    written,
    status: result.status || 'candidate',
    promotion: result.profile.spec.promotion,
  });
  return 0;
}

async function commandProfile(argv) {
  const [subcommand, ...rest] = argv;
  const { options, positionals } = parseFlags(rest);
  if (positionals.length) {
    throw new TypeError(`unexpected profile arguments: ${positionals.join(' ')}`);
  }
  const allowed = {
    approve: new Set([
      'candidate',
      'promotion-override-reason',
      'replace',
      'reviewer',
      'revision',
    ]),
    compile: new Set([
      'architecture',
      'evidence',
      'image-digest',
      'kernel',
      'name',
      'output',
      'reviewed-tetragon-enforcement',
      'role',
      'tetragon-rules',
    ]),
    verify: new Set(['candidate']),
  }[subcommand];
  if (allowed) {
    assertKnownOptions(options, allowed, `profile ${subcommand}`);
  }
  if (subcommand === 'compile') {
    return commandProfileCompile(options);
  }
  if (subcommand === 'approve') {
    const candidate = path.resolve(requireOption(options, 'candidate'));
    if (typeof process.geteuid === 'function' && process.geteuid() !== 0) {
      throw new Error('profile approval must run as root');
    }
    await assertTrustedCandidateDirectory(candidate, {
      trustedRoot:
        process.env.NOSH_GUARD_TRUSTED_PROFILE_ROOT ||
        DEFAULT_GUARD_PROFILE_DIR,
    });
    printJson(
      await approveArtifactSet(candidate, {
        revision: options.revision,
        reviewer: options.reviewer,
        replace: Boolean(options.replace),
        promotionOverrideReason: options['promotion-override-reason'],
      }),
    );
    return 0;
  }
  if (subcommand === 'verify') {
    const result = await verifyArtifactSet(
      path.resolve(requireOption(options, 'candidate')),
    );
    printJson(result);
    return result.ok ? 0 : 1;
  }
  throw new TypeError('profile command must be compile, approve, or verify');
}

function publicEbpfActivationState(state, backendHealth) {
  const current = state.current
    ? {
        activatedAt: state.current.activatedAt,
        previousActiveGrantSetDigest:
          state.current.previousActiveGrantSetDigest,
        leafBundleDigest: state.current.leafBundleDigest,
        ...(state.current.decisionSetDigest ? { decisionSetDigest: state.current.decisionSetDigest } : {}),
        approvalEnvelopeDigest: state.current.approvalEnvelopeDigest,
        grantEnvelopeDigest: state.current.grantEnvelopeDigest,
        nonce: state.current.nonce,
        imageDigest: state.current.imageDigest,
        ...(state.current.roleBinding ? { roleBinding: structuredClone(state.current.roleBinding) } : {}),
        workspaceKey: state.current.workspaceKey,
        workspaceIdentity: structuredClone(state.current.workspaceIdentity),
        backendAbi: state.current.backendAbi,
        objectDigest: state.current.objectDigest,
        ...(state.current.launchReference ? { learnRevision: state.current.launchReference.revision } : {}),
      }
    : null;
  return {
    apiVersion: 'notty.dev/v1alpha1',
    kind: 'NoshGuardEbpfActivationStatus',
    schemaVersion: 1,
    status: backendHealth.status,
    backend: {
      backendAbi: EBPF_EGRESS_BACKEND_ABI,
      objectDigest: backendHealth.objectDigest,
      mapAbi: backendHealth.mapAbi,
      programAbi: backendHealth.programAbi,
    },
    activeGrantSetDigest: state.activeGrantSetDigest,
    stateDigest: state.stateDigest,
    consumedGrantCount: state.usedGrants.length,
    activation: current,
  };
}

function printEbpfStatus(status, dependencies, json = false) {
  if (json) {
    (dependencies.print || printJson)(status);
    return;
  }
  const write = dependencies.write || ((value) => process.stdout.write(value));
  write(`Guard eBPF backend: ${status.status}\n`);
  write(`Backend ABI: ${status.backend.backendAbi}\n`);
  write(`Object digest: ${status.backend.objectDigest}\n`);
  write(`Active grant set: ${status.activeGrantSetDigest}\n`);
  write(
    status.activation
      ? `Activated: ${status.activation.activatedAt}\n`
      : 'Activated: no signed policy\n',
  );
}

export async function commandEbpf(argv, dependencies = {}) {
  const [subcommand, ...rest] = argv;
  if (!subcommand || ['help', '--help', '-h'].includes(subcommand)) {
    (dependencies.write || ((value) => process.stdout.write(value)))(EBPF_HELP);
    return 0;
  }
  const { options, positionals } = parseFlags(rest);
  if (positionals.length) {
    throw new TypeError(`unexpected ebpf arguments: ${positionals.join(' ')}`);
  }
  const allowed = {
    activate: new Set(['workload', 'role', 'bundle', 'help', 'target-context', 'learn-revision', 'workdir']),
    status: new Set(['workload', 'role', 'workdir', 'help', 'json']),
  }[subcommand];
  if (!allowed) {
    throw new TypeError('ebpf command must be status or activate');
  }
  assertKnownOptions(options, allowed, `ebpf ${subcommand}`);
  if (options.help) {
    (dependencies.write || ((value) => process.stdout.write(value)))(EBPF_HELP);
    return 0;
  }
  assertRootManagement(dependencies.geteuid || process.geteuid);

  options.workload = workloadName(options.workload);
  if (options.role != null && !['service', 'workload'].includes(options.role)) {
    throw new TypeError('--role must be service or workload');
  }
  const store = dependencies.store || new EbpfActivationStore({ workload: options.workload, role: options.role,
    workspaceKey: await workspaceKey(requireOption(options, 'workdir')) });
  const readHealth = dependencies.readHealth || readInstalledEbpfBackendHealth;
  if (subcommand === 'status') {
    const state = await store.initialize();
    const backendHealth = await readHealth();
    printEbpfStatus(
      publicEbpfActivationState(state, backendHealth),
      dependencies,
      Boolean(options.json),
    );
    return 0;
  }

  const bundle = path.resolve(requireOption(options, 'bundle'));
  const targetContextPath = path.resolve(
    requireOption(options, 'target-context'),
  );
  const invokingUser = dependencies.invokingUser
    || (dependencies.resolveInvokingUser || resolveInvokingUser)();
  if (!Number.isSafeInteger(invokingUser?.uid) || invokingUser.uid < 0) {
    throw new Error('cannot resolve the invoking user for eBPF activation');
  }
  const trustedContext = await (
    dependencies.readTrustedJson || readTrustedJson
  )(targetContextPath, {
    expectedUid: invokingUser.uid,
    maximumBytes: 4 * 1024 * 1024,
  });
  const validatedContext = (
    dependencies.validateTargetContext || validateEbpfTargetContextDocument
  )(trustedContext.document);
  if ((validatedContext.expected.roleBinding?.role || null) !== (options.role || null)) {
    throw new Error('activation --role does not match the reviewed target context');
  }
  const backendHealth = await readHealth();
  if (backendHealth.objectDigest !== validatedContext.expected.objectDigest) {
    const error = new Error(
      'guard-ebpf target context object digest does not match the installed loader',
    );
    error.code = 'GUARD_EBPF_OBJECT_DIGEST_MISMATCH';
    throw error;
  }
  const revision = requireOption(options, 'learn-revision');
  if (!/^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/.test(revision)) throw new Error('Invalid learned revision');
  const workdir = await canonicalWorkspace(requireOption(options, 'workdir'));
  const key = await workspaceKey(workdir);
  if (key !== validatedContext.expected.workspaceKey) throw new Error('Learned workspace does not match activation');
  const verifyCandidate = dependencies.verifyCandidate || verifyEgressCandidateBundle;
  const verification = await verifyCandidate(path.join(netTrustedRoot({}), key, revision), {
    trustedRoot: netTrustedRoot({}), workdir,
  });
  if (verification.imageDigest !== validatedContext.expected.imageDigest
      || stableStringify(verification.workspaceIdentity) !== stableStringify(validatedContext.expected.workspaceIdentity)) {
    throw new Error('Learned image/workspace identity does not match activation');
  }
  if (workloadName(verification.profile.spec.launch.config.workload) !== workloadName(options.workload)) {
    throw new Error('activation workload does not match learned launch settings');
  }
  assertRoleBinding(verification.profile.spec.launch.config.roleBinding, validatedContext.expected.roleBinding);
  const launchReference = bundleReference(verification, verification.profile.spec.launch.config,
    verification.profile.spec.evidence.manifestPath);
  const imported = await store.importActivation(bundle, {
    sourceUid: invokingUser.uid,
    expected: validatedContext.expected,
    now: dependencies.now,
    launchReference,
  });
  const status = publicEbpfActivationState(imported.state, backendHealth);
  (dependencies.print || printJson)({
    ...status,
    kind: 'NoshGuardEbpfActivationReceipt',
    targetContextHash: validatedContext.document.contentHash,
  });
  return 0;
}

export async function commandWorkspace(argv, dependencies = {}) {
  const [operation, ...rest] = argv;
  if (!['flush', 'reserve', 'status', 'release'].includes(operation)) {
    throw new TypeError('workspace command must be reserve, flush, status, or release');
  }
  const { options, positionals } = parseFlags(rest);
  if (positionals.length) throw new TypeError('workspace accepts only named options');
  assertKnownOptions(options, new Set(['workdir', 'socket', 'reservation', 'dry-run', 'all-workspaces']), `workspace ${operation}`);
  assertRootManagement(dependencies.geteuid || process.geteuid);
  const workdir = requireOption(options, 'workdir');
  if (operation !== 'flush' && options['dry-run']) throw new TypeError('--dry-run is only valid for workspace flush');
  if (operation !== 'reserve' && options['all-workspaces']) throw new TypeError('--all-workspaces is only valid for workspace reserve');
  if (['release', 'reserve'].includes(operation) && !options.reservation) throw new TypeError(`workspace ${operation} requires --reservation`);
  if (options.reservation && !/^(?:[a-f0-9]{32}|[a-f0-9]{64})$/.test(options.reservation)) throw new TypeError('invalid workspace reservation token');
  const client = dependencies.client || guardClientForOptions(options);
  const receipt = await client.workspace(operation, { workdir,
    ...(options.reservation ? { reservation: options.reservation } : {}),
    ...(options['all-workspaces'] ? { allWorkspaces: true } : {}),
    ...(options['dry-run'] ? { dryRun: true } : {}) });
  (dependencies.print || printJson)(receipt);
  return 0;
}

export async function commandExecutables(argv, dependencies = {}) {
  const [subcommand, ...rest] = argv;
  const write = dependencies.write || ((value) => process.stdout.write(value));
  if (!subcommand || ['help', '--help', '-h'].includes(subcommand)) {
    write(EXECUTABLES_HELP);
    return 0;
  }
  const { options, positionals } = parseFlags(rest);
  if (positionals.length) {
    throw new TypeError(
      `unexpected executables arguments: ${positionals.join(' ')}`,
    );
  }
  const allowed = {
    activate: new Set([
      'baseline',
      'baseline-digest',
      'help',
      'image-digest',
      'state-dir',
      'workdir',
    ]),
    status: new Set([
      'help',
      'image-digest',
      'json',
      'state-dir',
      'workdir',
    ]),
  }[subcommand];
  if (!allowed) {
    throw new TypeError('executables command must be status or activate');
  }
  assertKnownOptions(options, allowed, `executables ${subcommand}`);
  if (options.help) {
    write(EXECUTABLES_HELP);
    return 0;
  }
  assertRootManagement(dependencies.geteuid || process.geteuid);

  const selectedWorkspaceKey = await (
    dependencies.workspaceKey || workspaceKey
  )(requireOption(options, 'workdir'));
  const expected = {
    workspaceKey: selectedWorkspaceKey,
    imageDigest: requireOption(options, 'image-digest'),
  };
  const store = dependencies.store || new ExecutableBaselineStore({
    stateDir: options['state-dir'] || process.env.NOSH_GUARD_STATE_DIR,
  });

  if (subcommand === 'status') {
    const active = await store.loadActive(expected);
    const status = {
      schemaVersion: 1,
      kind: 'NoshExecutableBaselineStatus',
      workspaceKey: expected.workspaceKey,
      imageDigest: expected.imageDigest,
      active: Boolean(active),
      policyUse: 'observation-only',
      enforcing: false,
      unknownAction: 'allow-and-alert',
      ...(active ? {
        activationDigest: active.digest,
        baselineDigest: executableBaselineDigest(active.document),
        baseline: active.document,
      } : {}),
    };
    if (options.json) {
      (dependencies.print || printJson)(status);
    } else {
      write(`Executable observer baseline: ${active ? 'active' : 'not active'}\n`);
      write(`Workspace key: ${expected.workspaceKey}\n`);
      write(`Image digest: ${expected.imageDigest}\n`);
      write('Mode: observation-only (unknown executable references are allowed and reported)\n');
      if (active) {
        write(`Reviewed executable references: ${active.document.executables.length}\n`);
        write(`Reviewer: ${active.document.reviewer}\n`);
        write(`Reviewed at: ${active.document.reviewedAt}\n`);
        write(`Baseline digest: ${status.baselineDigest}\n`);
      }
    }
    return 0;
  }

  const invokingUser = dependencies.invokingUser
    || (dependencies.resolveInvokingUser || resolveInvokingUser)();
  if (!Number.isSafeInteger(invokingUser?.uid) || invokingUser.uid < 0) {
    throw new Error('cannot resolve the invoking user for executable baseline activation');
  }
  const trusted = await (
    dependencies.readTrustedJson || readTrustedJson
  )(path.resolve(requireOption(options, 'baseline')), {
    expectedUid: invokingUser.uid,
    maximumBytes: 4 * 1024 * 1024,
  });
  const reviewedDigest = requireOption(options, 'baseline-digest');
  if (trusted.digest !== reviewedDigest) {
    throw new Error('executable baseline digest changed before activation');
  }
  const baseline = (
    dependencies.validateBaseline || validateExecutableBaseline
  )(trusted.document, expected);
  const activated = await store.activate(baseline, { expected });
  (dependencies.print || printJson)({
    schemaVersion: 1,
    kind: 'NoshExecutableBaselineActivationReceipt',
    workspaceKey: expected.workspaceKey,
    imageDigest: expected.imageDigest,
    sourceDigest: trusted.digest,
    activationDigest: activated.digest,
    baselineDigest: executableBaselineDigest(activated.document),
    reviewedAt: activated.document.reviewedAt,
    reviewer: activated.document.reviewer,
    executableCount: activated.document.executables.length,
    policyUse: 'observation-only',
    enforcing: false,
    unknownAction: 'allow-and-alert',
  });
  return 0;
}

export async function main(argv = process.argv.slice(2)) {
  const [command, ...rest] = argv;
  if (!command || command === 'help' || command === '--help' || command === '-h') {
    process.stdout.write(HELP);
    return 0;
  }
  if (command === 'tools') {
    const result = spawnSync('python3', ['-I', '-S', fileURLToPath(new URL('../../../scripts/nosh-tool-policy.py', import.meta.url)), ...rest], { stdio: 'inherit' });
    if (result.error) throw result.error;
    return result.status ?? 1;
  }
  if (command === 'daemon') {
    return commandDaemon(rest);
  }
  if (command === 'doctor') {
    return commandDoctor(rest);
  }
  if (command === 'run') {
    return commandRun(rest);
  }
  if (command === 'pair') return commandPair(rest);
  if (command === 'runs') {
    return commandRuns(rest);
  }
  if (command === 'audit') {
    return commandAudit(rest);
  }
  if (command === 'auth') {
    return commandAuth(rest);
  }
  if (command === 'profile') {
    return commandProfile(rest);
  }
  if (command === 'net') {
    return commandNet(rest);
  }
  if (command === 'capture') {
    return commandCapture(rest);
  }
  if (command === 'inspection') return commandInspection(rest);
  if (command === 'build') {
    return commandBuild(rest);
  }
  if (command === 'review') {
    return commandReview(rest);
  }
  if (command === 'policy') {
    return commandPolicy(rest);
  }
  if (command === 'gateway') {
    return commandGateway(rest);
  }
  if (command === 'deployment') {
    return commandDeployment(rest);
  }
  if (command === 'ebpf') {
    return commandEbpf(rest);
  }
  if (command === 'executables') {
    return commandExecutables(rest);
  }
  if (command === 'workspace') {
    return commandWorkspace(rest);
  }
  if (command === 'build-session') {
    return commandBuildSession(rest);
  }
  if (command === 'principal') {
    return commandPrincipal(rest);
  }
  if (command === 'grant') {
    return commandGrant(rest);
  }
  throw new TypeError(`unknown command: ${command}`);
}

export function emitPreservedBuildBundleNotice(
  error,
  argv = process.argv.slice(2),
  write = (value) => process.stdout.write(value),
) {
  if (!error || typeof error.bundleDir !== 'string' || !path.isAbsolute(error.bundleDir)) {
    return false;
  }
  const delimiter = argv.indexOf('--');
  const ownedArguments = delimiter === -1 ? argv : argv.slice(0, delimiter);
  if (
    ownedArguments[0] !== 'build'
    || !(ownedArguments[1] === 'profile'
      || (ownedArguments[1] === 'net' && ownedArguments[2] === 'learn'))
    || ownedArguments.some((argument) => (
      argument === '--json'
      || argument === '--private-json'
      || argument === '--dry-run'
    ))
  ) {
    return false;
  }
  write(`Private bundle: ${error.bundleDir}\n`);
  for (const capture of error.captures || []) write(`Inspect retained HTTPS traffic: nosh capture open ${capture.runId}\n`);
  return true;
}

