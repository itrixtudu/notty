import fs from 'node:fs';
import path from 'node:path';
import { spawn, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { RUNNER_RUNTIME_HOME } from './constants.js';
import { stableStringify } from '../guard/stable.js';

export const AGENTS = Object.freeze(['codex', 'claude', 'gemini', 'antigravity']);
const AGENT_HOME_PATHS = Object.freeze({ codex: '.codex', claude: '.claude',
  gemini: '.gemini', antigravity: '.gemini/antigravity-cli' });
export const codexStateHelper = fileURLToPath(new URL('../../scripts/codex-state.py', import.meta.url));

export async function reserveCodexProfile(mounts = []) {
  const mount = mounts.find((entry) => entry.agent === 'codex');
  if (!mount) return null;
  const child = spawn('python3', [codexStateHelper, 'lease', '--codex-home', mount.originalProfile,
    '--uid', String(mount.uid), '--home', mount.policy.home, '--workspace', mount.policy.workspace,
    '--target-home', mount.policy.target_home], { detached: true, stdio: ['pipe', 'pipe', 'pipe'] });
  await new Promise((resolve, reject) => {
    let errors = '';
    child.stderr.on('data', (data) => { errors += data; process.stderr.write(data); });
    child.once('error', reject);
    child.once('exit', () => reject(new Error(errors.trim() || 'Codex profile lease failed')));
    child.stdout.once('data', (data) => {
      if (String(data).trim() === 'locked') resolve();
      else reject(new Error('invalid Codex lease handshake'));
    });
  });
  return {
    bind(containerId) {
      child.stdin.end(`${containerId}\n`);
      child.stdout.destroy();
      child.stderr.destroy();
      child.unref();
    },
    cancel() { child.stdin.end(); },
  };
}

export function resourceModes(options) {
  if (!['skills', 'settings', 'plugins'].some((key) => options[`agent-${key}`] !== undefined)) return undefined;
  return Object.fromEntries(['skills', 'settings', 'plugins'].map((key) => {
    const value = options[`agent-${key}`] || (key === 'skills' ? 'ro' : 'rw');
    if (!['ro', 'rw'].includes(value)) throw new Error(`--agent-${key} must be ro or rw`);
    if (key !== 'skills' && value !== 'rw') throw new Error('Codex mounts the full host profile read/write');
    return [key, value];
  }));
}

function codexPolicy(user, codex, workspace, modes = {}, prepare = false, interactiveReview = false) {
  if (!workspace) throw new Error('Codex resource policy requires a workspace');
  const args = [codexStateHelper, 'policy', '--home', user.home, '--codex-home', codex,
    '--workspace', workspace, '--target-home', RUNNER_RUNTIME_HOME, '--uid', String(user.uid)];
  for (const key of ['skills', 'settings', 'plugins']) args.push(`--${key}`, modes[key] || (key === 'skills' ? 'ro' : 'rw'));
  const result = spawnSync('python3', args, { encoding: 'utf8',
    ...(prepare && interactiveReview ? { stdio: ['inherit', 'pipe', 'inherit'] } : {}),
    ...(process.getuid() === 0 ? { uid: user.uid, gid: user.gid ?? user.uid } : {}) });
  if (result.status !== 0) throw new Error(result.stderr?.trim() || result.error?.message || 'Codex resource validation failed');
  const policy = JSON.parse(result.stdout);
  if (policy.version !== 3) throw new Error('Codex requires profile manifest version 3');
  policy.resources = policy.resources.map((resource) => ({ ...resource, agent: 'codex' }));
  return policy;
}

export function flattenedAgentMounts(mounts = []) {
  return mounts.flatMap((mount) => mount.policy ? mount.policy.resources : [mount]);
}

export function validateCodexAliases(mounts, extraSources = []) {
  const codex = mounts.find((mount) => mount.policy);
  if (!codex) return;
  const protectedPaths = [codex.originalProfile,
    ...codex.policy.resources.map((entry) => entry.source)];
  for (const source of [...mounts.filter((mount) => mount !== codex).map((mount) => mount.source), ...extraSources]) {
    if (!source) continue;
    if (protectedPaths.some((protectedPath) => source === protectedPath
      || source.startsWith(`${protectedPath}/`) || protectedPath.startsWith(`${source}/`))) {
      throw new Error('additional mount exposes a protected Codex resource');
    }
  }
}

export function workloadName(value = 'dev') {
  if (!['dev', 'run'].includes(value)) {
    throw new TypeError('workload must be dev or run');
  }
  return value;
}

export function selectedAgents(value = 'auto', workload = 'dev') {
  workloadName(workload);
  if (workload !== 'dev') {
    if (value !== 'none' && value !== 'auto') throw new Error('agent homes require the dev workload');
    return [];
  }
  if (value === 'none') return [];
  // Preserve the legacy auto selection. Antigravity's nested state directory
  // is selected explicitly instead of duplicating the broader Gemini mount.
  if (value === 'auto') return ['codex', 'claude', 'gemini'];
  const names = [...new Set(String(value).split(','))];
  if (!names.length || names.some((name) => !AGENTS.includes(name))) {
    throw new TypeError('agents must be auto, none, or comma-separated codex,claude,gemini,antigravity');
  }
  if (names.includes('gemini') && names.includes('antigravity')) {
    throw new Error('Gemini and Antigravity state overlap; select only one state mount');
  }
  return names.sort();
}

function checkedMount(source, target, user, kind, agent) {
  const resolved = fs.realpathSync(source);
  if (resolved !== path.resolve(source) || /[:,\r\n\0]/.test(resolved)) {
    throw new Error(`agent home must be a canonical bind-safe path: ${source}`);
  }
  const stat = fs.statSync(resolved);
  if (stat.uid !== user.uid || (kind === 'directory' ? !stat.isDirectory() : !stat.isFile())) {
    throw new Error(`agent state must be a ${kind} owned by the invoking user: ${source}`);
  }
  if (stat.mode & 0o002) throw new Error(`agent state must not be world writable: ${source}`);
  return { agent, source: resolved, target, kind, mode: 'rw', uid: user.uid,
    dev: String(stat.dev), ino: String(stat.ino) };
}

export function resolveAgentHomes({ workload = 'dev', agents = 'auto', user, codexHome, workspace, modes, prepare = true, interactiveReview = false } = {}) {
  const mounts = [];
  for (const agent of selectedAgents(agents, workload)) {
    const source = agent === 'codex' && codexHome ? codexHome : path.join(user.home, AGENT_HOME_PATHS[agent]);
    if (!fs.existsSync(source)) {
      if (agents !== 'auto') throw new Error(`missing ${agent} home: ${source}; initialize it on the host or omit this agent`);
      continue;
    }
    if (agent === 'codex') {
      const policy = codexPolicy(user, source, workspace, modes, prepare, interactiveReview);
      const state = policy.resources.find((resource) => resource.source === policy.codex
        && resource.target === `${RUNNER_RUNTIME_HOME}/.codex`);
      if (!state) throw new Error('Codex manifest is missing its host profile mount');
      mounts.push({ agent, source: state.source, target: state.target, kind: 'directory', mode: 'rw',
        uid: user.uid, dev: state.dev, ino: state.ino, originalProfile: source, policy });
    } else {
      mounts.push(checkedMount(source, `${RUNNER_RUNTIME_HOME}/${AGENT_HOME_PATHS[agent]}`, user, 'directory', agent));
    }
    if (agent === 'claude' && fs.existsSync(path.join(user.home, '.claude.json'))) {
      mounts.push(checkedMount(path.join(user.home, '.claude.json'), `${RUNNER_RUNTIME_HOME}/.claude.json`, user, 'file', agent));
    }
  }
  if (modes && !mounts.some((mount) => mount.agent === 'codex')) throw new Error('resource controls require a Codex dev home');
  return { agents: [...new Set(mounts.map((entry) => entry.agent))].sort(), mounts };
}

export function reviewAgentHomes(homes, user) {
  for (const mount of homes?.mounts || []) {
    if (mount.agent === 'codex' && mount.policy) {
      codexPolicy(user, mount.originalProfile, mount.policy.workspace, mount.policy.modes);
    }
  }
}

export function validateAgentMounts(mounts = [], identity, workload = 'dev', workspace, { allowUnprepared = false } = {}) {
  workloadName(workload);
  if (!Array.isArray(mounts) || (workload !== 'dev' && mounts.length)) {
    throw new Error('agent mounts require the dev workload');
  }
  if (mounts.some((mount) => mount.agent === 'gemini') && mounts.some((mount) => mount.agent === 'antigravity')) {
    throw new Error('Gemini and Antigravity state overlap; select only one state mount');
  }
  validateCodexAliases(mounts);
  const destinations = new Set();
  return mounts.map((mount) => {
    const expectedTarget = `${RUNNER_RUNTIME_HOME}/${AGENT_HOME_PATHS[mount.agent]}${mount.kind === 'file' ? '.json' : ''}`;
    if (!AGENTS.includes(mount.agent) || mount.target !== expectedTarget
      || !['directory', 'file'].includes(mount.kind)
      || (mount.kind === 'file' && mount.agent !== 'claude')
      || mount.mode !== 'rw' || destinations.has(mount.target)) {
      throw new Error('invalid or duplicate agent mount destination');
    }
    destinations.add(mount.target);
    let current;
    if (mount.agent === 'codex') {
      if (!mount.policy || mount.policy.version !== 3 || mount.originalProfile !== mount.policy.codex
          || mount.source !== mount.policy.codex || (workspace && mount.policy.workspace !== workspace)) {
        throw new Error('invalid Codex workspace or missing version 3 policy; recreate the workload');
      }
      const policy = codexPolicy({ ...identity, home: mount.policy.home }, mount.originalProfile,
        mount.policy.workspace, mount.policy.modes);
      const state = policy.resources.find((resource) => resource.source === policy.codex
        && resource.target === mount.target);
      if (!state) throw new Error('Codex manifest is missing its host profile mount');
      current = { agent: 'codex', source: state.source, target: state.target, kind: 'directory', mode: 'rw',
        uid: identity.uid, dev: state.dev, ino: state.ino, originalProfile: mount.originalProfile, policy };
      if (!sameAgentMounts([current], [mount])) throw new Error('Codex resources changed; learn again');
    } else {
      if (mount.policy || mount.originalProfile) throw new Error('only Codex mounts carry a resource policy');
      current = checkedMount(mount.source, mount.target, identity, mount.kind, mount.agent);
    }
    if (mount.uid !== current.uid || (mount.kind === 'directory'
      && (mount.dev !== current.dev || mount.ino !== current.ino))) {
      throw new Error('agent home identity changed; learn the dev workload again');
    }
    return current;
  });
}

export function sameAgentMounts(left = [], right = []) {
  const resourceBinding = (resource) => ({ ...resource,
    ...(resource.identity && !['credentials', 'configuration'].includes(resource.category)
      ? { identity: { dev: resource.identity.dev, ino: resource.identity.ino,
        uid: resource.identity.uid, kind: resource.identity.kind } } : {}),
  });
  const bindings = (mounts) => mounts.map((mount) => ({
    agent: mount.agent, source: mount.source, target: mount.target,
    kind: mount.kind, mode: mount.mode, uid: mount.uid,
    ...(mount.kind === 'directory' ? { dev: mount.dev, ino: mount.ino } : {}),
    ...(mount.originalProfile ? { originalProfile: mount.originalProfile } : {}),
    ...(mount.policy ? { policy: { ...mount.policy, resources: mount.policy.resources
      .map(resourceBinding).sort((a, b) => a.target.localeCompare(b.target)) } } : {}),
  })).sort((a, b) => a.target.localeCompare(b.target));
  return stableStringify(bindings(left)) === stableStringify(bindings(right));
}

export function verifyLiveAgentMounts(inspected, mounts = [], initPid, { forceReadOnly = false } = {}) {
  validateAgentMounts(mounts, { uid: mounts[0]?.uid }, 'dev');
  for (const mount of flattenedAgentMounts(mounts)) {
    const actual = inspected.Mounts?.find((entry) => entry.Destination === mount.target);
    const writable = mount.mode === 'rw' && (mount.agent === 'codex' || !forceReadOnly);
    if (!actual || actual.Type !== 'bind' || actual.Source !== mount.source || actual.RW !== writable) {
      throw new Error(`runner agent mount does not match its launch description: ${mount.agent}`);
    }
    if (!Number.isSafeInteger(initPid) || initPid <= 0) throw new Error('agent mount verification requires the live runner PID');
    const live = fs.statSync(`/proc/${initPid}/root${mount.target}`);
    const host = fs.statSync(mount.source);
    if (live.dev !== host.dev || live.ino !== host.ino) throw new Error('live agent mount identity changed');
    if (mount.agent === 'codex' && (String(host.dev) !== mount.dev || String(host.ino) !== mount.ino)) {
      throw new Error('Codex resource generation changed before release');
    }
  }
}
