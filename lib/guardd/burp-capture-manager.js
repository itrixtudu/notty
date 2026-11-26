/** Durable, owner-bound diagnostic Burp sessions. Never grants policy authority. */
import fs from 'node:fs/promises';
import { constants } from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import net from 'node:net';
import { randomUUID, randomBytes, X509Certificate, createHash } from 'node:crypto';
import { spawn, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { startBurpArchiveViewer, stopBurpArchiveViewer } from './burp-archive-viewer.js';
import { DockerClient } from './docker-client.js';
import { startManagedHttpCapture, recoverManagedHttpCapture, stopManagedHttpCapture,
  cleanupManagedHttpCaptureContainer, cleanupManagedHttpCaptureNetwork,
  cleanupManagedHttpCaptureCa } from './http-capture-manager.js';

const ID = /^[a-f0-9]{64}$/;
const CAPTURE = /^[a-f0-9-]{36}$/;
const LABEL = 'io.notty.burp.capture';
const active = new Set(['preparing', 'waiting-for-setup', 'running', 'review', 'stopping', 'cleanup-pending']);
const queues = new Map();
function root(input = {}) { return path.resolve(input.root || (process.getuid() === 0 ? '/var/lib/nosh-guard/burp' : path.join(os.homedir(), '.local/state/nosh/burp'))); }
function owner(input) {
  const uid = input.ownerUid ?? process.getuid();
  if (!Number.isSafeInteger(uid) || uid < 0 || (process.getuid() !== 0 && uid !== process.getuid())) throw new Error('capture owner is invalid');
  return uid;
}
function directory(id, input) {
  if (!CAPTURE.test(id)) throw new Error('invalid Burp capture ID');
  return path.join(root(input), id);
}
async function privateDirectory(target) {
  await fs.mkdir(target, { recursive: true, mode: 0o700 });
  const s = await fs.lstat(target);
  if (await fs.realpath(target) !== target || !s.isDirectory() || s.uid !== process.getuid() || (s.mode & 0o077)) throw new Error(`unsafe capture directory: ${target}`);
}
async function save(session, input) {
  const dir = directory(session.captureId, input);
  await privateDirectory(dir);
  const temporary = path.join(dir, `${randomUUID()}.tmp`);
  const handle = await fs.open(temporary, 'wx', 0o600);
  try { await handle.writeFile(JSON.stringify(session) + '\n'); await handle.sync(); } finally { await handle.close(); }
  await fs.rename(temporary, path.join(dir, 'session.json'));
  const parent = await fs.open(dir, constants.O_RDONLY);
  try { await parent.sync(); } finally { await parent.close(); }
}
async function locked(key, action) {
  const previous = queues.get(key) || Promise.resolve();
  const current = previous.catch(() => {}).then(async () => {
    const lockRoot = path.join(os.tmpdir(), `nosh-burp-locks-${process.getuid()}`);
    await privateDirectory(lockRoot);
    const lock = path.join(lockRoot, createHash('sha256').update(key).digest('hex'));
    try { await fs.mkdir(lock, { mode: 0o700 }); } catch (error) {
      if (error.code !== 'EEXIST') throw error;
      throw new Error(`another capture operation holds ${lock}; inspect its owner.json before retrying`);
    }
    await fs.writeFile(path.join(lock, 'owner.json'), JSON.stringify({ pid: process.pid, key }), { flag: 'wx', mode: 0o600 });
    try { return await action(); } finally { await fs.rm(lock, { recursive: true }); }
  });
  queues.set(key, current);
  try { return await current; } finally { if (queues.get(key) === current) queues.delete(key); }
}
function docker(args, deps = {}, allowMissing = false) {
  const r = (deps.spawnSyncImpl || spawnSync)('docker', args, { encoding: 'utf8', timeout: 20000, maxBuffer: 1024 * 1024 });
  if (r.error || r.status !== 0) {
    if (allowMissing && !r.error && /no such (container|network|object)/i.test(r.stderr || '')) return null;
    throw new Error(`Burp Docker ${args[0]} failed: ${r.error?.message || String(r.stderr || '').slice(0, 300)}`);
  }
  return String(r.stdout || '').trim();
}
function inspect(id, deps) {
  const value = docker(['inspect', id], deps, true);
  if (value === null) return null;
  const items = JSON.parse(value);
  if (items.length !== 1 || items[0].Id !== id) throw new Error('Docker capture identity mismatch');
  return items[0];
}
function verifiedContainer(s, deps) {
  if (!ID.test(s.containerId || '')) throw new Error('capture container identity is unresolved');
  const item = inspect(s.containerId, deps);
  if (item && (item.Image !== s.imageId || item.Config?.Labels?.[LABEL] !== s.captureId || item.Config?.Labels?.['io.notty.burp.attempt'] !== s.attemptId)) throw new Error('capture container ownership changed');
  return item;
}

function recorderLink(s, deps) {
  const networks = JSON.parse(docker(['network', 'inspect', s.networkId], deps));
  const n = networks[0];
  if (networks.length !== 1 || n.Id !== s.networkId || n.Labels?.[LABEL] !== s.captureId
    || n.Labels?.['io.notty.burp.attempt'] !== s.attemptId) throw new Error('Burp internal network ownership changed');
  const endpoint = n.Containers?.[s.recorder.containerId];
  if (!endpoint) return null;
  const ip = endpoint.IPv4Address?.split('/')[0];
  const mac = endpoint.MacAddress?.toLowerCase();
  if (net.isIP(ip) !== 4 || !/^[a-f0-9]{2}(?::[a-f0-9]{2}){5}$/.test(mac || '')) {
    throw new Error('Burp upstream recorder endpoint is unavailable');
  }
  return { ip, mac };
}

function clearUnadmittedRecorder(s, deps) {
  const pending = s.recoveringRecorder;
  if (!pending) return;
  if (pending.containerMayExist || pending.containerCreationUnknown) {
    (deps.recorderRemove || cleanupManagedHttpCaptureContainer)(pending, deps);
  }
  // A recovery attempt borrows this session's CA and outbound bridge.
  delete s.recoveringRecorder;
}
export async function readManagedBurpCapture(id, input = {}) {
  const dir = directory(id, input);
  const handle = await fs.open(path.join(dir, 'session.json'), constants.O_RDONLY | constants.O_NOFOLLOW);
  try {
    const stat = await handle.stat();
    if (await fs.realpath(dir) !== dir || !stat.isFile() || stat.nlink !== 1 || stat.uid !== process.getuid() || stat.mode & 0o077 || stat.size > 1024 * 1024) throw new Error('unsafe Burp session record');
    const s = JSON.parse(await handle.readFile('utf8'));
    if (s.schemaVersion !== 1 || s.captureId !== id || (!(input.allOwners === true && process.getuid() === 0) && s.ownerUid !== owner(input)) || s.root !== dir) throw new Error('Burp session owner or identity mismatch');
    const runtime = s.purpose === 'inspection';
    const collectorDir = runtime && s.recorder ? path.dirname(s.recorder.evidencePath) : path.join(dir, 'http-capture');
    if (runtime && s.recorder) {
      const relative = path.relative(path.join(s.bundleDir, 'http-capture'), collectorDir);
      if (!path.isAbsolute(s.bundleDir) || (relative && !/^attempt-[a-f0-9-]{36}$/.test(relative))) {
        throw new Error('Burp recorder escaped its inspection directory');
      }
    }
    for (const [key, expected] of [['burpRoot', path.join(dir, 'desktop')], ['caPath', path.join(dir, 'burp-ca.pem')],
      ['flowPath', path.join(collectorDir, 'flows.mitm')], ['metadataPath', path.join(collectorDir, runtime ? 'http.ndjson' : 'debug.ndjson')]]) {
      if (s[key] != null && s[key] !== expected) throw new Error('Burp artifact path escaped its private session');
    }
    return s;
  } finally { await handle.close(); }
}
export async function listManagedBurpCaptures(input = {}) {
  let names;
  try { names = await fs.readdir(root(input)); } catch (e) { if (e.code === 'ENOENT') return []; throw e; }
  const sessions = [];
  for (const name of names.filter(value => CAPTURE.test(value))) {
    try { sessions.push(await readManagedBurpCapture(name, input)); } catch (e) {
      if (e.message !== 'Burp session owner or identity mismatch') throw e;
    }
  }
  return sessions;
}
function reconcileCreation(session, deps) {
  for (const [kind, field, pending] of [['container', 'containerId', 'containerCreationUnknown'], ['network', 'networkId', 'networkCreationUnknown']]) {
    if (!session[pending]) continue;
    const args = kind === 'container' ? ['ps', '-aq', '--no-trunc'] : ['network', 'ls', '-q', '--no-trunc'];
    const ids = docker([...args, '--filter', `label=${LABEL}=${session.captureId}`, '--filter', `label=io.notty.burp.attempt=${session.attemptId}`], deps).split(/\s+/).filter(Boolean);
    if (ids.length !== 1 || !ID.test(ids[0])) throw new Error(`Burp ${kind} creation outcome is unresolved; retain capture ${session.captureId} and inspect its attempt labels`);
    const inspected = JSON.parse(docker(kind === 'container' ? ['inspect', ids[0]] : ['network', 'inspect', ids[0]], deps))[0];
    const labels = kind === 'container' ? inspected?.Config?.Labels : inspected?.Labels;
    if (inspected?.Id !== ids[0] || labels?.[LABEL] !== session.captureId || labels?.['io.notty.burp.attempt'] !== session.attemptId || (kind === 'container' && inspected.Image !== session.imageId)) throw new Error('Burp creation receipt ownership mismatch');
    session[field] = ids[0]; session[pending] = false;
  }
}
async function imageIdentity(input, deps) {
  const receiptPath = deps.imageReceipt || '/etc/nosh-guard/burp-image.json';
  const info = await fs.lstat(receiptPath);
  if (!info.isFile() || info.isSymbolicLink() || info.nlink !== 1 || info.uid !== (deps.imageReceipt ? process.getuid() : 0) || info.mode & 0o022) throw new Error('Burp image receipt is unsafe');
  const receipt = JSON.parse(await fs.readFile(receiptPath, 'utf8'));
  if (!/^sha256:[a-f0-9]{64}$/.test(receipt.imageId || '') || !ID.test(receipt.jarSha256 || '')) throw new Error('provide the approved local Burp image receipt before profiling');
  const images = JSON.parse(docker(['image', 'inspect', receipt.imageId], deps));
  if (images.length !== 1 || images[0].Id !== receipt.imageId || images[0].Config?.Labels?.['io.notty.burp.ui-abi'] !== '1'
      || images[0].Config?.Labels?.['io.notty.burp.version'] !== '2026.11.1'
      || images[0].Config?.Labels?.['io.notty.burp.jar-sha256'] !== receipt.jarSha256) throw new Error('local Burp image ABI does not match');
  return receipt.imageId;
}
async function readOutput(session, name, makePublic = false) {
  const handle = await fs.open(path.join(session.burpRoot, name), constants.O_RDONLY | constants.O_NOFOLLOW);
  try {
    const info = await handle.stat();
    if (!info.isFile() || info.nlink !== 1 || info.uid !== session.ownerUid || info.size > 65536 || info.mode & 0o022) throw new Error('unsafe Burp output file');
    const bytes = await handle.readFile();
    if (makePublic) await handle.chmod(0o644);
    return bytes;
  } finally { await handle.close(); }
}
async function availablePort() {
  const server = net.createServer();
  await new Promise((resolve, reject) => { server.once('error', reject); server.listen(0, '127.0.0.1', resolve); });
  const port = server.address().port;
  await new Promise(resolve => server.close(resolve));
  return port;
}
async function profileOwner() {
  const stat = await fs.readFile('/proc/self/stat', 'utf8');
  const argv = await fs.readFile('/proc/self/cmdline');
  return { pid: process.pid, uid: process.getuid(), startTime: stat.slice(stat.lastIndexOf(')') + 2).trim().split(/\s+/)[19], cmdlineDigest: createHash('sha256').update(argv).digest('hex') };
}
async function processIdentity(pid) {
  const stat = await fs.readFile(`/proc/${pid}/stat`, 'utf8');
  const info = await fs.stat(`/proc/${pid}`);
  const argv = await fs.readFile(`/proc/${pid}/cmdline`);
  return { pid, uid: info.uid, startTime: stat.slice(stat.lastIndexOf(')') + 2).trim().split(/\s+/)[19], cmdlineDigest: createHash('sha256').update(argv).digest('hex') };
}
async function ensureUiBridge(session, input, deps) {
  if (deps.spawnSyncImpl) return;
  if (session.uiBridgeProcess) {
    try {
      if (JSON.stringify(await processIdentity(session.uiBridgeProcess.pid)) === JSON.stringify(session.uiBridgeProcess)) return;
    } catch { /* A dead bridge can be recreated without signalling its former PID. */ }
  }
  const environment = { ...process.env };
  delete environment.NODE_OPTIONS; delete environment.NODE_PATH;
  const child = spawn(process.execPath, [fileURLToPath(new URL('../../scripts/nosh-burp-ui-bridge.mjs', import.meta.url)), session.captureId, root(input)], {
    detached: true, stdio: ['ignore', 'ignore', 'ignore', 'ipc'], env: environment,
  });
  try {
    await new Promise((resolve, reject) => {
      const timeout = setTimeout(() => reject(new Error('Burp localhost UI bridge did not become ready')), 15000);
      const finish = error => { clearTimeout(timeout); error ? reject(error) : resolve(); };
      child.once('error', finish);
      child.once('exit', () => finish(new Error('Burp localhost UI bridge exited')));
      child.once('message', value => finish(value.ready ? null : new Error(value.error || 'Burp UI bridge failed')));
    });
    session.uiBridgeProcess = await processIdentity(child.pid);
    await save(session, input);
  } finally {
    if (child.connected) child.disconnect();
    child.unref();
  }
}
async function startBuildMonitor(session, deps) {
  if (session.phase !== 'build' || process.getuid() === 0 || deps.spawnSyncImpl) return;
  const environment = { ...process.env };
  delete environment.NODE_OPTIONS; delete environment.NODE_PATH;
  const child = spawn(process.execPath, [fileURLToPath(new URL('../../scripts/nosh-burp-monitor.mjs', import.meta.url)), session.captureId], {
    detached: true, stdio: 'ignore', env: environment,
  });
  await new Promise((resolve, reject) => { child.once('spawn', resolve); child.once('error', reject); });
  child.unref();
}
async function admitReady(session, input, deps) {
  const ready = JSON.parse(await readOutput(session, 'ready.json'));
  const cert = await readOutput(session, 'burp-ca.pem');
  if (cert.includes(Buffer.from('PRIVATE KEY'))) throw new Error('Burp public CA contains private key');
  new X509Certificate(cert);
  if (ready.proxyPort !== 8080 || ready.uiPort !== 6080 || ready.caFile !== '/private/burp-ca.pem') throw new Error('Burp is not ready');
  try { await fs.writeFile(session.caPath, cert, { flag: 'wx', mode: 0o444 }); } catch (error) {
    if (error.code !== 'EEXIST') throw error;
    const handle = await fs.open(session.caPath, constants.O_RDONLY | constants.O_NOFOLLOW);
    try {
      const stat = await handle.stat();
      if (!stat.isFile() || stat.uid !== process.getuid() || stat.nlink !== 1 || stat.mode & 0o022
          || !(await handle.readFile()).equals(cert)) throw new Error('published Burp CA changed');
    } finally { await handle.close(); }
  }
  const item = verifiedContainer(session, deps);
  if (!item?.State?.Running) throw new Error('Burp is not running');
  session.proxyIpv4 = item.NetworkSettings.Networks[session.networkName]?.IPAddress;
  if (net.isIP(session.proxyIpv4) !== 4) throw new Error('Burp internal network address is unavailable');
  session.state = 'running'; session.runId = input.runId; session.profileRunId = input.runId;
  if (session.phase === 'build') session.profileProcess = await profileOwner();
  delete session.error;
  await save(session, input); await startBuildMonitor(session, deps); return session;
}
export async function startManagedBurpCapture(input, deps = {}) {
  const uid = owner(input);
  return locked(`${root(input)}:${uid}`, async () => {
    const existing = (await listManagedBurpCaptures(input)).find(s => active.has(s.state));
    if (existing) {
      if (existing.state !== 'waiting-for-setup' || existing.workspace !== (input.workspace || input.workdir) || existing.phase !== input.phase
        || existing.purpose === 'inspection' || input.purpose === 'inspection') throw new Error(`Burp session ${existing.captureId} is active; open or stop it before starting another`);
      if (await imageIdentity(input, deps) !== existing.imageId) throw new Error('pending Burp image changed; stop its session first');
      try { return await admitReady(existing, input, deps); } catch (error) {
        error.message = `Burp capture ${existing.captureId} is waiting for setup: ${error.message}; open it, finish setup, then retry profiling`;
        error.captureId = existing.captureId; throw error;
      }
    }
    const imageId = await imageIdentity(input, deps);
    const other = docker(['ps', '-aq', '--no-trunc', '--filter', `label=io.notty.burp.owner=${uid}`], deps);
    if (other) throw new Error('this user already has a Burp desktop; list and stop its capture before starting another');
    if (!['dev', 'run', 'build'].includes(input.phase) || !path.isAbsolute(input.workspace || input.workdir || '')) throw new Error('Burp requires a profiling phase and absolute workspace');
    const captureId = randomUUID();
    const dir = directory(captureId, input);
    const runtime = input.purpose === 'inspection';
    await privateDirectory(dir);
    const s = { schemaVersion: 1, provider: 'burp', captureId, runId: input.runId, profileRunId: input.runId,
      ownerUid: uid, ownerGid: input.ownerGid ?? process.getgid(), workspace: input.workspace || input.workdir,
      phase: input.phase, root: dir, imageId, attemptId: randomUUID(), state: 'preparing', policyEligible: false,
      containerId: null, recorder: null, networkId: null, networkName: `nosh-burp-${captureId}`, proxyAlias: 'nosh-burp', proxyPort: 8080,
      burpRoot: path.join(dir, 'desktop'), caPath: path.join(dir, 'burp-ca.pem'), markers: [], stopped: false };
    if (runtime) Object.assign(s, { purpose: 'inspection', bundleDir: path.resolve(input.bundleDir || dir) });
    const persist = async () => {
      await save(s, input);
      if (runtime) await (input.onAttempt || deps.onAttempt)?.(structuredClone(s));
    };
    if (input.phase === 'build') {
      s.profileProcess = await profileOwner();
    }
    await persist();
    try {
      s.recorder = await (deps.recorderStart || startManagedHttpCapture)({ runId: runtime ? input.runId : captureId, phase: input.phase,
        purpose: runtime ? 'inspection' : 'debug', bundleDir: runtime ? s.bundleDir : dir,
        ...(runtime && { archive: input.archive, scanRules: input.scanRules,
          upstreamCaPath: input.upstreamCaPath,
          onAttempt: async recorder => { s.recorder = recorder; await persist(); } }),
        dockerfile: input.dockerfile, scriptsDirectory: input.scriptsDirectory }, deps);
      s.flowPath = s.recorder.flowPath; s.metadataPath = runtime ? s.recorder.evidencePath : s.recorder.debugPath;
      await persist();
      s.networkCreationUnknown = true; await persist();
      s.networkId = docker(['network', 'create', '--internal', '--label', `${LABEL}=${captureId}`, '--label', `io.notty.burp.attempt=${s.attemptId}`, s.networkName], deps);
      if (!ID.test(s.networkId)) throw new Error('Burp network creation outcome is unresolved');
      s.networkCreationUnknown = false;
      await persist();
      docker(['network', 'connect', '--alias', 'nosh-recorder', s.networkId, s.recorder.containerId], deps);
      if (runtime) {
        s.recorderLink = recorderLink(s, deps);
        if (!s.recorderLink) throw new Error('Burp recorder did not join its internal network');
        await persist();
      }
      await fs.mkdir(s.burpRoot, { mode: 0o700 });
      if (runtime) {
        // Keep Burp project data on a memory-backed filesystem. Preferences
        // and the per-session CA survive a recorder restart in the private desktop home.
        const home = path.join(s.burpRoot, 'home');
        await fs.mkdir(path.join(home, 'burp-data'), { mode: 0o700, recursive: true });
        if (process.getuid() === 0) await fs.chown(home, s.ownerUid, s.ownerGid);
      }
      const token = randomBytes(32).toString('base64url');
      await fs.writeFile(path.join(s.burpRoot, 'ui-token'), token, { mode: 0o600, flag: 'wx' });
      await fs.copyFile(s.recorder.caPath, path.join(s.burpRoot, 'upstream-ca.pem'));
      if (process.getuid() === 0) {
        for (const name of ['', 'ui-token', 'upstream-ca.pem']) await fs.chown(path.join(s.burpRoot, name), s.ownerUid, s.ownerGid);
      }
      s.uiPort = await availablePort();
      s.uiOrigin = `http://127.0.0.1:${s.uiPort}`;
      s.containerCreationUnknown = true; await persist();
      s.containerId = docker(['run', '--detach', '--name', `nosh-burp-owner-${uid}`, '--pull=never', '--read-only', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges=true',
        '--user', `${s.ownerUid}:${s.ownerGid}`, '--cpus', '1', '--memory', '2g', '--pids-limit', '256',
        '--tmpfs', '/tmp:rw,nosuid,nodev,size=128m,mode=1777', '--network', s.networkId, '--network-alias', s.proxyAlias,
        ...(runtime ? ['--log-driver', 'none', '--tmpfs',
          `/private/home/burp-data:rw,nosuid,nodev,noexec,size=128m,mode=0700,uid=${s.ownerUid},gid=${s.ownerGid}`] : []),
        '--label', `${LABEL}=${captureId}`, '--label', `io.notty.burp.attempt=${s.attemptId}`, '--label', `io.notty.burp.owner=${uid}`,
        '--mount', `type=bind,src=${s.burpRoot},dst=/private`,
        '--env', 'NOSH_BURP_ROOT=/private', '--env', 'NOSH_BURP_UPSTREAM_HOST=nosh-recorder', '--env', `NOSH_BURP_UPSTREAM_PORT=${s.recorder.proxyPort}`,
        '--env', `NOSH_BURP_UI_ORIGIN=${s.uiOrigin}`, imageId], deps);
      if (!ID.test(s.containerId)) throw new Error('Burp container creation outcome is unresolved');
      s.containerCreationUnknown = false;
      s.state = 'waiting-for-setup'; await persist();
      await ensureUiBridge(s, input, deps);
      const deadline = Date.now() + (deps.startupTimeoutMs ?? 120000);
      while (Date.now() < deadline) {
        if (!verifiedContainer(s, deps)?.State?.Running) throw new Error('Burp exited before readiness');
        try {
          return await admitReady(s, input, deps);
        } catch (e) { if (e.code !== 'ENOENT') throw e; }
        await new Promise(resolve => setTimeout(resolve, 200));
      }
      throw new Error(`Burp setup is pending; open capture ${captureId} and complete startup before retrying`);
    } catch (error) {
      try { reconcileCreation(s, deps); } catch (reconcileError) { s.cleanupError = reconcileError.message; }
      s.error = error.message; s.state = s.state === 'waiting-for-setup' ? s.state : 'cleanup-pending';
      await save(s, input); error.captureId = captureId; throw error;
    }
  });
}
export async function finishManagedBurpProfile(id, input = {}) {
  return locked(directory(id, input), async () => {
    const s = await readManagedBurpCapture(id, input);
    if (s.stopped || s.state === 'stopping') return s;
    s.markers.push({ kind: input.pass || 'profile-finished', time: new Date().toISOString() });
    if (!input.pass && active.has(s.state)) s.state = 'review';
    await save(s, input); return s;
  });
}
export async function openManagedBurpCapture(id, input = {}, deps = {}) {
  return locked(directory(id, input), async () => {
    const s = await readManagedBurpCapture(id, input);
    if (!active.has(s.state)) {
      if (s.purpose === 'inspection' && !s.flowPath) throw new Error('private flow retention was disabled for this inspection');
      try {
        const result = await (deps.startArchiveViewer || startBurpArchiveViewer)(s, { ...deps, onViewerAllocated: async viewer => { s.viewer = viewer; await save(s, input); } });
        s.viewer = result.viewer; await save(s, input);
        return { viewer: 'mitmproxy', url: result.url };
      } catch (error) { if (error.viewer) { s.viewer = error.viewer; await save(s, input); } throw error; }
    }
    if (!verifiedContainer(s, deps)?.State?.Running) throw new Error('Burp is not running; stop the capture to preserve its partial archive');
    await ensureUiBridge(s, input, deps);
    await readOutput(s, 'ui-token');
    const token = randomBytes(32).toString('base64url');
    const temporary = path.join(s.burpRoot, `ui-token-${randomUUID()}`);
    await fs.writeFile(temporary, token, { flag: 'wx', mode: 0o600 });
    if (process.getuid() === 0) await fs.chown(temporary, s.ownerUid, s.ownerGid);
    await fs.rename(temporary, path.join(s.burpRoot, 'ui-token'));
    return { viewer: 'burp', url: `${s.uiOrigin}/#token=${token.trim()}` };
  });
}
export async function stopManagedBurpCapture(id, input = {}, deps = {}) {
  const before = await readManagedBurpCapture(id, input);
  if (before.state === 'running') {
    if (!deps.stopProfile) throw new Error('stop the attached profiling job before stopping this capture');
    await deps.stopProfile(before);
  }
  return locked(directory(id, input), async () => {
    const s = await readManagedBurpCapture(id, input);
    if (s.viewer) {
      await (deps.stopArchiveViewer || stopBurpArchiveViewer)(s, deps);
      delete s.viewer; await save(s, input);
    }
    if (s.stopped) return s;
    reconcileCreation(s, deps);
    s.state = 'stopping'; await save(s, input);
    try {
      if (s.containerId) {
        const item = verifiedContainer(s, deps);
        if (item?.State?.Running) docker(['stop', '--time', '10', s.containerId], deps);
        if (verifiedContainer(s, deps)) docker(['rm', s.containerId], deps);
      }
      if (s.recorder && !s.recorder.stopped && (s.purpose !== 'inspection' || s.recorder.containerId)) {
        try {
          const result = await (deps.recorderStop || stopManagedHttpCapture)(s.recorder, deps);
          s.archiveComplete = result.debugArtifacts?.stats?.complete ?? result.source?.complete === true;
          if (s.purpose === 'inspection' && result.source) {
            const { content, ...descriptor } = result.source;
            s.recorder.normalizedSource = descriptor;
          }
        } catch (error) {
          if (s.purpose !== 'inspection') throw error;
          s.failure ||= 'runtime recorder finalization interrupted';
          (deps.recorderRemove || cleanupManagedHttpCaptureContainer)(s.recorder, deps);
        }
        await save(s, input);
      }
      if (s.purpose === 'inspection') clearUnadmittedRecorder(s, deps);
      if (s.purpose === 'inspection' && s.recorder?.containerMayExist) {
        (deps.recorderRemove || cleanupManagedHttpCaptureContainer)(s.recorder, deps);
      }
      if (s.networkId) {
        const inspected = docker(['network', 'inspect', s.networkId], deps, true);
        if (inspected !== null) {
          const networks = JSON.parse(inspected);
          if (networks.length !== 1 || networks[0].Id !== s.networkId || networks[0].Labels?.[LABEL] !== id || networks[0].Labels?.['io.notty.burp.attempt'] !== s.attemptId) throw new Error('Burp network ownership changed');
          docker(['network', 'rm', s.networkId], deps, true);
        }
        s.networkId = null; await save(s, input);
      }
      if (s.recorder) (deps.recorderCleanup || cleanupManagedHttpCaptureNetwork)(s.recorder, deps);
      if (s.purpose === 'inspection' && s.recorder?.caCleanupPending && s.recorder.caOwner) {
        await cleanupManagedHttpCaptureCa(s.recorder, deps);
      }
      await fs.rm(s.burpRoot, { recursive: true, force: true });
      await fs.unlink(s.caPath).catch(error => { if (error.code !== 'ENOENT') throw error; });
      s.state = s.archiveComplete && !s.failure ? 'complete' : 'partial'; s.stopped = true;
    } catch (error) { s.state = 'cleanup-pending'; s.error = error.message; await save(s, input); throw error; }
    await save(s, input); return s;
  });
}

export const markManagedBurpPass = finishManagedBurpProfile;

export async function recoverManagedBurpCapture(session, deps = {}) {
  const input = { root: path.dirname(session.root), ownerUid: session.ownerUid, runId: session.runId };
  return locked(directory(session.captureId, input), async () => {
    const s = await readManagedBurpCapture(session.captureId, input);
    if (s.purpose !== 'inspection' || s.state !== 'running' || s.runId !== input.runId) {
      throw new Error('Burp recovery requires an active ordinary inspection');
    }
    clearUnadmittedRecorder(s, deps);
    const desktop = verifiedContainer(s, deps);
    if (!desktop) throw new Error('original Burp desktop is unavailable for recovery');
    const recorder = inspect(s.recorder.containerId, deps);
    if (recorder && recorder.Config?.Labels?.['io.notty.guard.http-attempt'] !== s.recorder.attemptId) {
      throw new Error('Burp recorder ownership changed');
    }
    if (!recorder?.State?.Running) {
      s.recorder = await (deps.recorderRecover || recoverManagedHttpCapture)(s.recorder, {
        ...deps, onAttempt: async attempt => {
          s.recoveringRecorder = attempt;
          await save(s, input);
          await deps.onAttempt?.(structuredClone(s));
        },
      });
      s.flowPath = s.recorder.flowPath;
      s.metadataPath = s.recorder.evidencePath;
      delete s.recoveringRecorder;
      await save(s, input);
    }
    let link = recorderLink(s, deps);
    if (!link) {
      // Docker's CLI cannot set the MAC on a secondary network connection.
      // Burp's existing network namespace can still have the original MAC in its ARP cache.
      const client = deps.dockerClient || new DockerClient();
      await client.request('POST', `/networks/${s.networkId}/connect`, {
        Container: s.recorder.containerId,
        EndpointConfig: { Aliases: ['nosh-recorder'], MacAddress: s.recorderLink.mac },
      });
      link = recorderLink(s, deps);
    }
    if (!link || link.mac !== s.recorderLink.mac || link.ip !== s.recorderLink.ip) {
      throw new Error('Burp upstream endpoint changed during recovery');
    }
    if (!desktop.State?.Running) {
      // Require the restarted desktop to publish fresh readiness and the very same public CA.
      await fs.unlink(path.join(s.burpRoot, 'ready.json')).catch(error => { if (error.code !== 'ENOENT') throw error; });
      docker(['start', s.containerId], deps);
    }
    const endpoint = session.proxyIpv4;
    const deadline = Date.now() + (deps.startupTimeoutMs ?? 30000);
    do {
      if (!verifiedContainer(s, deps)?.State?.Running) throw new Error('Burp exited during recovery');
      try {
        const address = verifiedContainer(s, deps).NetworkSettings.Networks[s.networkName]?.IPAddress;
        if (address !== endpoint) throw new Error('Burp endpoint changed during recovery');
        return await admitReady(s, input, deps);
      } catch (error) { if (error.code !== 'ENOENT') throw error; }
      await new Promise(resolve => setTimeout(resolve, 100));
    } while (Date.now() < deadline);
    throw new Error('Burp recovery did not complete before the readiness deadline');
  });
}

/** A daemon restart adopts only resources bound to its private session records. */
export async function checkManagedBurpCaptures(input = {}, deps = {}) {
  const results = [];
  for (const session of await listManagedBurpCaptures(input)) {
    if (session.purpose === 'inspection') continue; // Ordinary runs have their own failure policy.
    if (input.captureId && session.captureId !== input.captureId) continue;
    if (!['running', 'review'].includes(session.state)) continue;
    try {
      if (!verifiedContainer(session, deps)?.State?.Running) throw new Error('Burp desktop exited');
      const recorder = session.recorder;
      const inspected = recorder?.containerId ? inspect(recorder.containerId, deps) : null;
      if (!inspected?.State?.Running || inspected.Config?.Labels?.['io.notty.guard.http-attempt'] !== recorder.attemptId) throw new Error('Burp recorder exited or changed ownership');
      results.push({ captureId: session.captureId, healthy: true });
    } catch (error) {
      if (session.state === 'running') {
        if (!deps.stopProfile) throw error;
        await deps.stopProfile(session);
      }
      const needsCleanup = await locked(directory(session.captureId, input), async () => {
        const current = await readManagedBurpCapture(session.captureId, input);
        if (current.stopped) return false;
        current.failure = error.message; current.state = 'cleanup-pending';
        await save(current, input); return true;
      });
      if (needsCleanup) {
        try { await stopManagedBurpCapture(session.captureId, input, deps); } catch { /* receipts remain retryable */ }
      }
      results.push({ captureId: session.captureId, healthy: false, error: error.message });
    }
  }
  return results;
}
