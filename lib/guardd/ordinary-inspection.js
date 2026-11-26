import crypto, { X509Certificate } from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import * as httpCapture from './http-capture-manager.js';
import * as burp from './burp-capture-manager.js';
import { finalizeRuntimeInspectionEvidence, pruneRuntimeInspectionArtifacts } from './runtime-inspection-evidence.js';

const SCRIPTS = fileURLToPath(new URL('../../scripts/', import.meta.url));
const AUDIT_SOCKET = '/run/nosh-audit.sock';
const BUNDLE = '/run/nosh-inspection-trust.pem';
const CLIENT_TRUST = '/run/nosh-inspection-certs';
const CLIENT_FILES = { NODE_EXTRA_CA_CERTS: 'node.pem', CURL_CA_BUNDLE: 'curl.pem',
  GIT_SSL_CAINFO: 'git.pem', REQUESTS_CA_BUNDLE: 'requests.pem', npm_config_cafile: 'npm.pem' };
const CAPTURE_LABEL = 'io.notty.guard.inspection';
const ID = /^[a-f0-9]{64}$/;
const now = () => new Date().toISOString();
const OWNER_KEYS = ['ownerUid', 'ownerGid', 'ownerHome'];

function strictInput(input, keys) {
  if (!input || typeof input !== 'object' || Array.isArray(input)
      || Object.keys(input).some(key => ![...OWNER_KEYS, ...keys].includes(key))
      || !Number.isSafeInteger(input.ownerUid) || input.ownerUid < 0) {
    throw new TypeError('invalid ordinary inspection request');
  }
}

function configuration(input) {
  strictInput(input, ['workdir', 'phase', 'image', 'provider', 'failureMode', 'scanRules', 'retainFlows']);
  const rules = input.scanRules ?? [];
  if (!['dev', 'run'].includes(input.phase) || !['mitmproxy', 'burp'].includes(input.provider)
      || !['best-effort', 'required'].includes(input.failureMode ?? 'best-effort')
      || !path.isAbsolute(input.workdir || '') || typeof (input.retainFlows ?? false) !== 'boolean'
      || (input.image != null && (typeof input.image !== 'string' || !input.image || input.image.length > 512))
      || !Array.isArray(rules) || rules.length > 32
      || rules.some(rule => !rule || Object.keys(rule).some(key => !['id','keyword'].includes(key))
        || typeof rule.id !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/.test(rule.id)
        || typeof rule.keyword !== 'string' || !rule.keyword || Buffer.byteLength(rule.keyword) > 256
        || /[\x00-\x1f\x7f]/.test(rule.keyword))
      || new Set(rules.map(rule => rule.id)).size !== rules.length) {
    throw new TypeError('invalid runtime inspection configuration');
  }
  return { provider: input.provider, failureMode: input.failureMode ?? 'best-effort',
    archive: input.retainFlows === true, scanRules: rules };
}

function launchOptions(run) {
  const session = run.inspectionSession;
  const mounts = [{ source: run.audit.socketPath, target: AUDIT_SOCKET, readOnly: true }];
  const environment = { NOSH_AUDIT_REQUIRED: 'true', NOSH_AUDIT_RUN_ID: run.runId,
    NOSH_AUDIT_WORKSPACE_KEY: run.workspaceKey, NOSH_AUDIT_SOCKET: AUDIT_SOCKET };
  if (run.proxyConfigured && session) {
    const proxy = httpCapture.managedHttpRuntimeOptions({ ...session, stopped: false });
    Object.assign(environment, proxy.environment, { SSL_CERT_FILE: BUNDLE });
    for (const [key, file] of Object.entries(CLIENT_FILES)) environment[key] = CLIENT_TRUST + '/' + file;
    mounts.push({ source: path.join(run.evidenceDir, 'public-ca.pem'), target: proxy.mount.target, readOnly: true },
      { source: path.join(run.evidenceDir, 'public-trust.pem'), target: BUNDLE, readOnly: true },
      { source: path.join(run.evidenceDir, 'client-trust'), target: CLIENT_TRUST, readOnly: true });
  }
  return { runId: run.runId, captureId: run.runId, provider: run.runtimeInspection.provider,
    failureMode: run.runtimeInspection.failureMode, retainFlows: run.runtimeInspection.archive,
    scanRules: run.runtimeInspection.scanRules, labels: { [CAPTURE_LABEL]: run.runId },
    mounts, environment, networkName: run.proxyConfigured ? session?.networkName : null,
    containerId: run.containerId ?? null, status: run.httpCapture.status, gaps: run.httpCapture.gaps,
    ...(run.inspectionError && { inspectionError: run.inspectionError.split('\n', 1)[0].slice(0, 400) }) };
}

function ownerContext(run) {
  return { ownerUid: run.ownerUid, ownerGid: run.ownerGid };
}

async function verifyOwner(run) {
  const canonical = await fs.realpath(run.workdir);
  const stat = await fs.stat(canonical, { bigint: true });
  if (canonical !== run.workdir || String(stat.dev) !== run.workspaceIdentity.dev
      || String(stat.ino) !== run.workspaceIdentity.ino || Number(stat.uid) !== run.ownerUid) {
    throw new Error('inspection workspace owner or identity changed');
  }
}

function certificateBytes(bytes) {
  if (!bytes || bytes.length > 2 * 1024 * 1024) throw new Error('image trust bundle exceeds limit');
  const certificates = bytes.toString('ascii').match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g);
  if (!certificates?.length || certificates.length > 2048) throw new Error('trust bundle contains no supported public certificates');
  return certificates.map(cert => new X509Certificate(cert).toString()).join('\n') + '\n';
}

// Docker returns a tar stream even for a single known file. Never extract it
// to the host filesystem, accept only a bounded regular-file entry.
async function provisionImageTrust(docker, containerId, inspected, directory, ca) {
  const image = await docker.inspectImage(inspected.Image);
  const env = new Map((image.Config?.Env || []).map(value => {
    const at = value.indexOf('='); return [value.slice(0, at), value.slice(at + 1)];
  }));
  const cache = new Map();
  async function read(source, optional = false, followed = 0) {
    if (cache.has(source)) return cache.get(source);
    if (followed > 8 || !path.posix.isAbsolute(source) || source.length > 4096
        || source.startsWith('/proc/') || source.startsWith('/dev/')) {
      throw new Error('image defines an unsupported public trust file');
    }
    const result = await docker.readPublicTrustArchive(containerId, source);
    if (result.statusCode === 404 && optional) return null;
    if (result.statusCode !== 200 || result.truncated) throw new Error('cannot read bounded image trust bundle at ' + source);
    const tar = result.body;
    if (tar.length >= 512 && tar[156] === 50) {
      const target = tar.subarray(157, 257).toString('utf8').split('\0', 1)[0];
      if (!target) throw new Error('image trust file has an empty link target');
      return read(path.posix.resolve(path.posix.dirname(source), target), optional, followed + 1);
    }
    if (tar.length < 512 || ![0, 48].includes(tar[156])) {
      if (optional) return null;
      throw new Error('image trust bundle must resolve to a regular public certificate file');
    }
    const size = parseInt(tar.subarray(124, 136).toString('ascii').replace(/\0/g, '').trim(), 8);
    if (!Number.isSafeInteger(size) || size <= 0 || size > tar.length - 512) throw new Error('invalid image trust file');
    const certs = certificateBytes(tar.subarray(512, 512 + size));
    cache.set(source, certs);
    return certs;
  }
  let base = env.get('SSL_CERT_FILE') ? await read(env.get('SSL_CERT_FILE')) : null;
  for (const file of ['/etc/ssl/certs/ca-certificates.crt', '/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem', '/etc/ssl/cert.pem']) {
    if (base) break;
    base = await read(file, true);
  }
  if (!base) throw new Error('image has no supported public CA bundle for inspected HTTP clients');
  await fs.writeFile(path.join(directory, 'public-trust.pem'), base + '\n' + ca);
  for (const [key, file] of Object.entries(CLIENT_FILES)) {
    // A client may deliberately narrow trust to its own bundle. Unioning all
    // clients' custom roots would grant that client unrelated CAs.
    const inherited = env.get(key) ? await read(env.get(key)) : key === 'NODE_EXTRA_CA_CERTS' ? '' : base;
    const destination = path.join(directory, 'client-trust', file);
    await fs.writeFile(destination, inherited + '\n' + ca, { mode: 0o644 });
    await fs.chmod(destination, 0o644);
  }
}

async function workload(service, run) {
  if (!run.containerId) return null;
  const item = await service.docker.inspectContainer(run.containerId).catch(error => {
    if (error.statusCode !== 404) throw error;
    return null;
  });
  if (item && (item.Id !== run.containerId || item.Config?.Labels?.[CAPTURE_LABEL] !== run.runId
      || (run.imageDigest && item.Image !== run.imageDigest))) {
    throw new Error('ordinary workload identity changed');
  }
  return item;
}

async function publicCa(session) {
  const bytes = await fs.readFile(session.caPath);
  if (bytes.length > 65536 || bytes.includes('PRIVATE KEY')) throw new Error('invalid inspection public CA');
  return certificateBytes(bytes);
}

async function previousWriterStopped(service, rec) {
  if (!ID.test(rec.containerId ?? '')) return false;
  const item = await service.docker.inspectContainer(rec.containerId).catch(error => {
    if (error.statusCode !== 404) throw error;
    return null;
  });
  return item === null || (item.Id === rec.containerId
    && item.Config?.Labels?.['io.notty.guard.http-attempt'] === rec.attemptId && item.State?.Running === false);
}

async function findUnboundWorkload(service, run) {
  if (run.containerId || !run.preparedAt || !run.audit) return;
  const candidates = await service.docker.listContainers({ filters: { label: [CAPTURE_LABEL + '=' + run.runId] } });
  if (!candidates.length) return;
  if (candidates.length !== 1 || !ID.test(candidates[0].Id || '')) throw new Error('inspection workload ownership is ambiguous');
  const id = candidates[0].Id;
  const item = await workload(service, { ...run, containerId: id });
  if (!item) return;
  if (!item.Mounts?.some(mount => mount.Type === 'bind' && mount.Source === run.audit.socketPath
      && mount.Destination === AUDIT_SOCKET && mount.RW === false)
      || item.State?.Status !== 'created' || (run.image && (await service.docker.inspectImage(run.image)).Id !== item.Image)
      || !item.Config?.Env?.includes('NOSH_AUDIT_RUN_ID=' + run.runId)
      || !item.Config?.Env?.includes('NOSH_AUDIT_WORKSPACE_KEY=' + run.workspaceKey)) {
    throw new Error('unbound inspection container failed ownership verification');
  }
  run.containerId = id;
  run.imageDigest = item.Image;
  await service.store.writeRun(run);
}

function recorder(session) { return session?.recorder || session; }

async function verifyCollector(service, session) {
  const proxy = recorder(session);
  if (!ID.test(proxy?.containerId || '')) throw new Error('recorder container identity missing');
  const item = await service.docker.inspectContainer(proxy.containerId);
  if (item.Id !== proxy.containerId || !item.State?.Running
      || item.Config?.Labels?.['io.notty.guard.http-attempt'] !== proxy.attemptId
      || item.NetworkSettings?.Networks?.[proxy.networkName]?.IPAddress !== proxy.proxyIpv4
      || (proxy.proxyMac && item.NetworkSettings?.Networks?.[proxy.networkName]?.MacAddress?.toLowerCase() !== proxy.proxyMac)) {
    throw new Error('recorder exited or lost its verified network endpoint');
  }
  if (session.recorder) {
    const desktop = await service.docker.inspectContainer(session.containerId);
    if (desktop.Id !== session.containerId || !desktop.State?.Running || desktop.Image !== session.imageId
        || desktop.Config?.Labels?.['io.notty.burp.attempt'] !== session.attemptId
        || desktop.NetworkSettings?.Networks?.[session.networkName]?.IPAddress !== session.proxyIpv4
        || item.NetworkSettings?.Networks?.[session.networkName]?.NetworkID !== session.networkId) {
      throw new Error('Burp desktop or upstream recorder unavailable');
    }
  }
  const evidence = await fs.lstat(proxy.evidencePath);
  if (!evidence.isFile() || evidence.nlink !== 1 || evidence.uid !== process.geteuid()
      || evidence.mode & 0o077 || await fs.realpath(proxy.evidencePath) !== proxy.evidencePath) {
    throw new Error('recorder evidence sink is unavailable');
  }
}

// Per-session serialization covers create/bind, operator stop and timer ticks.
// This map contains only outstanding work. All ownership/evidence lives on disk.
export class OrdinaryInspection {
  constructor(service) { this.service = service; this.pending = new Map(); }

  async serial(id, operation) {
    const prior = this.pending.get(id) || Promise.resolve();
    const task = prior.catch(() => {}).then(operation);
    this.pending.set(id, task);
    try { return await task; }
    finally { if (this.pending.get(id) === task) this.pending.delete(id); }
  }

  async action(action, input) {
    if (action === 'prepare') {
      const config = configuration(input);
      const id = 'inspection-' + crypto.randomUUID();
      return this.serial(id, () => this.prepare(id, input, config));
    }
    strictInput(input, action === 'bind' ? ['captureId','containerId'] : ['captureId']);
    if (!/^inspection-[a-f0-9-]{36}$/.test(input.captureId || '')) throw new Error('invalid inspection ID');
    return this.serial(input.captureId, async () => {
      const run = await this.service.store.readRun(input.captureId);
      if (!run.ordinaryInspection || run.ownerUid !== input.ownerUid) throw new Error('inspection owner mismatch');
      if (action === 'status') return launchOptions(run);
      if (action === 'bind') return this.bind(run, input.containerId);
      if (action === 'stop') return this.finish(run, true);
      throw new Error('unknown inspection action');
    });
  }

  async save(run) { await this.service.store.writeRun(run); }

  async openGap(run, reason) {
    if (run.httpCapture.intervals.at(-1)?.endedAt === null) return;
    const startedAt = now();
    run.httpCapture.gaps.push(reason);
    run.httpCapture.intervals.push({ startedAt, endedAt: null, reason });
    run.httpCapture.status = 'partial';
    await this.save(run);
    await this.service.appendAuditEvent(run.runId, { source: 'guard.inspection',
      eventType: 'inspection.coverage.gap', observedAt: startedAt, payload: { reason } });
  }

  async prepare(id, input, runtimeInspection) {
    const { service } = this;
    const workdir = await fs.realpath(input.workdir);
    const stat = await fs.stat(workdir, { bigint: true });
    if (!stat.isDirectory() || Number(stat.uid) !== input.ownerUid) throw new Error('inspection requires the workspace owner');
    const evidenceDir = service.store.evidencePath(id);
    await fs.mkdir(evidenceDir, { mode: 0o700 });
    const run = { runId: id, name: id, mode: 'ordinary-inspection', workload: input.phase,
      status: 'preparing', ordinaryInspection: true, workdir, evidenceDir, createdAt: now(),
      ownerUid: input.ownerUid, ownerGid: Number(stat.gid), ownerHome: input.ownerHome,
      image: input.image || null, workspaceIdentity: { dev: String(stat.dev), ino: String(stat.ino) },
      workspaceKey: crypto.createHash('sha256').update(workdir).digest('hex'), runtimeInspection,
      httpCapture: { captureId: id, provider: input.provider, phase: input.phase,
        status: 'preparing', policyEligible: false, gaps: [], intervals: [] }, recoveryAttempts: 0 };
    await this.save(run);
    try {
      const capability = await service.startAuditCapability(run);
      run.audit = { required: true, socketPath: capability.socketPath, socketTarget: AUDIT_SOCKET };
      await this.save(run);
      try {
        const options = { runId: id, purpose: 'inspection', phase: input.phase, workspace: workdir,
          ...ownerContext(run), bundleDir: evidenceDir, scriptsDirectory: SCRIPTS,
          archive: runtimeInspection.archive, scanRules: runtimeInspection.scanRules,
          onAttempt: async session => { run.inspectionSession = session; await this.save(run); } };
        run.inspectionSession = input.provider === 'burp' ? await burp.startManagedBurpCapture(options)
          : await service.httpCaptureManager.start(options);
        await verifyCollector(service, run.inspectionSession);
        const ca = await publicCa(run.inspectionSession);
        await fs.writeFile(path.join(evidenceDir, 'public-ca.pem'), ca, { flag: 'wx', mode: 0o644 });
        await fs.writeFile(path.join(evidenceDir, 'public-trust.pem'), '', { flag: 'wx', mode: 0o644 });
        await fs.mkdir(path.join(evidenceDir, 'client-trust'), { mode: 0o755 });
        await fs.chmod(path.join(evidenceDir, 'client-trust'), 0o755);
        await Promise.all(['public-ca.pem','public-trust.pem'].map(file => fs.chmod(path.join(evidenceDir, file), 0o644)));
        run.proxyConfigured = true;
        run.inspectionEndpoint = { networkId: run.inspectionSession.networkId,
          proxyIpv4: run.inspectionSession.proxyIpv4, proxyPort: run.inspectionSession.proxyPort };
        run.httpCapture.status = 'ready';
      } catch (error) {
        await this.openGap(run, 'collector-start-failed');
        run.inspectionError = String(error.message).slice(0, 2048);
        if (error.captureId && input.provider === 'burp' && !run.inspectionSession) {
          const session = await burp.readManagedBurpCapture(error.captureId, ownerContext(run));
          if (session.runId === run.runId) run.inspectionSession = session;
        }
        if (runtimeInspection.failureMode === 'required') throw error;
        // A cleanup retry belongs to Guard, even when admission proceeds with
        // ordinary networking after the collector failed to start.
        await this.cleanSession(run).catch(() => { run.cleanupPending = true; });
      }
      run.status = 'prepared';
      run.preparedAt = now();
      await this.save(run);
      return launchOptions(run);
    } catch (error) {
      run.failure = { reason: 'inspection-admission-failed' };
      await this.finish(run, true);
      error.runId = id;
      throw error;
    }
  }

  async bind(run, identity) {
    const { service } = this;
    if (!ID.test(identity || '')) throw new Error('inspection bind requires an immutable container ID');
    if (run.containerId && run.containerId !== identity) throw new Error('inspection already bound to another workload');
    if (!['prepared', 'bound'].includes(run.status)) throw new Error('inspection is not awaiting workload admission');
    await verifyOwner(run);
    const item = await workload(service, { ...run, containerId: identity });
    if (item?.State?.Status !== 'created') throw new Error('inspection requires a newly created, stopped workload');
    const labels = item.Config?.Labels || {};
    if ((labels['io.notty.setup.workspace'] && labels['io.notty.setup.workspace'] !== run.workdir)
        || (labels['io.notty.setup.workload'] && labels['io.notty.setup.workload'] !== run.workload)
        || (labels['io.notty.pair.role'] && labels['io.notty.pair.role'] !== 'workload')
        || (run.workload === 'dev' && !item.Mounts?.some(m => m.Type === 'bind' && m.Source === run.workdir
          && m.Destination === run.workdir))) throw new Error('inspection workload workspace or role mismatch');
    if (run.image && (await service.docker.inspectImage(run.image)).Id !== item.Image) throw new Error('workload image changed');
    if (['host','none'].includes(item.HostConfig?.NetworkMode) || item.HostConfig?.NetworkMode?.startsWith('container:')) {
      throw new Error('inspection needs a private workload network namespace with bridge networking');
    }
    const expectedMounts = launchOptions(run).mounts;
    for (const mount of expectedMounts) {
      const actual = item.Mounts?.filter(value => value.Destination === mount.target);
      if (actual?.length !== 1 || actual[0].Type !== 'bind' || actual[0].Source !== mount.source || actual[0].RW !== false) {
        throw new Error('inspection mount does not match ' + mount.target);
      }
    }
    const protectedRoots = [service.store.root, path.dirname(run.audit.socketPath),
      ...(run.inspectionSession?.burpRoot ? [path.dirname(run.inspectionSession.burpRoot)] : [])].filter(Boolean);
    if (item.Mounts?.some(m => m.Type === 'bind' && !expectedMounts.some(expected => m.Source === expected.source && m.Destination === expected.target)
        && protectedRoots.some(root => root === m.Source || root.startsWith(m.Source.replace(/\/$/, '') + '/')
          || m.Source.startsWith(root + '/')))) throw new Error('inspection workload exposes private Guard resources');
    for (const [key,value] of Object.entries(launchOptions(run).environment)) {
      const actual = item.Config.Env.filter(entry => entry.startsWith(key + '='));
      if (actual.length !== 1 || actual[0] !== key + '=' + value) throw new Error('inspection environment does not match ' + key);
    }
    service.verifyRunnerAuditCapability(run, item);
    run.containerId = identity;
    run.imageDigest = item.Image;
    await this.save(run);
    if (run.status === 'bound') return launchOptions(run);
    if (run.proxyConfigured) {
      try {
        const ca = await fs.readFile(path.join(run.evidenceDir, 'public-ca.pem'), 'ascii');
        await provisionImageTrust(service.docker, identity, item, run.evidenceDir, ca);
        if (!item.NetworkSettings?.Networks?.[run.inspectionSession.networkName]) {
          await service.docker.connectNetwork(run.inspectionSession.networkId, identity);
        }
        const attached = await workload(service, run);
        const endpoint = attached?.NetworkSettings?.Networks?.[run.inspectionSession.networkName];
        const network = await service.docker.inspectNetwork(run.inspectionSession.networkId);
        // Created containers can defer endpoint materialization until start.
        // Confirm the name against the immutable network ID before admission.
        if (!endpoint || network.Id !== run.inspectionSession.networkId || network.Name !== run.inspectionSession.networkName ||
            (endpoint.NetworkID && endpoint.NetworkID !== network.Id)) throw new Error('inspection network attachment changed');
        await verifyCollector(service, run.inspectionSession);
      } catch (error) {
        await this.openGap(run, 'inspection-setup-failed');
        run.inspectionError = String(error.message).slice(0,2048);
        if (run.runtimeInspection.failureMode === 'required') {
          await this.finish(run, true, 'required-inspection-setup-failed');
          throw error;
        }
        const original = await workload(service, run);
        if (original?.State?.Status !== 'created') throw new Error('inspection fallback requires a never-started workload');
        await service.docker.removeContainer(identity, false);
        run.containerId = null;
        run.imageDigest = null;
        run.proxyConfigured = false;
        await this.save(run);
        await this.cleanSession(run).catch(() => { run.cleanupPending = true; });
        await this.save(run);
        return { ...launchOptions(run), recreate: true };
      }
    }
    // Only the invoking owner's actual Codex profile may feed the host collector.
    const source = path.join(run.ownerHome || '/', '.codex');
    const codexHome = item.Config.Env?.find(entry => entry.startsWith('CODEX_HOME='))?.slice(11);
    const verified = codexHome && item.Mounts?.some(m => m.Source === source && m.Destination === codexHome)
      && await fs.realpath(source) === source && (await fs.stat(source)).uid === run.ownerUid;
    const collector = await service.startCodexAuditCollector(run, { Env: verified ? ['CODEX_HOME=' + codexHome] : [],
      HostConfig: { Binds: verified ? [source + ':' + codexHome + ':ro'] : [] } });
    if (collector) run.audit.codexCollector = { required: true };
    run.status = 'bound';
    if (run.proxyConfigured) run.httpCapture.status = 'running';
    await this.save(run);
    return launchOptions(run);
  }

  async cleanSession(run) {
    let session = run.inspectionSession;
    if (!session || run.captureCleaned) return;
    const { service } = this;
    await this.cleanInterruptedRecovery(run);
    let result;
    if (run.runtimeInspection.provider === 'burp') {
      const context = ownerContext(run);
      await burp.finishManagedBurpProfile(session.captureId, context);
      session = await burp.stopManagedBurpCapture(session.captureId, context);
      run.inspectionSession = session;
      result = session.recorder?.normalizedSource ? { source: session.recorder.normalizedSource } : null;
    } else {
      if (!session.stopped && session.containerId) {
        try { result = await service.httpCaptureManager.stop(session); }
        catch {
          await this.openGap(run, 'collector-finalization-failed');
          await httpCapture.cleanupManagedHttpCaptureContainer(session);
        }
      } else if (session.containerMayExist || session.containerCreationUnknown) {
        await httpCapture.cleanupManagedHttpCaptureContainer(session);
      }
      if (session.networkCreated || session.networkCreationUnknown) {
        await httpCapture.cleanupManagedHttpCaptureNetwork(session);
      }
      if (session.caCleanupPending && session.caOwner) {
        const directory = await fs.lstat(session.confdir).catch(error => {
          if (error.code !== 'ENOENT') throw error;
          return null;
        });
        if (directory) await httpCapture.cleanupManagedHttpCaptureCa(session);
        else session.caCleanupPending = false;
      }
    }
    await this.save(run);
    const rec = recorder(session);
    for (const prior of run.inspectionAttempts || []) {
      if (prior.attemptId !== rec?.attemptId && await previousWriterStopped(service, prior)) {
        await finalizeRuntimeInspectionEvidence(service, run, { session: prior, result: null });
      }
    }
    if (rec?.evidencePath && run.proxyConfigured) {
      const evidence = await finalizeRuntimeInspectionEvidence(service, run, { session: rec, result });
      if (!evidence.source) await this.openGap(run, 'collector-evidence-missing');
      else if (evidence.source.complete === false || result?.debugArtifacts?.stats?.complete === false
          || (session.recorder && session.archiveComplete === false)) {
        // A partially observed exchange is distinct from a timed collector outage.
        if (!run.httpCapture.gaps.includes('incomplete-capture-evidence')) run.httpCapture.gaps.push('incomplete-capture-evidence');
      }
      if (rec.flowPath) run.httpCapture.flowPath = rec.flowPath;
      run.httpCapture.metadataPath = rec.evidencePath;
    }
    run.captureCleaned = true;
    run.cleanupPending = false;
    await this.save(run);
  }

  async cleanInterruptedRecovery(run) {
    const receipt = run.inspectionRecovery;
    if (!receipt) return;
    const pending = receipt.recoveringRecorder || recorder(receipt);
    if (pending && pending.attemptId !== recorder(run.inspectionSession)?.attemptId) {
      if (!pending.stopped && (pending.containerMayExist || pending.containerCreationUnknown)) {
        await httpCapture.cleanupManagedHttpCaptureContainer(pending);
      }
      if (pending.stopped || await previousWriterStopped(this.service, pending)) {
        await finalizeRuntimeInspectionEvidence(this.service, run, { session: pending, result: null });
      }
    }
    // Replacement attempts borrow the admitted bridge and CA. Their cleanup
    // ends at the container; the original ownership receipt releases both.
    delete run.inspectionRecovery;
    await this.save(run);
  }

  async finish(run, stopWorkload, reason = null) {
    if (['failed','stopped'].includes(run.status) && !run.cleanupPending) return run.httpCapture;
    run.status = 'stopping';
    run.cleanupPending = true;
    if (reason) run.failure = { reason };
    await this.save(run);
    await findUnboundWorkload(this.service, run);
    let item = await workload(this.service, run);
    if (item?.State?.Running && stopWorkload) {
      await this.service.docker.stopContainer(run.containerId).catch(error => {
        if (![304,404].includes(error.statusCode)) throw error;
      });
      item = await workload(this.service, run);
    }
    if (item?.State?.Running) throw new Error('workload is still running during inspection finalization');
    if (item?.State?.Status === 'created') {
      await this.service.docker.removeContainer(run.containerId, false);
      item = null;
    }
    const session = run.inspectionSession;
    if (item && session?.networkId && item.NetworkSettings?.Networks?.[session.networkName]?.NetworkID === session.networkId) {
      await this.service.docker.disconnectNetwork(session.networkId, run.containerId).catch(error => {
        if (error.statusCode !== 404) throw error;
      });
    }
    await this.cleanSession(run);
    await this.service.closeAuditCapability(run, { eventType: 'guard.inspection.finished',
      payload: { provider: run.runtimeInspection.provider, failure: run.failure?.reason || null,
        gaps: run.httpCapture.gaps.length } });
    run.status = run.failure ? 'failed' : 'stopped';
    run.finishedAt = now();
    run.cleanupPending = false;
    run.httpCapture.status = run.failure ? 'failed' : run.httpCapture.gaps.length ? 'partial' : 'complete';
    await this.save(run);
    await pruneRuntimeInspectionArtifacts(this.service, run.ownerUid);
    return run.httpCapture;
  }

  async supervise(run, restart) {
    if (!run.ordinaryInspection || (['failed','stopped'].includes(run.status) && !run.cleanupPending)) return;
    // On daemon restart the authenticated audit socket was lost, even if the
    // HTTP collector survived. Enforce the ledger's independent contract.
    if (restart) {
      await this.openGap(run, 'guard-audit-discontinuity');
      await this.finish(run, true, 'guard-audit-discontinuity');
      return;
    }
    if (run.status === 'stopping') { await this.finish(run, true); return; }
    if (!run.containerId) {
      if (Date.now() - Date.parse(run.createdAt) > 300_000) await this.finish(run, true, 'workload-never-bound');
      return;
    }
    const item = await workload(this.service, run);
    if (item?.State?.Status === 'created') {
      if (Date.now() - Date.parse(run.createdAt) > 300_000) await this.finish(run, true, 'workload-never-started');
      return;
    }
    if (!item?.State?.Running) { await this.finish(run, false); return; }
    if (run.status !== 'running') {
      run.status = 'running';
      await this.save(run);
    }
    try {
      await verifyOwner(run);
      this.service.verifyRunnerAuditCapability(run, item);
    } catch {
      await this.openGap(run, 'audit-capability-lost');
      await this.finish(run, true, 'audit-capability-lost');
      return;
    }
    if (!run.proxyConfigured) {
      if (run.cleanupPending) await this.cleanSession(run);
      return;
    }
    try {
      await verifyCollector(this.service, run.inspectionSession);
      if (run.inspectionSession.proxyIpv4 !== run.inspectionEndpoint.proxyIpv4 ||
          run.inspectionSession.proxyPort !== run.inspectionEndpoint.proxyPort ||
          run.inspectionSession.networkId !== run.inspectionEndpoint.networkId) {
        throw new Error('live inspector endpoint differs from the workload binding');
      }
      if (item.NetworkSettings?.Networks?.[run.inspectionSession.networkName]?.NetworkID !== run.inspectionSession.networkId) {
        throw new Error('workload disconnected from inspection network');
      }
      if (run.httpCapture.intervals.at(-1)?.endedAt === null) await this.endGap(run);
    } catch {
      await this.openGap(run, 'collector-unavailable');
      if (run.runtimeInspection.failureMode === 'required') {
        await this.finish(run, true, 'required-collector-unavailable');
        return;
      }
      if (run.recoveryAttempts >= 3) return;
      run.recoveryAttempts++;
      await this.cleanInterruptedRecovery(run);
      const prior = run.inspectionSession;
      const priorRec = recorder(prior);
      // Persist the previous attempt identity before replacing the container.
      run.inspectionAttempts ||= [];
      if (!run.inspectionAttempts.some(rec => rec.attemptId === priorRec.attemptId)) {
        run.inspectionAttempts.push({ runId: run.runId, attemptId: priorRec.attemptId,
          containerId: priorRec.containerId, evidencePath: priorRec.evidencePath, debugPath: priorRec.debugPath,
          flowPath: priorRec.flowPath, collectorIdentity: priorRec.collectorIdentity });
      }
      await this.save(run);
      const options = { onAttempt: async current => { run.inspectionRecovery = current; await this.save(run); } };
      try {
        const recovered = prior.recorder ? await burp.recoverManagedBurpCapture(prior, options)
          : await (this.service.httpCaptureManager.recover || httpCapture.recoverManagedHttpCapture)(prior, options);
        if (recovered.proxyIpv4 !== run.inspectionEndpoint.proxyIpv4 || recovered.proxyPort !== run.inspectionEndpoint.proxyPort
            || recovered.networkId !== run.inspectionEndpoint.networkId
            || await publicCa(recovered) !== await fs.readFile(path.join(run.evidenceDir, 'public-ca.pem'), 'ascii')) {
          throw new Error('collector recovery changed the verified endpoint or public CA');
        }
        await verifyCollector(this.service, recovered);
        run.inspectionSession = recovered;
        await this.save(run);
        const attached = await workload(this.service, run);
        if (attached?.NetworkSettings?.Networks?.[recovered.networkName]?.NetworkID !== recovered.networkId) return;
        delete run.inspectionRecovery;
        await this.endGap(run);
      } finally {
        // A crashed writer may have produced complete, attributable exchanges
        // before it lost its terminal record. Import those as partial evidence.
        if (await previousWriterStopped(this.service, priorRec)) {
          await finalizeRuntimeInspectionEvidence(this.service, run, { session: priorRec, result: null });
        }
      }
    }
  }

  async endGap(run) {
    const endedAt = now();
    run.httpCapture.intervals.at(-1).endedAt = endedAt;
    run.httpCapture.status = 'running';
    await this.save(run);
    await this.service.appendAuditEvent(run.runId, { source: 'guard.inspection',
      eventType: 'inspection.coverage.resumed', observedAt: endedAt, payload: { attempt: run.recoveryAttempts } });
  }

  async tick(restart = false) {
    const runs = await this.service.store.listRuns();
    for (const run of runs) {
      if (!run.ordinaryInspection || this.pending.has(run.runId)
          || (['failed','stopped'].includes(run.status) && !run.cleanupPending)) continue;
      await this.serial(run.runId, async () => {
        const current = await this.service.store.readRun(run.runId);
        await this.supervise(current, restart);
      }).catch(error => {
        process.stderr.write('Guard inspection ' + run.runId + ': ' + error.message.slice(0, 512) + '\n');
      });
    }
  }
}
