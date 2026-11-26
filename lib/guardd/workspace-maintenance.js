import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import { constants } from 'node:fs';
import path from 'node:path';

import { canonicalWorkspace, workspaceKey } from './net-profile-store.js';
import { EbpfActivationStore } from './ebpf-activation-store.js';
import { ExecutableBaselineStore } from './executable-baseline.js';
import { deactivateToolEnvironment } from './tool-policy.js';
import { DEFAULT_GUARD_STATE_DIR } from './constants.js';

const RESERVATION = /^(?:[a-f0-9]{32}|[a-f0-9]{64})$/;

function busy(message) {
  const error = new Error(message);
  error.code = 'GUARD_WORKSPACE_MAINTENANCE';
  error.statusCode = 409;
  return error;
}

export class WorkspaceMaintenance {
  constructor(stateDir = DEFAULT_GUARD_STATE_DIR, options = {}) {
    this.stateDir = path.resolve(stateDir);
    this.root = path.join(this.stateDir, 'workspace-maintenance');
    this.uid = options.uid ?? process.geteuid();
    this.pending = new Map();
    this.operating = new Set();
    this.installationOperating = false;
    this.activationStore = options.activationStore || ((settings) => new EbpfActivationStore(settings));
    this.baselines = options.baselines || new ExecutableBaselineStore({ stateDir: this.stateDir });
    this.tools = options.tools || deactivateToolEnvironment;
  }

  async identity(workdir, maintenance = false) {
    const canonicalPath = await canonicalWorkspace(workdir);
    const stat = await fs.stat(canonicalPath, { bigint: true });
    const identity = { canonicalPath, dev: String(stat.dev), ino: String(stat.ino) };
    if (maintenance && (identity.canonicalPath === path.parse(identity.canonicalPath).root
        || this.stateDir === identity.canonicalPath
        || this.stateDir.startsWith(identity.canonicalPath + path.sep)
        || identity.canonicalPath.startsWith(this.stateDir + path.sep))) {
      throw new Error('workspace flush cannot target a filesystem root or Guard state');
    }
    return { ...identity, workspaceKey: await workspaceKey(identity.canonicalPath) };
  }

  async directory(create = false) {
    if (create) await fs.mkdir(this.root, { recursive: true, mode: 0o700 });
    try {
      const stat = await fs.lstat(this.root);
      if (!stat.isDirectory() || stat.isSymbolicLink() || stat.uid !== this.uid
          || (stat.mode & 0o777) !== 0o700 || await fs.realpath(this.root) !== this.root) {
        throw new Error('workspace maintenance directory is not trusted');
      }
      return true;
    } catch (error) {
      if (!create && error.code === 'ENOENT') return false;
      throw error;
    }
  }

  filename(identity) { return path.join(this.root, identity.workspaceKey + '.json'); }

  installationFilename() { return path.join(this.root, 'installation.json'); }

  async readRecord(filename) {
    if (!await this.directory()) return null;
    let handle;
    try {
      handle = await fs.open(filename, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
      const stat = await handle.stat();
      if (!stat.isFile() || stat.nlink !== 1 || stat.uid !== this.uid || (stat.mode & 0o777) !== 0o600
          || stat.size > 1024 * 1024) throw new Error('workspace reservation is not a trusted private file');
      const record = JSON.parse(await handle.readFile('utf8'));
      if (record.schemaVersion !== 1 || typeof record.workspace !== 'string'
          || !/^[a-f0-9]{64}$/.test(record.workspaceKey || '')
          || !RESERVATION.test(record.reservation || '')) throw new Error('invalid workspace reservation');
      return record;
    } catch (error) {
      if (error.code === 'ENOENT') return null;
      throw error;
    } finally { await handle?.close(); }
  }

  async read(identity) {
    const record = await this.readRecord(this.filename(identity));
    if (record && (record.workspace !== identity.canonicalPath || record.workspaceKey !== identity.workspaceKey
        || record.dev !== identity.dev || record.ino !== identity.ino)) throw new Error('workspace reservation identity differs');
    return record;
  }

  async readInstallation() {
    const record = await this.readRecord(this.installationFilename());
    if (record && record.scope !== 'all-workspaces') throw new Error('invalid installation reservation');
    return record;
  }

  async save(identity, record, { create = false, installation = false } = {}) {
    await this.directory(true);
    const temporary = path.join(this.root, '.' + crypto.randomUUID());
    const handle = await fs.open(temporary, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600);
    const filename = installation ? this.installationFilename() : this.filename(identity);
    try {
      await handle.writeFile(JSON.stringify(record) + '\n');
      await handle.sync();
      if (create) {
        try {
          await fs.lstat(filename);
          throw busy('Workspace reservation was created by another operation.');
        } catch (error) { if (error.code !== 'ENOENT') throw error; }
      }
      // The daemon owns the exclusive per-workspace operation reservation.
      await fs.rename(temporary, filename);
      const directory = await fs.open(this.root, constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW);
      try { await directory.sync(); } finally { await directory.close(); }
    } finally {
      await handle.close();
      await fs.unlink(temporary).catch((error) => { if (error.code !== 'ENOENT') throw error; });
    }
  }

  async withAdmission(workdir, operation) {
    // Existing validation remains responsible for requests without a workspace.
    const identity = workdir ? await this.identity(workdir) : null;
    const key = identity?.workspaceKey || 'unscoped';
    if (this.installationOperating || this.operating.has(key)) throw busy('Workspace maintenance is in progress; retry after workspace release.');
    this.pending.set(key, (this.pending.get(key) || 0) + 1);
    try {
      if (await this.readInstallation()) throw busy('Guard installation refresh is reserved; new workloads are paused until workspace release.');
      if (identity && await this.read(identity)) throw busy('Workspace is reserved for refresh; complete it and run workspace release before launching.');
      return await operation();
    } finally {
      const count = this.pending.get(key) - 1;
      if (count) this.pending.set(key, count); else this.pending.delete(key);
    }
  }

  async status(workdir) {
    const identity = await this.identity(workdir, true);
    const record = await this.read(identity);
    return { schemaVersion: 1, workspace: identity.canonicalPath, workspaceKey: identity.workspaceKey,
      pendingStarts: this.pending.get(identity.workspaceKey) || 0, reservation: record?.reservation || null,
      reserved: Boolean(record), record, installation: await this.readInstallation() };
  }

  async reserve(workdir, reservation, { allWorkspaces = false, builds = async () => [] } = {}) {
    if (!RESERVATION.test(reservation || '')) throw new TypeError('workspace reserve requires a UUID or 256-bit hex reservation token');
    if (typeof allWorkspaces !== 'boolean') throw new TypeError('allWorkspaces must be boolean');
    const identity = await this.identity(workdir, true);
    const key = identity.workspaceKey;
    if (this.installationOperating || this.operating.has(key) || this.pending.get(key)
        || (allWorkspaces && (this.pending.size || this.operating.size))) {
      throw busy('Workspace has an active launch or maintenance operation.');
    }
    if (allWorkspaces) this.installationOperating = true;
    this.operating.add(key);
    try {
      const activeBuilds = (await builds()).filter((run) =>
        (run.quarantineActive === true || !['complete', 'failed', 'aborted'].includes(run.status))
        && (allWorkspaces || run.workspace?.path === identity.canonicalPath
          || run.workspace?.canonicalPath === identity.canonicalPath || run.workdir === identity.canonicalPath));
      if (activeBuilds.length) {
        throw busy('Guard builds must finish or be explicitly aborted before refresh: '
          + activeBuilds.map((run) => `${run.runId} (${run.status})`).join(', '));
      }
      let installation = await this.readInstallation();
      if (installation && (installation.reservation !== reservation || installation.workspaceKey !== key)) {
        throw busy('Guard installation is reserved by another refresh.');
      }
      let record = await this.read(identity);
      if (record && record.reservation !== reservation) throw busy('Workspace reservation belongs to another refresh.');
      if (allWorkspaces && !installation) {
        if (await this.directory()) {
          for (const name of (await fs.readdir(this.root)).filter((value) => /^[a-f0-9]{64}\.json$/.test(value))) {
            const other = await this.readRecord(path.join(this.root, name));
            if (other && other.reservation !== reservation) throw busy('Another workspace refresh must finish before installation refresh.');
          }
        }
        installation = { schemaVersion: 1, scope: 'all-workspaces', workspace: identity.canonicalPath,
          workspaceKey: key, reservation, createdAt: new Date().toISOString() };
        await this.save(identity, installation, { create: true, installation: true });
      }
      if (!record) {
        record = { schemaVersion: 1, workspace: identity.canonicalPath, workspaceKey: key,
          dev: identity.dev, ino: identity.ino, reservation,
          createdAt: new Date().toISOString(), complete: true, flushStarted: false };
        await this.save(identity, record, { create: true });
      }
      return { schemaVersion: 1, workspace: identity.canonicalPath, workspaceKey: key,
        reservation, reserved: true, record, installation };
    } finally {
      this.operating.delete(key);
      if (allWorkspaces) this.installationOperating = false;
    }
  }

  async release(workdir, reservation) {
    const identity = await this.identity(workdir, true);
    const key = identity.workspaceKey;
    if (this.installationOperating || this.operating.has(key)) throw busy('Workspace flush is still running.');
    this.operating.add(key);
    try {
      const record = await this.read(identity);
      const installation = await this.readInstallation();
      const ownInstallation = installation?.workspaceKey === key;
      if (!record && !ownInstallation) return { schemaVersion: 1, workspace: identity.canonicalPath, released: false, reserved: false };
      if ((record && record.reservation !== reservation) || (ownInstallation && installation.reservation !== reservation)) {
        throw busy('Workspace reservation token does not match; inspect workspace status.');
      }
      if (record && !record.complete) throw busy('Workspace flush is incomplete; retry flush with its reservation token before release.');
      if (ownInstallation) await fs.unlink(this.installationFilename());
      if (record) await fs.unlink(this.filename(identity));
      const handle = await fs.open(this.root, constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW);
      try { await handle.sync(); } finally { await handle.close(); }
      return { schemaVersion: 1, workspace: identity.canonicalPath, released: true, reserved: false };
    } finally { this.operating.delete(key); }
  }

  async flush(input, { runs = async () => [], builds = async () => [], inspect = null } = {}) {
    if (!input || typeof input !== 'object' || Array.isArray(input)
        || Object.keys(input).some((key) => !['workdir', 'dryRun', 'reservation'].includes(key))
        || (input.dryRun !== undefined && typeof input.dryRun !== 'boolean')
        || (input.reservation !== undefined && !RESERVATION.test(input.reservation))) {
      throw new TypeError('invalid workspace flush request');
    }
    const identity = await this.identity(input.workdir, true);
    const key = identity.workspaceKey;
    const dryRun = input.dryRun === true;
    if (this.installationOperating || this.operating.has(key) || this.pending.get(key)) throw busy('Workspace has an active launch or maintenance operation.');
    this.operating.add(key);
    let record;
    try {
      const installation = await this.readInstallation();
      if (installation && !dryRun && (installation.workspaceKey !== key || installation.reservation !== input.reservation)) {
        throw busy('Guard installation is reserved by another refresh.');
      }
      record = await this.read(identity);
      if (record && !dryRun && record.reservation !== input.reservation) {
        throw busy('Workspace is already reserved; inspect workspace status and retry using its reservation token.');
      }
      const runtime = await runs();
      const buildRuns = await builds();
      const matches = (run) => run.workspaceKey === key || run.workdir === identity.canonicalPath
        || run.workspace?.canonicalPath === identity.canonicalPath || run.workspace?.path === identity.canonicalPath;
      const blockers = [
        ...runtime.filter((run) => matches(run) && !['stopped', 'removed', 'failed'].includes(run.status)),
        ...buildRuns.filter((run) => matches(run)
          && (run.quarantineActive === true || !['complete', 'failed', 'aborted'].includes(run.status))),
      ].map((run) => ({ runId: run.runId, status: run.status }));
      if (inspect) {
        for (const run of runtime.filter((entry) => matches(entry) && entry.containerId)) {
          try {
            const container = await inspect(run.containerId);
            if (container?.State?.Running && !blockers.some((entry) => entry.runId === run.runId)) {
              blockers.push({ runId: run.runId, status: 'container-running' });
            }
          } catch (error) { if (error.statusCode !== 404) throw error; }
        }
      }
      if (blockers.length && !dryRun) throw busy('Stop affected Guard runs before workspace flush: ' + blockers.map((run) => run.runId).join(', '));
      if (!dryRun && !record) {
        record = { schemaVersion: 1, workspace: identity.canonicalPath, workspaceKey: key,
          dev: identity.dev, ino: identity.ino, reservation: crypto.randomBytes(32).toString('hex'),
          createdAt: new Date().toISOString(), complete: false };
        await this.save(identity, record, { create: true });
      }
      if (!dryRun && record.complete && !record.flushStarted) {
        record = { ...record, complete: false, flushStarted: true };
        await this.save(identity, record);
      }
      const activations = [];
      for (const workload of ['dev', 'run']) {
        for (const role of [null, 'workload', 'service']) {
          const store = this.activationStore({ stateDir: this.stateDir, workspaceKey: key, workload, role });
          activations.push({ workload, role, ...await store.clearCurrent({ dryRun,
            operationId: record ? crypto.createHash('sha256').update(record.reservation).digest('hex') : '0'.repeat(64) }) });
        }
      }
      const tools = await this.tools(identity.canonicalPath, { dryRun });
      const baselines = await this.baselines.archiveWorkspace(key, { dryRun });
      const receipt = { schemaVersion: 1, workspace: identity.canonicalPath, workspaceKey: key,
        dryRun, blocked: blockers, changed: activations.some((entry) => entry.changed) || tools.changed || baselines.changed,
        activations, tools, baselines, reservation: record?.reservation || null, reserved: Boolean(record) };
      if (!dryRun) {
        // A retry of a completed reservation returns the original evidence of change.
        if (record.complete && !receipt.changed && record.receipt) return record.receipt;
        record = { ...record, complete: true, flushStarted: true, receipt };
        await this.save(identity, record);
      }
      return receipt;
    } catch (error) {
      const retained = await this.read(identity).catch(() => null);
      if (retained) {
        const quoted = "'" + identity.canonicalPath.replaceAll("'", "'\\''") + "'";
        error.diagnostic = {
          summary: 'Workspace flush did not complete; its maintenance reservation is retained',
          found: [error.message, `Workspace: ${identity.canonicalPath}`],
          why: 'A partial flush must be resumed before new Guard workloads can use this workspace.',
          next_steps: [`nosh-guard workspace status --workdir ${quoted}`,
            'Retry workspace flush using the returned reservation token; release it only after the controller finishes the local reset.'],
          expected: 'The same reservation allows idempotent completion while keeping new launches blocked.',
        };
      }
      throw error;
    } finally { this.operating.delete(key); }
  }
}
