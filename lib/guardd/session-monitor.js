import fs from 'node:fs';
import { randomUUID } from 'node:crypto';
import { spawn } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const HELPER = fileURLToPath(new URL('../../libexec/nosh-guard/nosh-sessions-monitor', import.meta.url));
const COUNTERS = ['lastSuccessfulScan', 'protectedFiles', 'skippedHardlinks',
  'scanFailures', 'attributeFailures', 'watchFailures', 'eventErrors', 'eventLosses', 'rootErrno'];

export function validateSessionRoot(root) {
  if (typeof root !== 'string' || !path.isAbsolute(root) ||
      path.normalize(root) !== root || /[\p{Cc}\p{Cf}]/u.test(root) ||
      !root.endsWith('/.codex/sessions')) {
    throw new TypeError('session monitor root must be an absolute normalized host .codex/sessions path');
  }
  return root;
}

export function parseSessionMonitorStatus(line) {
  const value = JSON.parse(line);
  if (value?.schemaVersion !== 1 || typeof value.ok !== 'boolean' ||
      typeof value.rootReplaced !== 'boolean' ||
      !['bpf', 'periodic'].includes(value.mode) ||
      typeof value.fallbackReason !== 'string' || value.fallbackReason.length > 512 ||
      (value.mode === 'periodic' && !value.fallbackReason) || COUNTERS.some((name) =>
        !Number.isSafeInteger(value[name]) || value[name] < 0)) {
    throw new Error('invalid session monitor status');
  }
  return Object.fromEntries(['schemaVersion', 'ok', 'rootReplaced', 'mode', 'fallbackReason', ...COUNTERS]
    .map((name) => [name, value[name]]));
}

export class SessionStatusFile {
  constructor(filename) { this.filename = filename; this.identity = null; }

  publish(monitor) {
    const directory = path.dirname(this.filename);
    const parent = fs.lstatSync(directory);
    if (!parent.isDirectory() || parent.uid !== process.getuid() || (parent.mode & 0o022) ||
        fs.realpathSync(directory) !== directory) throw new Error('unsafe session status directory');
    const temporary = path.join(directory, `.nosh-session-status-${randomUUID()}`);
    let fd;
    try {
      fd = fs.openSync(temporary, 'wx', 0o600);
      fs.writeFileSync(fd, JSON.stringify({ schemaVersion: 1, publishedAt: Date.now(), sessionMonitor: monitor }) + '\n');
      fs.fchmodSync(fd, 0o644);
      fs.closeSync(fd); fd = undefined;
      fs.renameSync(temporary, this.filename);
      this.identity = fs.lstatSync(this.filename);
    } finally {
      if (fd !== undefined) fs.closeSync(fd);
      try { fs.unlinkSync(temporary); } catch (error) { if (error.code !== 'ENOENT') throw error; }
    }
  }

  remove() {
    try {
      const current = fs.lstatSync(this.filename);
      if (this.identity && current.dev === this.identity.dev && current.ino === this.identity.ino)
        fs.unlinkSync(this.filename);
    } catch (error) { if (error.code !== 'ENOENT') throw error; }
    this.identity = null;
  }
}

export class SessionMonitor {
  constructor({ root = null, spawnProcess = spawn, helper = HELPER,
    retryMs = 5000, staleMs = 120000, statusPath = null } = {}) {
    this.statusFile = statusPath ? new SessionStatusFile(statusPath) : null;
    this.root = root ? validateSessionRoot(root) : null;
    this.spawnProcess = spawnProcess;
    this.helper = helper;
    this.retryMs = retryMs;
    this.staleMs = staleMs;
    this.running = false;
    this.child = null;
    this.retry = null;
    this.watchdog = null;
    this.report = null;
    this.receivedAt = 0;
    this.error = null;
  }

  health() {
    const fresh = this.child && this.report && Date.now() - this.receivedAt < this.staleMs;
    return {
      ...this.report,
      enabled: Boolean(this.root),
      root: this.root,
      ok: !this.root || Boolean(fresh && this.report.ok && !this.error),
      status: !this.root ? 'disabled' : fresh && this.report.ok && !this.error ? 'healthy' : 'degraded',
      error: this.error || (this.root && !fresh ? 'waiting for a current helper scan' : null),
    };
  }

  publish() {
    if (!this.running || !this.statusFile) return;
    try { this.statusFile.publish(this.health()); }
    catch (error) { process.stderr.write(`session status publication failed: ${error.message}\n`); }
  }

  start() {
    if (this.running) return;
    this.running = true;
    this.publish();
    if (this.root) this.launch();
  }

  launch() {
    if (!this.running) return;
    this.report = null;
    this.error = null;
    this.receivedAt = Date.now();
    let child;
    try {
      child = this.spawnProcess(this.helper, ['--root', this.root], {
        stdio: ['ignore', 'pipe', 'pipe'], shell: false,
      });
    } catch (error) {
      this.error = error.message;
      this.publish();
      this.schedule();
      return;
    }
    this.child = child;
    this.publish();
    let pending = '', stderr = '';
    const fail = (message) => {
      this.error = message;
      this.publish();
      child.kill('SIGKILL');
    };
    child.stdout.on('data', (chunk) => {
      pending += chunk.toString();
      let newline;
      while ((newline = pending.indexOf('\n')) !== -1) {
        if (newline > 8192) { fail('oversized session monitor status'); return; }
        const line = pending.slice(0, newline);
        pending = pending.slice(newline + 1);
        try {
          this.report = parseSessionMonitorStatus(line);
          this.receivedAt = Date.now();
          this.publish();
        } catch {
          fail('invalid session monitor status');
          return;
        }
      }
      if (pending.length > 8192) fail('oversized session monitor status');
    });
    child.stderr.on('data', (chunk) => {
      stderr = (stderr + chunk.toString()).slice(-4096);
    });
    child.once('error', (error) => { this.error = error.message; this.publish(); });
    child.once('close', (code, signal) => {
      clearInterval(this.watchdog);
      this.watchdog = null;
      this.child = null;
      this.error ||= `session monitor exited (${signal || code}): ${stderr.replace(/[\p{Cc}\p{Cf}]/gu, ' ').trim()}`;
      this.publish();
      this.schedule();
    });
    this.watchdog = setInterval(() => {
      if (Date.now() - this.receivedAt >= this.staleMs)
        fail('session monitor stopped reporting scans');
    }, Math.min(5000, this.staleMs));
    this.watchdog.unref();
  }

  schedule() {
    if (!this.running) return;
    this.retry = setTimeout(() => { this.retry = null; this.launch(); }, this.retryMs);
    this.retry.unref();
  }

  stop() {
    this.error = 'session monitor stopped';
    this.publish();
    this.running = false;
    try { this.statusFile?.remove(); }
    catch (error) { process.stderr.write(`session status cleanup failed: ${error.message}\n`); }
    clearTimeout(this.retry);
    clearInterval(this.watchdog);
    this.retry = this.watchdog = null;
    const child = this.child;
    if (!child) return;
    child.kill('SIGTERM');
    const timeout = setTimeout(() => child.kill('SIGKILL'), 2000);
    timeout.unref();
    child.once('close', () => clearTimeout(timeout));
  }
}
