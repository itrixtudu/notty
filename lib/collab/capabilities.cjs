'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { createHash, randomBytes, randomUUID } = require('node:crypto');
const { DatabaseSync } = require('node:sqlite');

function denied(message = 'Collab capability is required', statusCode = 401) {
  return Object.assign(new Error(message), { statusCode });
}

function privateDirectory(directory) {
  const resolved = path.resolve(directory);
  fs.mkdirSync(resolved, { recursive: true, mode: 0o700 });
  const stat = fs.lstatSync(resolved);
  if (!stat.isDirectory() || stat.isSymbolicLink() || stat.uid !== process.getuid()
      || (stat.mode & 0o077)) throw new Error('Collab state directory must be private and owned by the service');
  if (fs.realpathSync(resolved) !== resolved) throw new Error('Collab state directory cannot contain symlinks');
  return resolved;
}

function labels(value, field) {
  const pattern = field === 'tmuxRead' || field === 'tmuxWrite'
    ? /^[A-Za-z0-9_.:-]{1,128}$/ : /^[A-Za-z0-9_.-]{1,128}$/;
  if (!Array.isArray(value) || value.some(item => typeof item !== 'string'
      || !pattern.test(item))) throw new Error(`Invalid Collab ${field}`);
  return [...new Set(value)];
}

function principalFromRow(row) {
  if (!row) return null;
  return {
    id: row.id, label: row.label, role: row.role, workspaceRoot: row.workspace,
    channels: JSON.parse(row.channels), sessionId: row.session_id,
    tmuxRead: JSON.parse(row.tmux_read), tmuxWrite: JSON.parse(row.tmux_write),
    createdAt: row.created_at, expiresAt: row.expires_at, revokedAt: row.revoked_at,
    trustDomain: row.role === 'agent' ? 'shared-workload' : 'service',
  };
}

function createCapabilityStore({ stateDir, workspaceRoot }) {
  if (!stateDir || !workspaceRoot) throw new Error('Collab capability store requires service state and workspace');
  const directory = privateDirectory(stateDir);
  const workspace = path.resolve(workspaceRoot);
  const filename = path.join(directory, 'capabilities.sqlite3');
  try { fs.closeSync(fs.openSync(filename, fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_WRONLY, 0o600)); }
  catch (error) { if (error.code !== 'EEXIST') throw error; }
  const stat = fs.lstatSync(filename);
  if (!stat.isFile() || stat.isSymbolicLink() || stat.nlink !== 1
      || stat.uid !== process.getuid() || (stat.mode & 0o077)) throw new Error('Unsafe Collab capability database');
  const db = new DatabaseSync(filename);
  db.exec(`PRAGMA busy_timeout=5000;
    CREATE TABLE IF NOT EXISTS capabilities (
      id TEXT PRIMARY KEY, label TEXT NOT NULL, token_hash TEXT UNIQUE NOT NULL,
      workspace TEXT NOT NULL, role TEXT NOT NULL, channels TEXT NOT NULL,
      session_id TEXT, tmux_read TEXT NOT NULL, tmux_write TEXT NOT NULL,
      created_at INTEGER NOT NULL, expires_at INTEGER, revoked_at INTEGER
    ) STRICT;
    CREATE UNIQUE INDEX IF NOT EXISTS active_capability_label
      ON capabilities(workspace,label) WHERE revoked_at IS NULL;`);
  const active = row => row && !row.revoked_at && (!row.expires_at || row.expires_at > Date.now());
  const list = () => db.prepare('SELECT * FROM capabilities WHERE workspace=? ORDER BY created_at,id')
    .all(workspace).map(principalFromRow);
  return {
    issue(input = {}) {
      const label = labels([input.label], 'label')[0];
      const role = input.role || 'agent';
      if (!['agent', 'operator', 'proxy'].includes(role)) throw new Error('Invalid Collab principal role');
      const channels = labels(input.channels || ['lobby'], 'channels');
      const tmuxRead = labels(input.tmuxRead || [], 'tmuxRead');
      const tmuxWrite = labels(input.tmuxWrite || [], 'tmuxWrite');
      const sessionId = input.sessionId || null;
      if (sessionId !== null && (typeof sessionId !== 'string' || !/^[A-Za-z0-9_.:-]{1,128}$/.test(sessionId))) {
        throw new Error('Invalid Collab collaboration session');
      }
      const expiresAt = input.expiresAt ?? null;
      if (expiresAt !== null && (!Number.isSafeInteger(expiresAt) || expiresAt <= Date.now())) {
        throw new Error('Collab capability expiry must be in the future');
      }
      const id = randomUUID();
      const token = randomBytes(32).toString('base64url');
      const createdAt = Date.now();
      db.prepare('UPDATE capabilities SET revoked_at=? WHERE workspace=? AND expires_at<=? AND revoked_at IS NULL')
        .run(createdAt, workspace, createdAt);
      try {
        db.prepare('INSERT INTO capabilities VALUES (?,?,?,?,?,?,?,?,?,?,?,NULL)').run(
          id, label, createHash('sha256').update(token).digest('hex'), workspace, role,
          JSON.stringify(channels), sessionId, JSON.stringify(tmuxRead), JSON.stringify(tmuxWrite), createdAt, expiresAt,
        );
      } catch (error) {
        if (String(error.message).includes('UNIQUE constraint failed: capabilities.workspace')) {
          throw denied('Collab label already has an active principal', 409);
        }
        throw error;
      }
      return { token, principal: principalFromRow(db.prepare('SELECT * FROM capabilities WHERE id=?').get(id)) };
    },
    authenticate(token) {
      if (typeof token !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(token)) throw denied();
      const row = db.prepare('SELECT * FROM capabilities WHERE workspace=? AND token_hash=?')
        .get(workspace, createHash('sha256').update(token).digest('hex'));
      if (!active(row)) throw denied('Invalid or revoked Collab capability');
      return principalFromRow(row);
    },
    get(id) {
      const row = db.prepare('SELECT * FROM capabilities WHERE id=? AND workspace=?').get(id, workspace);
      return active(row) ? principalFromRow(row) : null;
    },
    findByLabel(label) {
      const row = db.prepare('SELECT * FROM capabilities WHERE label=? AND workspace=? AND revoked_at IS NULL')
        .get(label, workspace);
      return active(row) ? principalFromRow(row) : null;
    },
    revoke(id) {
      return db.prepare('UPDATE capabilities SET revoked_at=? WHERE id=? AND workspace=? AND revoked_at IS NULL')
        .run(Date.now(), id, workspace).changes > 0;
    },
    revokeByLabel(label) {
      return db.prepare('UPDATE capabilities SET revoked_at=? WHERE label=? AND workspace=? AND revoked_at IS NULL')
        .run(Date.now(), label, workspace).changes > 0;
    },
    revokeSession(sessionId) {
      return db.prepare('UPDATE capabilities SET revoked_at=? WHERE session_id=? AND workspace=? AND revoked_at IS NULL')
        .run(Date.now(), sessionId, workspace).changes;
    },
    list,
    close: () => db.close(),
  };
}

function isOperator(principal) { return ['operator', 'proxy'].includes(principal?.role); }

function requireChannel(principal, channel) {
  if (!isOperator(principal) && !principal?.channels.includes(channel)) throw denied('Collab channel is outside this capability', 403);
}

function requirePane(principal, target, write = false) {
  if (!isOperator(principal) && !(write ? principal?.tmuxWrite : principal?.tmuxRead)?.includes(target)) {
    throw denied('Collab pane is outside this capability', 403);
  }
}

function validateHttpBoundary(req, { host, port, unix = false }) {
  const loopback = value => /^(127(?:\.\d{1,3}){3}|::1|::ffff:127\.0\.0\.1)$/.test(value || '');
  if (!unix && !loopback(req.socket?.remoteAddress)) throw denied('Collab requires a loopback client', 403);
  const hostname = host === '::1' ? '[::1]' : host;
  const expected = `${hostname}:${port}`;
  const actual = String(req.headers.host || '');
  if (actual !== expected) throw denied('Invalid Collab Host header', 403);
  const origin = req.headers.origin;
  if (origin !== undefined && origin !== `http://${expected}`) throw denied('Invalid Collab Origin header', 403);
  if (String(req.headers['sec-fetch-site'] || '') === 'cross-site') throw denied('Cross-site Collab access is forbidden', 403);
}

function authenticateRequest(req, store) {
  const match = /^Bearer ([A-Za-z0-9_-]{43})$/.exec(String(req.headers.authorization || ''));
  if (!match) throw denied();
  return store.authenticate(match[1]);
}

module.exports = { createCapabilityStore, privateDirectory, denied, isOperator, requireChannel,
  requirePane, validateHttpBoundary, authenticateRequest };
