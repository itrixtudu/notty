'use strict';

const assert = require('node:assert/strict');
const { spawn } = require('node:child_process');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');

async function load() {
  return import('../lib/codexAuditSource.js');
}

async function loadCollector() {
  return import('../scripts/nosh-audit-codex.mjs');
}

function fixture(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'notty-codex-audit-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const codexHome = path.join(root, 'codex');
  const workspace = path.join(root, 'workspace');
  fs.mkdirSync(path.join(codexHome, 'sessions'), { recursive: true, mode: 0o700 });
  fs.mkdirSync(path.join(codexHome, 'archived_sessions'), { recursive: true, mode: 0o700 });
  fs.mkdirSync(workspace, { mode: 0o700 });
  return { root, codexHome, workspace };
}

function sha256(value) {
  return `sha256:${crypto.createHash('sha256').update(value).digest('hex')}`;
}

function openDescriptorTargets() {
  if (process.platform !== 'linux' || !fs.existsSync('/proc/self/fd')) return [];
  return fs.readdirSync('/proc/self/fd').flatMap((name) => {
    try {
      return [fs.readlinkSync(path.join('/proc/self/fd', name))];
    } catch {
      return [];
    }
  });
}

test('normalizer excludes reasoning and pairs tool request/result identities', async () => {
  const { normalizeCodexTranscriptRow } = await load();
  let context = {};
  ({ context } = normalizeCodexTranscriptRow({
    type: 'session_meta', payload: { id: 'secret-session-id', cwd: '/tmp/work' },
  }, context));
  const request = normalizeCodexTranscriptRow({
    type: 'response_item', payload: {
      type: 'function_call', call_id: 'call-one', name: 'exec_command', arguments: '{"cmd":"pwd"}',
    },
  }, context).event;
  const result = normalizeCodexTranscriptRow({
    type: 'response_item', payload: {
      type: 'function_call_output', call_id: 'call-one', output: 'ok',
    },
  }, context).event;
  const reasoning = normalizeCodexTranscriptRow({
    type: 'response_item', payload: { type: 'reasoning', content: 'must not be stored' },
  }, context).event;
  assert.equal(request.eventType, 'tool.request');
  assert.equal(result.eventType, 'tool.result');
  assert.equal(request.traceId, result.traceId);
  assert.equal(reasoning.eventType, 'conversation.omitted');
  assert.equal(reasoning.payloadState, 'omitted');
  assert.doesNotMatch(JSON.stringify(reasoning), /must not be stored/);
});

test('normalizer represents unknown scoped rows without copying unknown content', async () => {
  const { normalizeCodexTranscriptRow } = await load();
  const context = { sessionId: 'codex-session', cwd: '/tmp/work' };
  const normalized = normalizeCodexTranscriptRow({
    type: 'response_item',
    payload: { type: 'future_record', secretFutureField: 'do-not-copy' },
  }, context);

  assert.equal(normalized.event.eventType, 'conversation.unclassified');
  assert.equal(normalized.event.payloadState, 'omitted');
  assert.equal(normalized.event.payload.recordType, 'future_record');
  assert.doesNotMatch(JSON.stringify(normalized.event), /do-not-copy/);
});

test('collector validates and pins its immediate parent pid', async () => {
  const { parentProcessAlive, parseArgs } = await loadCollector();
  const required = [
    '--codex-home', '/tmp/codex',
    '--workspace', '/tmp/workspace',
    '--cursor', '/tmp/cursor.json',
    '--follow',
  ];
  const parsed = parseArgs([
    ...required,
    '--parent-pid', String(process.ppid),
  ]);

  assert.equal(parsed.parentPid, process.ppid);
  assert.equal(parentProcessAlive(process.ppid), true);
  assert.equal(parentProcessAlive(process.pid), false);
  assert.equal(parentProcessAlive(0), false);
  assert.throws(
    () => parseArgs([...required, '--parent-pid', '0']),
    /positive integer/,
  );
  assert.throws(
    () => parseArgs([...required, '--parent-pid', '12x']),
    /positive integer/,
  );
  assert.throws(
    () => parseArgs(required),
    /--follow requires --parent-pid/,
  );
});

test('collector rejects an oversized private cursor before reading it', async (t) => {
  const { CODEX_AUDIT_MAX_CURSOR_BYTES, readCursor } = await loadCollector();
  const paths = fixture(t);
  const cursorPath = path.join(paths.root, 'oversized-cursor.json');
  fs.closeSync(fs.openSync(cursorPath, 'w', 0o600));
  fs.truncateSync(cursorPath, CODEX_AUDIT_MAX_CURSOR_BYTES + 1);

  await assert.rejects(
    readCursor(cursorPath),
    new RegExp(`cursor exceeds the ${CODEX_AUDIT_MAX_CURSOR_BYTES} byte limit`),
  );
});

test('collector rejects malformed UTF-8 in persisted cursor JSON', async (t) => {
  const { readCursor } = await loadCollector();
  const paths = fixture(t);
  const cursorPath = path.join(paths.root, 'malformed-cursor.json');
  fs.writeFileSync(cursorPath, Buffer.from([0x7b, 0x22, 0xc3, 0x28, 0x22, 0x3a, 0x31, 0x7d]), {
    mode: 0o600,
  });

  await assert.rejects(readCursor(cursorPath), /encoded data was not valid/i);
});

test('cursor entry count is derived from the hard document and entry byte caps', async () => {
  const {
    CODEX_AUDIT_MAX_CURSOR_BYTES,
    CODEX_AUDIT_MAX_CURSOR_ENTRIES,
    CODEX_AUDIT_MAX_CURSOR_ENTRY_BYTES,
  } = await load();
  const maximumDocumentBytes = 2
    + CODEX_AUDIT_MAX_CURSOR_ENTRIES * (CODEX_AUDIT_MAX_CURSOR_ENTRY_BYTES + 1);
  const oneMoreEntryBytes = maximumDocumentBytes + CODEX_AUDIT_MAX_CURSOR_ENTRY_BYTES + 1;

  assert.ok(maximumDocumentBytes <= CODEX_AUDIT_MAX_CURSOR_BYTES);
  assert.ok(oneMoreEntryBytes > CODEX_AUDIT_MAX_CURSOR_BYTES);
  assert.equal(CODEX_AUDIT_MAX_CURSOR_ENTRIES, 3640);
});

test('normalizer does not persist a working directory beyond the path byte cap', async () => {
  const {
    CODEX_AUDIT_MAX_PERSISTED_PATH_BYTES,
    normalizeCodexTranscriptRow,
  } = await load();
  const oversizedDirectory = `/${'a'.repeat(CODEX_AUDIT_MAX_PERSISTED_PATH_BYTES)}`;
  const normalized = normalizeCodexTranscriptRow({
    type: 'session_meta',
    payload: { id: 'session', cwd: oversizedDirectory },
  });

  assert.equal(normalized.context.cwd, null);
  assert.equal(normalized.event.payload.cwd, null);
  assert.doesNotMatch(JSON.stringify(normalized), /a{1024}/);
});

test('cursor writer rejects an oversized document before replacing durable state', async (t) => {
  const { writeCursor } = await loadCollector();
  const paths = fixture(t);
  const cursorDirectory = path.join(paths.root, 'cursors');
  const cursorPath = path.join(cursorDirectory, 'cursor.json');
  fs.mkdirSync(cursorDirectory, { mode: 0o700 });
  fs.writeFileSync(cursorPath, '{"prior":true}\n', { mode: 0o600 });

  await assert.rejects(
    writeCursor(cursorPath, { identity: { value: 'x'.repeat(256) } }, { maxBytes: 128 }),
    /cursor exceeds the 128 byte limit/,
  );
  assert.equal(fs.readFileSync(cursorPath, 'utf8'), '{"prior":true}\n');
  assert.deepEqual(
    fs.readdirSync(cursorDirectory).filter((name) => name.startsWith('.cursor-')),
    [],
  );
});

test('follow collector reports one bounded readiness line after durable cursor save', async (t) => {
  const paths = fixture(t);
  const cursorPath = path.join(paths.root, 'cursors', 'cursor.json');
  const child = spawn(process.execPath, [
    path.resolve(__dirname, '../scripts/nosh-audit-codex.mjs'),
    '--codex-home', paths.codexHome,
    '--workspace', paths.workspace,
    '--cursor', cursorPath,
    '--parent-pid', String(process.pid),
    '--follow',
  ], {
    env: {},
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  t.after(() => {
    if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL');
  });
  const line = await new Promise((resolve, reject) => {
    let output = Buffer.alloc(0);
    const timer = setTimeout(() => reject(new Error('collector readiness timeout')), 5_000);
    child.once('error', reject);
    child.once('exit', (code, signal) => reject(new Error(
      `collector exited before readiness: ${signal || code}`,
    )));
    child.stdout.on('data', (chunk) => {
      output = Buffer.concat([output, chunk]);
      if (output.length > 4 * 1024) {
        clearTimeout(timer);
        reject(new Error('collector readiness exceeded 4 KiB'));
        return;
      }
      const newline = output.indexOf(0x0a);
      if (newline === -1) return;
      clearTimeout(timer);
      assert.equal(newline, output.length - 1);
      resolve(output.subarray(0, newline).toString('utf8'));
    });
  });

  const readiness = JSON.parse(line);
  assert.deepEqual(readiness, {
    schemaVersion: 1,
    kind: 'NoshCodexAuditCollectorReady',
    ready: true,
    cursorDurable: true,
    stats: { files: 0, records: 0, emitted: 0, malformed: 0, gaps: 0 },
  });
  assert.equal(fs.existsSync(cursorPath), true);
  assert.equal(fs.statSync(cursorPath).mode & 0o7777, 0o600);
  child.kill('SIGTERM');
  await new Promise((resolve) => child.once('exit', resolve));
});

test('scanner scopes rows to the project and resumes without duplicates', async (t) => {
  const { scanCodexTranscripts } = await load();
  const paths = fixture(t);
  const transcript = path.join(paths.codexHome, 'sessions', 'fixture.jsonl');
  const rows = [
    { type: 'session_meta', payload: { id: 'one', cwd: paths.workspace } },
    { type: 'response_item', payload: { type: 'message', role: 'user', content: 'hello' } },
    { type: 'turn_context', payload: { cwd: path.join(paths.root, 'other') } },
    { type: 'response_item', payload: { type: 'message', role: 'assistant', content: 'outside' } },
  ];
  fs.writeFileSync(transcript, `${rows.map(JSON.stringify).join('\n')}\n`, { mode: 0o600 });
  const events = [];
  const first = await scanCodexTranscripts({
    ...paths,
    emit: async (event) => { events.push(event); return { accepted: true, durable: true }; },
  });
  assert.deepEqual(events.map((event) => event.eventType), [
    'conversation.session', 'conversation.message',
  ]);
  const secondEvents = [];
  await scanCodexTranscripts({
    ...paths,
    cursors: first.cursors,
    emit: async (event) => { secondEvents.push(event); return { accepted: true, durable: true }; },
  });
  assert.deepEqual(secondEvents, []);
});

test('watcher performs a final durable scan when stopped between polls', async (t) => {
  const { watchCodexTranscripts } = await load();
  const paths = fixture(t);
  const transcript = path.join(paths.codexHome, 'sessions', 'fixture.jsonl');
  fs.writeFileSync(transcript, `${JSON.stringify({
    type: 'session_meta', payload: { id: 'one', cwd: paths.workspace },
  })}\n`, { mode: 0o600 });
  const controller = new AbortController();
  const events = [];
  let saves = 0;

  await watchCodexTranscripts({
    ...paths,
    intervalMs: 60_000,
    signal: controller.signal,
    emit: async (event) => {
      events.push(event);
      return { accepted: true, durable: true };
    },
    saveCursors: async () => {
      saves += 1;
      if (saves === 1) {
        fs.appendFileSync(transcript, `${JSON.stringify({
          type: 'response_item',
          payload: { type: 'message', role: 'assistant', content: 'final tail' },
        })}\n`);
        controller.abort();
      }
    },
  });

  assert.equal(saves, 2);
  assert.ok(events.some((event) => event.eventType === 'conversation.message'
    && event.payload.content === 'final tail'));
});

test('scanner records truncation without changing accepted history', async (t) => {
  const { scanCodexTranscripts } = await load();
  const paths = fixture(t);
  const transcript = path.join(paths.codexHome, 'sessions', 'fixture.jsonl');
  fs.writeFileSync(transcript, `${JSON.stringify({
    type: 'session_meta', payload: { id: 'one', cwd: paths.workspace },
  })}\n`, { mode: 0o600 });
  const first = await scanCodexTranscripts({ ...paths, emit: async () => ({ durable: true }) });
  fs.truncateSync(transcript, 0);
  const events = [];
  await scanCodexTranscripts({
    ...paths,
    cursors: first.cursors,
    emit: async (event) => { events.push(event); return { durable: true }; },
  });
  assert.ok(events.some((event) => event.eventType === 'source.discontinuity'
    && event.payload.reason === 'source-truncated'));
});

test('scanner detects in-place edits before its durable cursor', async (t) => {
  const { scanCodexTranscripts } = await load();
  const paths = fixture(t);
  const transcript = path.join(paths.codexHome, 'sessions', 'fixture.jsonl');
  const original = [
    { type: 'session_meta', payload: { id: 'one', cwd: paths.workspace } },
    { type: 'response_item', payload: { type: 'message', role: 'user', content: 'original' } },
  ];
  fs.writeFileSync(transcript, `${original.map(JSON.stringify).join('\n')}\n`, { mode: 0o600 });
  const first = await scanCodexTranscripts({ ...paths, emit: async () => ({ durable: true }) });

  const changed = fs.readFileSync(transcript, 'utf8').replace('original', 'tampered');
  fs.writeFileSync(transcript, changed, { mode: 0o600 });
  const events = [];
  await scanCodexTranscripts({
    ...paths,
    cursors: first.cursors,
    emit: async (event) => { events.push(event); return { durable: true }; },
  });

  assert.ok(events.some((event) => event.eventType === 'source.discontinuity'
    && event.payload.reason === 'source-mutated-before-cursor'));
  assert.ok(events.some((event) => event.eventType === 'conversation.message'
    && event.payload.content === 'tampered'));
});

test('scanner cursor hashes the exact bytes emitted even when the source mutates during delivery', async (t) => {
  const { scanCodexTranscripts } = await load();
  const paths = fixture(t);
  const transcript = path.join(paths.codexHome, 'sessions', 'fixture.jsonl');
  const original = [
    { type: 'session_meta', payload: { id: 'one', cwd: paths.workspace } },
    { type: 'response_item', payload: { type: 'message', role: 'user', content: 'original' } },
  ];
  const originalBytes = Buffer.from(`${original.map(JSON.stringify).join('\n')}\n`);
  fs.writeFileSync(transcript, originalBytes, { mode: 0o600 });
  let mutated = false;
  const firstEvents = [];
  const first = await scanCodexTranscripts({
    ...paths,
    emit: async (event) => {
      firstEvents.push(event);
      if (!mutated && event.eventType === 'conversation.message') {
        mutated = true;
        const changed = fs.readFileSync(transcript, 'utf8').replace('original', 'tampered');
        fs.writeFileSync(transcript, changed, { mode: 0o600 });
        const later = new Date(Date.now() + 2_000);
        fs.utimesSync(transcript, later, later);
      }
      return { accepted: true, durable: true };
    },
  });
  const [cursor] = Object.values(first.cursors);
  assert.equal(cursor.offset, originalBytes.length);
  assert.equal(cursor.prefixDigest, sha256(originalBytes));
  assert.ok(firstEvents.some((event) => event.eventType === 'source.discontinuity'
    && event.payload.reason === 'source-mutated-during-scan'));
  const events = [];
  await scanCodexTranscripts({
    ...paths,
    cursors: first.cursors,
    emit: async (event) => { events.push(event); return { accepted: true, durable: true }; },
  });

  assert.ok(events.some((event) => event.eventType === 'source.discontinuity'
    && event.payload.reason === 'source-mutated-before-cursor'));
});

test('scanner records a concurrent truncation even when a read ends before its opened size', async (t) => {
  const { scanCodexTranscripts } = await load();
  const paths = fixture(t);
  const transcript = path.join(paths.codexHome, 'sessions', 'fixture.jsonl');
  const session = `${JSON.stringify({
    type: 'session_meta', payload: { id: 'one', cwd: paths.workspace },
  })}\n`;
  fs.writeFileSync(transcript, `${session}${'x'.repeat(2 * 1024 * 1024)}`, { mode: 0o600 });
  const events = [];
  let truncated = false;

  await scanCodexTranscripts({
    ...paths,
    maxLineBytes: 3 * 1024 * 1024,
    emit: async (event) => {
      events.push(event);
      if (!truncated && event.eventType === 'conversation.session') {
        truncated = true;
        fs.truncateSync(transcript, 0);
      }
      return { accepted: true, durable: true };
    },
  });

  assert.ok(events.some((event) => event.eventType === 'source.discontinuity'
    && event.payload.reason === 'source-truncated-during-scan'));
});

test('scanner rejects malformed UTF-8 without accepting replacement text', async (t) => {
  const { scanCodexTranscripts } = await load();
  const paths = fixture(t);
  const transcript = path.join(paths.codexHome, 'sessions', 'fixture.jsonl');
  const valid = Buffer.from(`${JSON.stringify({
    type: 'session_meta', payload: { id: 'one', cwd: paths.workspace },
  })}\n`);
  const malformed = Buffer.from([
    ...Buffer.from('{"type":"response_item","payload":{"type":"message","text":"'),
    0xc3,
    0x28,
    ...Buffer.from('"}}\n'),
  ]);
  const later = Buffer.from(`${JSON.stringify({
    type: 'response_item',
    payload: { type: 'message', role: 'assistant', content: 'after malformed UTF-8' },
  })}\n`);
  fs.writeFileSync(transcript, Buffer.concat([valid, malformed, later]), { mode: 0o600 });
  const events = [];

  const result = await scanCodexTranscripts({
    ...paths,
    emit: async (event) => { events.push(event); return { accepted: true, durable: true }; },
  });

  assert.ok(events.some((event) => event.eventType === 'source.discontinuity'
    && event.payload.reason === 'malformed-record'
    && event.payload.rawDigest === sha256(malformed.subarray(0, -1))));
  assert.ok(events.some((event) => event.eventType === 'conversation.message'
    && event.payload.content === 'after malformed UTF-8'));
  assert.doesNotMatch(JSON.stringify(events), /\ufffd/);
  assert.equal(result.stats.malformed, 1);
});

test('scanner skips one complete oversized row and continues with later records', async (t) => {
  const { scanCodexTranscripts } = await load();
  const paths = fixture(t);
  const transcript = path.join(paths.codexHome, 'sessions', 'fixture.jsonl');
  const rows = [
    { type: 'session_meta', payload: { id: 'one', cwd: paths.workspace } },
    { type: 'response_item', payload: { type: 'message', role: 'user', content: 'x'.repeat(512) } },
    { type: 'response_item', payload: { type: 'message', role: 'assistant', content: 'after' } },
  ];
  fs.writeFileSync(transcript, `${rows.map(JSON.stringify).join('\n')}\n`, { mode: 0o600 });
  const events = [];
  const result = await scanCodexTranscripts({
    ...paths,
    maxLineBytes: 256,
    emit: async (event) => { events.push(event); return { accepted: true, durable: true }; },
  });

  assert.ok(events.some((event) => event.eventType === 'source.discontinuity'
    && event.payload.reason === 'oversized-record'));
  assert.ok(events.some((event) => event.eventType === 'conversation.message'
    && event.payload.content === 'after'));
  assert.equal(result.stats.gaps, 1);
  const [cursor] = Object.values(result.cursors);
  assert.equal(cursor.prefixDigest, sha256(fs.readFileSync(transcript)));
});

test('scanner durably omits and resumes an oversized incomplete row', async (t) => {
  const { scanCodexTranscripts } = await load();
  const paths = fixture(t);
  const transcript = path.join(paths.codexHome, 'sessions', 'fixture.jsonl');
  const session = `${JSON.stringify({
    type: 'session_meta', payload: { id: 'one', cwd: paths.workspace },
  })}\n`;
  fs.writeFileSync(transcript, `${session}${'x'.repeat(512)}`, { mode: 0o600 });
  const events = [];

  const emit = async (event) => {
    events.push(event);
    return { accepted: true, durable: true };
  };
  const first = await scanCodexTranscripts({
    ...paths,
    maxLineBytes: 256,
    emit,
  });
  assert.ok(events.some((event) => event.eventType === 'source.discontinuity'
    && event.payload.reason === 'oversized-incomplete-record'));
  const [firstCursor] = Object.values(first.cursors);
  assert.equal(firstCursor.discardingOversized, true);
  assert.equal(firstCursor.offset, fs.statSync(transcript).size);
  assert.equal(firstCursor.prefixDigest, sha256(fs.readFileSync(transcript)));

  fs.appendFileSync(transcript, `\n${JSON.stringify({
    type: 'response_item',
    payload: { type: 'message', role: 'assistant', content: 'after incomplete' },
  })}\n`);
  const second = await scanCodexTranscripts({
    ...paths,
    cursors: first.cursors,
    maxLineBytes: 256,
    emit,
  });
  const oversizedGaps = events.filter((event) => event.eventType === 'source.discontinuity'
    && ['oversized-record', 'oversized-incomplete-record', 'oversized-record-completed']
      .includes(event.payload.reason));
  assert.deepEqual(oversizedGaps.map((event) => event.payload.reason), [
    'oversized-incomplete-record',
    'oversized-record-completed',
  ]);
  assert.ok(events.some((event) => event.eventType === 'conversation.message'
    && event.payload.content === 'after incomplete'));
  const [secondCursor] = Object.values(second.cursors);
  assert.equal(secondCursor.discardingOversized, undefined);
  assert.equal(secondCursor.prefixDigest, sha256(fs.readFileSync(transcript)));
  assert.equal(openDescriptorTargets().includes(transcript), false);
});

test('scanner fails closed with an explicit gap when transcript discovery exceeds its bound', async (t) => {
  const { scanCodexTranscripts } = await load();
  const paths = fixture(t);
  for (const name of ['one.jsonl', 'two.jsonl']) {
    fs.writeFileSync(path.join(paths.codexHome, 'sessions', name), '', { mode: 0o600 });
  }
  const events = [];

  await assert.rejects(
    scanCodexTranscripts({
      ...paths,
      maxFiles: 1,
      emit: async (event) => { events.push(event); return { accepted: true, durable: true }; },
    }),
    (error) => error.code === 'CODEX_AUDIT_SOURCE_LIMIT',
  );
  assert.ok(events.some((event) => event.eventType === 'source.discontinuity'
    && event.payload.reason === 'transcript-file-limit'));
});

test('scanner bounds directory entries independently of matching transcript files', async (t) => {
  const { scanCodexTranscripts } = await load();
  const paths = fixture(t);
  fs.writeFileSync(path.join(paths.codexHome, 'sessions', 'one.txt'), '', { mode: 0o600 });
  fs.writeFileSync(path.join(paths.codexHome, 'sessions', 'two.txt'), '', { mode: 0o600 });
  const events = [];

  await assert.rejects(
    scanCodexTranscripts({
      ...paths,
      maxDiscoveryEntries: 1,
      emit: async (event) => {
        events.push(event);
        return { accepted: true, durable: true };
      },
    }),
    (error) => error.code === 'CODEX_AUDIT_SOURCE_LIMIT'
      && error.reason === 'discovery-entry-limit',
  );
  assert.ok(events.some((event) => event.eventType === 'source.discontinuity'
    && event.payload.reason === 'discovery-entry-limit'));
});

test('scanner enforces cursor and scan byte limits with durable gap events', async (t) => {
  const { scanCodexTranscripts } = await load();
  const paths = fixture(t);
  const transcript = path.join(paths.codexHome, 'sessions', 'fixture.jsonl');
  fs.writeFileSync(transcript, '{}\n', { mode: 0o600 });
  const events = [];
  const emit = async (event) => {
    events.push(event);
    return { accepted: true, durable: true };
  };

  await assert.rejects(
    scanCodexTranscripts({
      ...paths,
      cursors: { first: {}, second: {} },
      maxCursorEntries: 1,
      emit,
    }),
    (error) => error.reason === 'cursor-entry-limit',
  );
  await assert.rejects(
    scanCodexTranscripts({ ...paths, maxScanBytes: 1, emit }),
    (error) => error.reason === 'scan-byte-limit',
  );
  await assert.rejects(
    scanCodexTranscripts({
      ...paths,
      maxScanBytes: 1,
      emit: async () => { throw new Error('durable gap refused'); },
    }),
    /durable gap refused/,
  );
  assert.ok(events.some((event) => event.payload.reason === 'cursor-entry-limit'));
  assert.ok(events.some((event) => event.payload.reason === 'scan-byte-limit'));
  assert.equal(openDescriptorTargets().includes(transcript), false);
});

test('scanner never advances a cursor without a durable event receipt', async (t) => {
  const { scanCodexTranscripts } = await load();
  const paths = fixture(t);
  const transcript = path.join(paths.codexHome, 'sessions', 'fixture.jsonl');
  fs.writeFileSync(transcript, `${JSON.stringify({
    type: 'session_meta', payload: { id: 'one', cwd: paths.workspace },
  })}\n`, { mode: 0o600 });
  const cursors = {};

  await assert.rejects(
    scanCodexTranscripts({
      ...paths,
      cursors,
      emit: async () => ({ accepted: false, durable: false }),
    }),
    (error) => error.code === 'CODEX_AUDIT_NOT_DURABLE',
  );
  assert.deepEqual(cursors, {});
  assert.equal(openDescriptorTargets().includes(transcript), false);
});

