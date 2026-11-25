'use strict';

const assert = require('node:assert/strict');
const { EventEmitter } = require('node:events');
const test = require('node:test');

function createResponse() {
  return {
    status: null,
    headers: null,
    chunks: [],
    ended: false,
    writeHead(status, headers) {
      this.status = status;
      this.headers = headers;
    },
    write(chunk) {
      this.chunks.push(String(chunk));
      return true;
    },
    end() {
      this.ended = true;
    },
  };
}

function deferred() {
  let resolve;
  let reject;
  const promise = new Promise((resolvePromise, rejectPromise) => {
    resolve = resolvePromise;
    reject = rejectPromise;
  });
  return { promise, resolve, reject };
}

test('event hub trims history and replays events after Last-Event-ID', () => {
  const { createEventHub } = require('../lib/collab/events.cjs');
  const hub = createEventHub({ historyLimit: 2 });
  const first = hub.emit('session.changed', { sequence: 1 });
  const second = hub.emit('agent.status', { sequence: 2 });
  const third = hub.emit('channel.message', { sequence: 3 });
  const req = new EventEmitter();
  req.headers = { 'last-event-id': second.id };
  const res = createResponse();

  assert.deepEqual(hub.history().map((event) => event.id), [second.id, third.id]);
  hub.attach(req, res);

  assert.equal(res.status, 200);
  assert.equal(res.headers['Content-Type'], 'text/event-stream; charset=utf-8');
  assert.match(res.chunks.join(''), /collab events connected/);
  assert.doesNotMatch(res.chunks.join(''), new RegExp(first.id));
  assert.doesNotMatch(res.chunks.join(''), new RegExp(second.id));
  assert.match(res.chunks.join(''), new RegExp(third.id));

  const fourth = hub.emit('session.changed', { sequence: 4 });
  assert.match(res.chunks.join(''), new RegExp(fourth.id));
  req.emit('close');
  const chunksAfterClose = res.chunks.length;
  hub.emit('session.changed', { sequence: 5 });
  assert.equal(res.chunks.length, chunksAfterClose);

  hub.close();
});

test('event hub removes failed clients and closes attached responses', () => {
  const { createEventHub } = require('../lib/collab/events.cjs');
  const hub = createEventHub();
  const failingReq = new EventEmitter();
  failingReq.headers = {};
  const failingRes = createResponse();
  hub.attach(failingReq, failingRes);
  failingRes.write = () => {
    throw new Error('closed stream');
  };

  assert.doesNotThrow(() => hub.emit('agent.status', {}));

  const liveReq = new EventEmitter();
  liveReq.headers = {};
  const liveRes = createResponse();
  hub.attach(liveReq, liveRes);
  hub.close();
  assert.equal(liveRes.ended, true);
});

test('event hub serializes audit delivery and exposes awaitable receipts', async () => {
  const { createEventHub } = require('../lib/collab/events.cjs');
  const firstGate = deferred();
  const secondGate = deferred();
  const started = [];
  const completed = [];
  const hub = createEventHub({
    async onEmit(event) {
      const sequence = event.data.sequence;
      started.push(sequence);
      await (sequence === 1 ? firstGate.promise : secondGate.promise);
      completed.push(sequence);
      return { durable: true, sequence };
    },
  });
  const req = new EventEmitter();
  req.headers = {};
  const res = createResponse();
  hub.attach(req, res);

  const first = hub.emit('session.changed', { sequence: 1 });
  const second = hub.emit('agent.status', { sequence: 2 });
  await new Promise((resolve) => setImmediate(resolve));
  assert.deepEqual(started, [1]);
  assert.deepEqual(hub.history(), []);
  assert.doesNotMatch(res.chunks.join(''), new RegExp(first.id));
  assert.doesNotMatch(res.chunks.join(''), new RegExp(second.id));

  firstGate.resolve();
  await hub.waitFor(first);
  await new Promise((resolve) => setImmediate(resolve));
  assert.deepEqual(started, [1, 2]);
  assert.deepEqual(completed, [1]);
  assert.deepEqual(hub.history().map((event) => event.id), [first.id]);
  assert.match(res.chunks.join(''), new RegExp(first.id));
  assert.doesNotMatch(res.chunks.join(''), new RegExp(second.id));

  secondGate.resolve();
  await hub.waitFor(second);
  await hub.flush();
  assert.deepEqual(completed, [1, 2]);
  assert.deepEqual(hub.history().map((event) => event.id), [first.id, second.id]);
  assert.match(res.chunks.join(''), new RegExp(second.id));
  hub.close();
});

test('event hub flush reports a failed audit receipt', async () => {
  const { createEventHub } = require('../lib/collab/events.cjs');
  const failures = [];
  const hub = createEventHub({
    async onEmit() {
      throw new Error('receipt unavailable');
    },
    onEmitError(error, event) {
      failures.push({ error, event });
    },
  });

  const event = hub.emit('session.changed', { sequence: 1 });
  await assert.rejects(hub.waitFor(event), /receipt unavailable/);
  await assert.rejects(hub.flush(), /receipt unavailable/);
  assert.deepEqual(hub.history(), []);
  assert.equal(failures.length, 1);
  assert.equal(failures[0].event, event);
  hub.close();
});

test('event hub audit delivery snapshots mutable lifecycle data at emission', async () => {
  const { createEventHub } = require('../lib/collab/events.cjs');
  const audited = [];
  const hub = createEventHub({
    onEmit(event) {
      audited.push(event);
    },
  });
  const data = { status: 'starting', agent: { status: 'starting' } };

  hub.emit('session.changed', data);
  data.status = 'running';
  data.agent.status = 'running';
  await hub.flush();

  assert.deepEqual(audited[0].data, {
    status: 'starting',
    agent: { status: 'starting' },
  });
  hub.close();
});

test('async queue serializes work and close drains accepted operations', async () => {
  const { createAsyncQueue } = require('../lib/collab/events.cjs');
  const firstGate = deferred();
  const order = [];
  const queue = createAsyncQueue({ label: 'test queue' });
  const first = queue.enqueue(async () => {
    order.push('first:start');
    await firstGate.promise;
    order.push('first:end');
  });
  const second = queue.enqueue(async () => {
    order.push('second');
  });

  await new Promise((resolve) => setImmediate(resolve));
  assert.deepEqual(order, ['first:start']);
  const closed = queue.close();
  await assert.rejects(queue.enqueue(() => undefined), (error) => {
    assert.equal(error.code, 'ASYNC_QUEUE_CLOSED');
    return true;
  });

  firstGate.resolve();
  await Promise.all([first, second, closed]);
  assert.deepEqual(order, ['first:start', 'first:end', 'second']);
});

test('async queue continues after a rejected operation', async () => {
  const { createAsyncQueue } = require('../lib/collab/events.cjs');
  const queue = createAsyncQueue();
  const rejected = queue.enqueue(async () => {
    throw new Error('expected failure');
  });
  const following = queue.enqueue(async () => 'completed');

  await assert.rejects(rejected, /expected failure/);
  assert.equal(await following, 'completed');
  await queue.close();
});
