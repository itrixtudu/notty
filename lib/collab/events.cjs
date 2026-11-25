'use strict';

const { randomUUID } = require('crypto');

function createAsyncQueue(options = {}) {
  const label = String(options.label || 'async queue');
  let accepting = true;
  let tail = Promise.resolve();

  function enqueue(operation) {
    if (typeof operation !== 'function') {
      return Promise.reject(new TypeError(`${label} operation must be a function`));
    }
    if (!accepting) {
      const error = new Error(`${label} is closed`);
      error.code = 'ASYNC_QUEUE_CLOSED';
      return Promise.reject(error);
    }

    const result = tail.then(() => operation());
    tail = result.then(() => undefined, () => undefined);
    return result;
  }

  function drain() {
    return tail;
  }

  function close() {
    accepting = false;
    return drain();
  }

  return {
    enqueue,
    drain,
    close,
    isAccepting: () => accepting,
  };
}

function createEventHub(options = {}) {
  const clients = new Map();
  const historyLimit = Number.isInteger(options.historyLimit) ? options.historyLimit : 200;
  const onEmit = typeof options.onEmit === 'function' ? options.onEmit : null;
  const onEmitError = typeof options.onEmitError === 'function' ? options.onEmitError : () => {};
  const history = [];
  const auditQueue = createAsyncQueue({ label: 'event audit queue' });
  const auditReceipts = new WeakMap();
  let auditFailure = null;

  function publish(event, serializedEvent) {
    history.push(event);
    if (history.length > historyLimit) {
      history.splice(0, history.length - historyLimit);
    }
    const payload = `id: ${event.id}\nevent: ${event.type}\ndata: ${serializedEvent}\n\n`;
    for (const [id, client] of clients) {
      try {
        if (client.write(payload) === false) {
          clients.delete(id);
          client.end();
        }
      } catch (_error) {
        clients.delete(id);
      }
    }
  }

  function recordAuditFailure(error, event) {
    if (!auditFailure) {
      auditFailure = error;
    }
    try {
      onEmitError(error, event);
    } catch (callbackError) {
      if (!auditFailure) {
        auditFailure = callbackError;
      }
    }
  }

  function emit(type, data) {
    const event = {
      id: randomUUID(),
      type,
      timestamp: new Date().toISOString(),
      data,
    };
    const serializedEvent = JSON.stringify(event);
    if (onEmit) {
      const auditEvent = JSON.parse(serializedEvent);
      const receipt = auditQueue.enqueue(async () => {
        try {
          const result = await onEmit(auditEvent);
          publish(event, serializedEvent);
          return result;
        } catch (error) {
          recordAuditFailure(error, event);
          throw error;
        }
      });
      auditReceipts.set(event, receipt);
    } else {
      publish(event, serializedEvent);
    }
    return event;
  }

  async function waitFor(event) {
    const receipt = auditReceipts.get(event);
    if (receipt) {
      await receipt;
    }
    if (auditFailure) {
      throw auditFailure;
    }
    return event;
  }

  async function flush() {
    await auditQueue.drain();
    if (auditFailure) {
      throw auditFailure;
    }
  }

  function attach(req, res) {
    const id = randomUUID();
    res.writeHead(200, {
      'Content-Type': 'text/event-stream; charset=utf-8',
      'Cache-Control': 'no-cache, no-transform',
      Connection: 'keep-alive',
      'X-Accel-Buffering': 'no',
    });
    if (res.write(': collab events connected\n\n') === false) {
      res.end();
      return;
    }
    const lastEventId = String(req.headers['last-event-id'] || '');
    if (lastEventId) {
      const offset = history.findIndex((entry) => entry.id === lastEventId);
      for (const event of offset === -1 ? [] : history.slice(offset + 1)) {
        if (res.write(`id: ${event.id}\nevent: ${event.type}\ndata: ${JSON.stringify(event)}\n\n`) === false) {
          res.end();
          return;
        }
      }
    }
    clients.set(id, res);
    const cleanup = () => clients.delete(id);
    req.once('close', cleanup);
    req.once('error', cleanup);
    res.once?.('close', cleanup);
    res.once?.('error', cleanup);
  }

  const keepAlive = setInterval(() => {
    for (const [id, client] of clients) {
      try {
        if (client.write(': keepalive\n\n') === false) {
          clients.delete(id);
          client.end();
        }
      } catch (_error) {
        clients.delete(id);
      }
    }
  }, 15000);
  keepAlive.unref();

  return {
    emit,
    waitFor,
    flush,
    attach,
    history: () => history.slice(),
    close() {
      clearInterval(keepAlive);
      for (const client of clients.values()) {
        client.end();
      }
      clients.clear();
    },
  };
}

module.exports = { createAsyncQueue, createEventHub };
