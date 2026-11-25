import http from 'node:http';

import { DEFAULT_GUARD_SOCKET } from './constants.js';
import { sanitizeLaunchDiagnostic } from './diagnostics.js';

const DEFAULT_REQUEST_TIMEOUT_MS = 120_000;
const MAX_REQUEST_TIMEOUT_MS = 600_000;

function requestTimeout(value) {
  const selected = value ?? DEFAULT_REQUEST_TIMEOUT_MS;
  if (
    !Number.isSafeInteger(selected)
    || selected < 1
    || selected > MAX_REQUEST_TIMEOUT_MS
  ) {
    throw new TypeError(
      `requestTimeoutMs must be an integer between 1 and ${MAX_REQUEST_TIMEOUT_MS} milliseconds`,
    );
  }
  return selected;
}

function timeoutError(method, requestPath, timeoutMs) {
  const error = new Error(
    `Nosh Guard ${method} ${requestPath} timed out after ${timeoutMs}ms`,
  );
  error.code = 'GUARD_REQUEST_TIMEOUT';
  error.timeoutMs = timeoutMs;
  error.diagnostic = {
    summary: 'Guard did not answer before the request deadline',
    stage: 'Waiting for Guard',
    found: [`Request: ${method} ${requestPath}`, `Deadline: ${timeoutMs}ms`],
    why: 'The client stopped waiting. This does not prove that the daemon stopped its operation.',
    next_steps: ['Run nosh-guard runs to check whether the request created a run.',
      'Run nosh-guard doctor if the daemon remains unresponsive.'],
    expected: 'Establish the current run state before retrying so a second launch does not conflict with the first.',
  };
  return error;
}

function collect(response, options = {}) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    response.on('data', (chunk) => chunks.push(chunk));
    response.on('error', reject);
    response.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8');
      let body;
      try {
        body = options.raw && (response.statusCode || 500) < 400
          ? raw
          : raw
            ? JSON.parse(raw)
            : null;
      } catch (error) {
        reject(error);
        return;
      }
      if ((response.statusCode || 500) >= 400) {
        const error = new Error(body?.error?.message || 'guard request failed');
        error.code = body?.error?.code;
        error.statusCode = response.statusCode;
        error.diagnostic = sanitizeLaunchDiagnostic(body?.error?.diagnostic);
        for (const field of [
          'runId',
          'containerId',
          'runtimeState',
          'runtimeLogTail',
          'containerRemoved',
        ]) {
          if (body?.error?.[field] !== undefined) {
            error[field] = body.error[field];
          }
        }
        error.document = body;
        reject(error);
        return;
      }
      resolve(body);
    });
  });
}

export class GuardClient {
  constructor(options = {}) {
    this.socketPath = options.socketPath || DEFAULT_GUARD_SOCKET;
    this.requestImpl = options.requestImpl || http.request;
    this.requestTimeoutMs = requestTimeout(options.requestTimeoutMs);
  }

  request(method, requestPath, body = undefined, options = {}) {
    const encoded = body == null ? null : Buffer.from(JSON.stringify(body), 'utf8');
    return new Promise((resolve, reject) => {
      let request;
      let response;
      let timer = null;
      let settled = false;
      const finish = (callback, value) => {
        if (settled) {
          return;
        }
        settled = true;
        if (timer !== null) {
          clearTimeout(timer);
        }
        callback(value);
      };
      request = this.requestImpl(
        {
          socketPath: this.socketPath,
          // Interactive docker exec blocks this process in spawnSync. A pooled
          // socket can expire at the daemon while its EOF remains unprocessed;
          // use a fresh connection for each lifecycle request, without retries.
          agent: false,
          method,
          path: requestPath,
          headers: encoded
            ? {
                'content-type': 'application/json',
                'content-length': encoded.length,
              }
            : {},
        },
        (incoming) => {
          response = incoming;
          collect(incoming, options).then(
            (result) => finish(resolve, result),
            (error) => finish(reject, error),
          );
        },
      );
      request.on('error', (error) => finish(reject, error));
      if (!settled) {
        timer = setTimeout(() => {
          const error = timeoutError(method, requestPath, this.requestTimeoutMs);
          finish(reject, error);
          request.destroy?.();
          response?.destroy?.();
        }, this.requestTimeoutMs);
      }
      try {
        if (encoded) {
          request.write(encoded);
        }
        request.end();
      } catch (error) {
        finish(reject, error);
        request.destroy?.();
      }
    });
  }

  health() {
    return this.request('GET', '/v1/health');
  }

  listCaptures(input = {}) { return this.request('POST', '/v1/captures/list', input); }
  reconcileCapture(id, input = {}) { return this.request('POST', '/v1/captures/reconcile', { ...input, captureId: id }); }
  captureStatus(id, input = {}) { return this.request('POST', '/v1/captures/status', { ...input, captureId: id }); }
  openCapture(id, input = {}) { return this.request('POST', '/v1/captures/open', { ...input, captureId: id }); }
  stopCapture(id, input = {}) { return this.request('POST', '/v1/captures/stop', { ...input, captureId: id }); }

  listRuns() {
    return this.request('GET', '/v1/runs');
  }

  startRun(input) {
    return this.request('POST', '/v1/runs', input);
  }

  workspace(operation, input) {
    if (!['flush', 'reserve', 'release', 'status'].includes(operation)) throw new TypeError('invalid workspace operation');
    return this.request('POST', `/v1/workspace/${operation}`, input);
  }

  resetAuth(workdir) {
    return this.request('POST', '/v1/auth/reset', { workdir });
  }

  listBuildRuns() {
    return this.request('GET', '/v1/build-runs');
  }

  startBuildRun(input) {
    return this.request('POST', '/v1/build-runs', input);
  }

  finishBuildRun(runId, input = {}) {
    return this.request(
      'POST',
      `/v1/build-runs/${encodeURIComponent(runId)}/finish`,
      input,
    );
  }

  abortBuildRun(runId, input = {}) {
    return this.request(
      'POST',
      `/v1/build-runs/${encodeURIComponent(runId)}/abort`,
      input,
    );
  }

  acknowledgeBuildExport(runId, input = {}) {
    return this.request(
      'POST',
      `/v1/build-runs/${encodeURIComponent(runId)}/exported`,
      input,
    );
  }

  action(identifier, action, options = {}) {
    return this.request(
      'POST',
      `/v1/runs/${encodeURIComponent(identifier)}/${encodeURIComponent(action)}`,
      options,
    );
  }

  appendAuditEvent(input) {
    return this.request('POST', '/v1/audit/events', input);
  }

  auditRuns(workspaceKey) {
    const query = workspaceKey
      ? `?workspaceKey=${encodeURIComponent(workspaceKey)}`
      : '';
    return this.request('GET', `/v1/audit/runs${query}`);
  }

  auditStatus(runId) {
    return this.request(
      'GET',
      `/v1/audit/status?runId=${encodeURIComponent(runId)}`,
    );
  }

  auditSessions(runId) {
    return this.request(
      'GET',
      `/v1/audit/sessions?runId=${encodeURIComponent(runId)}`,
    );
  }

  auditEvents(runId, filters = {}) {
    const query = new URLSearchParams({ runId });
    for (const field of ['after', 'limit', 'sessionId', 'source', 'eventType']) {
      if (filters[field] != null) query.set(field, String(filters[field]));
    }
    return this.request('GET', `/v1/audit/events?${query}`);
  }

  verifyAudit(runId, options = {}) {
    const query = new URLSearchParams({ runId });
    if (options.full === true) query.set('full', 'true');
    return this.request('GET', `/v1/audit/verify?${query}`);
  }

  exportAudit(runId) {
    return this.request(
      'GET',
      `/v1/audit/export?runId=${encodeURIComponent(runId)}`,
      undefined,
      { raw: true },
    );
  }
}
