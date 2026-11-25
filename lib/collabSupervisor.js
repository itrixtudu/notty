import path from 'node:path';
import credentials from './collab/credentials.cjs';

const { readServiceCredential, createCredentialFetch, credentialHeaders } = credentials;

export class CollabSupervisorError extends Error {
  constructor(message, options = {}) {
    super(message, options);
    this.name = 'CollabSupervisorError';
    this.code = options.code || 'COLLAB_UNAVAILABLE';
    this.statusCode = options.statusCode || 503;
    this.details = options.details;
  }
}

// Process ownership belongs to nosh-services. This client only authenticates
// and probes the already provisioned daemon; an unavailable service cannot
// trigger an uncredentialed fallback daemon under the workload user.
export class CollabSupervisor {
  constructor(options = {}) {
    this.appRoot = path.resolve(options.appRoot || process.cwd());
    this.workspaceRoot = path.resolve(options.workspaceRoot || this.appRoot);
    this.credential = readServiceCredential(options);
    this.baseUrl = new URL(options.baseUrl || this.credential.url);
    if (this.baseUrl.origin !== new URL(this.credential.url).origin) {
      throw new Error('Collab service URL differs from its credential authority');
    }
    this.baseUrl.pathname = '/';
    this.fetchImpl = options.fetchImpl || createCredentialFetch(this.credential);
    this.startupTimeoutMs = options.startupTimeoutMs || 10000;
    this.probeTimeoutMs = options.probeTimeoutMs || 1500;
    this.lastBootstrap = null;
    this.ensurePromise = null;
    this.stopping = false;
  }

  get daemonUrl() { return this.baseUrl.origin; }
  resolveUrl(pathname, search = '') {
    const url = new URL(pathname, this.baseUrl);
    if (url.origin !== this.baseUrl.origin) throw new Error('Collab requests must stay on the service authority');
    url.search = search || '';
    return url;
  }
  getState() {
    return { baseUrl: this.daemonUrl, workspaceRoot: this.workspaceRoot, owned: false,
      pid: this.lastBootstrap?.daemon?.pid || null, ready: Boolean(this.lastBootstrap), restartAttempts: 0 };
  }
  async start() { return this.ensureReady(); }
  async ensureReady() {
    if (this.stopping) throw new CollabSupervisorError('Collab client is stopped');
    if (this.ensurePromise) return this.ensurePromise;
    this.ensurePromise = this.probe().finally(() => { this.ensurePromise = null; });
    return this.ensurePromise;
  }
  async probe() {
    const deadline = Date.now() + this.startupTimeoutMs;
    do {
      let response;
      try {
        response = await this.fetchImpl(this.resolveUrl('/admin/v1/bootstrap'), {
          headers: credentialHeaders(this.credential, { Accept: 'application/json' }),
          signal: AbortSignal.timeout(this.probeTimeoutMs), redirect: 'manual',
        });
      } catch (error) {
        if (Date.now() >= deadline || this.stopping) throw new CollabSupervisorError('Collab service is unavailable', { cause: error });
        await new Promise(resolve => setTimeout(resolve, 125));
        continue;
      }
      if (!response.ok) throw new CollabSupervisorError(`Collab service refused readiness (${response.status})`, {
        code: response.status === 401 || response.status === 403 ? 'COLLAB_UNAUTHORIZED' : 'COLLAB_INCOMPATIBLE_DAEMON',
        statusCode: response.status,
      });
      const value = await response.json();
      if (value?.apiVersion !== 'v1' || value?.daemon?.marker !== 'notty-collab-daemon'
          || value?.daemon?.version !== 1 || path.resolve(value?.workspaceRoot || '/') !== this.workspaceRoot) {
        throw new CollabSupervisorError('Collab daemon identity or workspace does not match', { code: 'COLLAB_INCOMPATIBLE_DAEMON', statusCode: 409 });
      }
      this.lastBootstrap = value;
      return value;
    } while (!this.stopping);
    throw new CollabSupervisorError('Collab client is stopped');
  }
  async request(pathname, options = {}) {
    await this.ensureReady();
    return this.fetchImpl(this.resolveUrl(pathname, options.search), {
      method: options.method || 'GET', headers: credentialHeaders(this.credential, options.headers),
      body: options.body, signal: options.signal, redirect: 'manual',
    });
  }
  async requestJson(pathname, options = {}) {
    const response = await this.request(pathname, options);
    const body = await response.json();
    if (!response.ok) throw new CollabSupervisorError(body?.error?.message || 'Collab request failed', {
      code: 'COLLAB_UPSTREAM_ERROR', statusCode: response.status,
    });
    return body;
  }
  stop() { this.stopping = true; this.lastBootstrap = null; }
}

export function createCollabSupervisor(options = {}) { return new CollabSupervisor(options); }
