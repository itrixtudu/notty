import { afterEach, describe, expect, it, vi } from 'vitest';
import { runningJob, setupRequest } from '../setup/client';

afterEach(() => vi.unstubAllGlobals());

describe('setup browser requests', () => {
  it('keeps credentials on the same origin and sends the mutation guard', async () => {
    const fetch = vi.fn(async () => ({ ok: true, json: async () => ({ revision: 4 }) }));
    vi.stubGlobal('fetch', fetch);
    await expect(setupRequest('/state', { method: 'PUT', body: { revision: 3, document: { workloads: {} } } }))
      .resolves.toEqual({ revision: 4 });
    const [url, request] = fetch.mock.calls[0];
    expect(url).toBe('/api/setup/state');
    expect(request.credentials).toBe('same-origin');
    expect(request.cache).toBe('no-store');
    expect(request.redirect).toBe('error');
    expect(request.headers['X-Nosh-Setup']).toBe('1');
    expect(request.headers['Content-Type']).toBe('application/json');
    expect(JSON.parse(request.body).revision).toBe(3);
  });

  it('retains revision-conflict details without treating the save as successful', async () => {
    const details = { error: { message: 'Settings changed elsewhere' }, actualRevision: 9 };
    vi.stubGlobal('fetch', vi.fn(async () => ({ ok: false, status: 409, json: async () => details })));
    await expect(setupRequest('/state', { method: 'PUT', body: {} })).rejects.toMatchObject({
      message: 'Settings changed elsewhere', status: 409, details,
    });
  });

  it('reports an unauthenticated response even when it has no JSON body', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => ({ ok: false, status: 401, json: async () => { throw new Error('invalid JSON'); } })));
    await expect(setupRequest('/state')).rejects.toMatchObject({ status: 401, message: 'Setup returned HTTP 401' });
  });

  it('keeps actions locked through cancellation and unlocks after completion', () => {
    for (const status of ['queued', 'starting', 'running', 'stopping']) expect(runningJob({ status })).toBe(true);
    for (const status of ['succeeded', 'failed', 'cancelled', 'interrupted']) expect(runningJob({ status })).toBe(false);
  });
});
