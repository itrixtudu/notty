import { describe, expect, it } from 'vitest';
import { fetchPolicyReviewRuntimeAttestation, normalizeManagedReviewGraphUrl,
    parsePolicyReviewRuntimeAttestation } from '../policy-review/runtimeAttestation';

describe('localhost setup review attestation', () => {
    const origin = 'http://127.0.0.1:8765';
    it('binds UI and graph to one exact loopback origin', () => {
        const value = { schemaVersion: 2, uiOrigin: origin, graphOrigin: origin };
        expect(parsePolicyReviewRuntimeAttestation(value)).toEqual(value);
        for (const other of ['http://127.0.0.1:8766', 'http://localhost:8765', 'http://172.24.0.2:3000', 'http://0.0.0.0:8765']) {
            expect(() => parsePolicyReviewRuntimeAttestation({ ...value, graphOrigin: other })).toThrow();
        }
        expect(() => parsePolicyReviewRuntimeAttestation({ ...value, schemaVersion: 1 })).toThrow();
        expect(() => parsePolicyReviewRuntimeAttestation({ ...value, extra: true })).toThrow();
    });
    it('requires attestation for setup graph sessions and rejects URL additions', () => {
        const url = `${origin}/api/setup/reviews/${'a'.repeat(64)}/graph`;
        expect(normalizeManagedReviewGraphUrl(url, { attestedGraphOrigin: origin })).toBe(url);
        expect(() => normalizeManagedReviewGraphUrl(url)).toThrow('requires launcher');
        for (const suffix of ['?copy=1', '#token', '/extra']) {
            expect(() => normalizeManagedReviewGraphUrl(url + suffix, { attestedGraphOrigin: origin })).toThrow();
        }
    });
    it('fetches the attestation with same-origin credentials and no caching', async () => {
        let options;
        const result = await fetchPolicyReviewRuntimeAttestation({ fetchImpl: async (url, selected) => {
            expect(url).toBe('/api/policy-review-attestation'); options = selected;
            return { ok: true, json: async () => ({ schemaVersion: 2, graphOrigin: origin }) };
        } });
        expect(result.graphOrigin).toBe(origin);
        expect(options.credentials).toBe('same-origin');
        expect(options.cache).toBe('no-store');
        expect(options.redirect).toBe('error');
    });
});
