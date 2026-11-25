import { reviewUrl } from '../setup/reviewUrl.js';

export const POLICY_REVIEW_ATTESTATION_ENDPOINT = '/api/policy-review-attestation';
const GRAPH_PATH = /^\/api\/setup\/reviews\/[a-f0-9]{64}\/graph$/;
const DIAGNOSTIC_GRAPH_PATH = /^\/v1\/graph\/[a-f0-9]{64}$/;

export function normalizeLoopbackOrigin(input) {
    if (typeof input !== 'string' || input.length > 8192) throw new Error('Expected an exact loopback HTTP origin');
    let url;
    try { url = new URL(input); } catch { throw new Error('Expected an exact loopback HTTP origin'); }
    if (url.protocol !== 'http:' || url.hostname !== '127.0.0.1' || !url.port || url.username || url.password
        || url.pathname !== '/' || url.search || url.hash || input !== url.origin) {
        throw new Error('Expected an exact loopback HTTP origin');
    }
    return url.origin;
}

export function parsePolicyReviewRuntimeAttestation(input) {
    if (!input || typeof input !== 'object' || Array.isArray(input)
        || Object.keys(input).sort().join(',') !== 'graphOrigin,schemaVersion,uiOrigin'
        || input.schemaVersion !== 2) throw new Error('Policy Review runtime attestation has an invalid schema');
    const uiOrigin = normalizeLoopbackOrigin(input.uiOrigin);
    const graphOrigin = normalizeLoopbackOrigin(input.graphOrigin);
    if (graphOrigin !== uiOrigin) throw new Error('Review graph must use the setup origin');
    return Object.freeze({ schemaVersion: 2, uiOrigin, graphOrigin });
}

export function parsePolicyReviewAttestationResponse(input) {
    if (!input || typeof input !== 'object' || Array.isArray(input)
        || Object.keys(input).sort().join(',') !== 'graphOrigin,schemaVersion'
        || input.schemaVersion !== 2) throw new Error('Policy Review attestation response has an invalid schema');
    return Object.freeze({ schemaVersion: 2,
        graphOrigin: input.graphOrigin === null ? null : normalizeLoopbackOrigin(input.graphOrigin) });
}

export function normalizeManagedReviewGraphUrl(input, { attestedGraphOrigin = null } = {}) {
    let url;
    try { url = new URL(input); } catch { throw new Error('Managed graph URL must be an exact loopback URL'); }
    normalizeLoopbackOrigin(url.origin);
    if (url.username || url.password || url.search || url.hash
        || (!GRAPH_PATH.test(url.pathname) && !DIAGNOSTIC_GRAPH_PATH.test(url.pathname))) {
        throw new Error('Managed graph URL must be an exact loopback URL');
    }
    if (GRAPH_PATH.test(url.pathname) && !attestedGraphOrigin) throw new Error('Setup graph requires launcher attestation');
    if (attestedGraphOrigin && url.origin !== normalizeLoopbackOrigin(attestedGraphOrigin)) {
        throw new Error('Graph URL does not match launcher attestation');
    }
    return url.href;
}

export async function fetchPolicyReviewRuntimeAttestation({ fetchImpl = globalThis.fetch } = {}) {
    if (typeof fetchImpl !== 'function') throw new Error('This browser does not provide fetch');
    const response = await fetchImpl(reviewUrl(POLICY_REVIEW_ATTESTATION_ENDPOINT), {
        method: 'GET', credentials: 'same-origin', cache: 'no-store', redirect: 'error',
        referrerPolicy: 'no-referrer', headers: { Accept: 'application/json' },
    });
    if (!response?.ok) throw new Error(response?.status === 503
        ? 'Policy Review launcher attestation is not ready'
        : `Policy Review launcher attestation returned HTTP ${response?.status || 'error'}`);
    return parsePolicyReviewAttestationResponse(await response.json());
}
