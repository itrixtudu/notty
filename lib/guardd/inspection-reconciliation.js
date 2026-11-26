import { declaredHttpIntent } from '../auditClient.js';
import { isIP } from 'node:net';

const WINDOW_MS = 30_000;
const MAX_ROWS = 500;
const SHA256 = /^sha256:[a-f0-9]{64}$/;

function targetKey(method, scheme, host, port, target) {
  if (typeof method !== 'string' || !/^[A-Z]{1,32}$/.test(method) || !['http', 'https'].includes(scheme)
      || typeof host !== 'string' || !host || typeof target !== 'string' || !SHA256.test(target)) return null;
  return JSON.stringify([method, scheme, host.toLowerCase(), Number(port), target]);
}

// Only structured tool inputs can express comparable HTTP intent. Shell text,
// conversation, and imported proxy events never become request declarations.
function httpIntent(event) {
  if (event.eventType !== 'tool.request' || event.source.startsWith('guard.')) return null;
  const intent = event.payload?.httpIntent || declaredHttpIntent(event.payload);
  if (!intent || typeof intent.origin !== 'string' || intent.origin.length > 1024) return null;
  let url;
  try { url = new URL(intent.origin); } catch { return null; }
  if (url.origin !== intent.origin) return null;
  const scheme = url.protocol.slice(0, -1);
  const key = targetKey(intent.method, scheme, url.hostname.replace(/^\[|\]$/g, ''),
    url.port || (scheme === 'https' ? 443 : 80), intent.targetDigest);
  if (!key) return null;
  return { key, eventId: event.eventId, time: Date.parse(event.observedAt || event.receivedAt),
    sessionId: event.sessionId, callId: event.traceId, producerTrust: event.producerTrust,
    callKey: event.traceId && JSON.stringify([event.source, event.sessionId, event.traceId]),
    host: url.hostname, method: intent.method,
    bodyDigest: SHA256.test(intent.bodyDigest || '') ? intent.bodyDigest : null };
}

function add(index, key, item) {
  if (!key || !Number.isFinite(item.time)) return;
  if (!index.has(key)) index.set(key, []);
  index.get(key).push(item);
}

function candidates(index, key, time) {
  const entries = index.get(key) || [];
  if (!Number.isFinite(time)) return [];
  let low = 0;
  let high = entries.length;
  while (low < high) {
    const mid = low + Math.floor((high - low) / 2);
    if (entries[mid].time < time - WINDOW_MS) low = mid + 1;
    else high = mid;
  }
  const nearby = [];
  for (let i = low; i < entries.length && entries[i].time <= time + WINDOW_MS; i++) {
    nearby.push(entries[i]);
    // The caller reports ambiguity; a busy endpoint cannot exhaust report memory.
    if (nearby.length === 33) break;
  }
  return nearby;
}

function tuple(source, sourcePort, destination, destinationPort) {
  if (!source || !sourcePort || !destination || !destinationPort) return null;
  return JSON.stringify([source, Number(sourcePort), destination, Number(destinationPort)]);
}

// Operator-supplied packet summaries are explicitly attributed to their file.
// Only independently verified ledger events can contribute signed observations.
function suppliedPackets(run, summary, sockets) {
  if (summary === undefined) return;
  const leg = run.runtimeInspection.provider === 'burp' ? 'burp-to-recorder' : 'workload-to-proxy';
  if (summary?.runId !== run.runId || summary.workspaceKey !== run.workspaceKey ||
      summary.leg !== leg || !/^[\w.:-]{1,64}$/.test(summary.interface || '') ||
      !Array.isArray(summary.packets) || summary.packets.length > 2048) throw new Error('packet summary binding, interface, leg or size is invalid');
  for (const [index, packet] of summary.packets.entries()) {
    if (!packet || packet.protocol !== 'tcp' || !isIP(packet.sourceAddress) || !isIP(packet.destinationAddress) ||
        ![packet.sourcePort, packet.destinationPort].every(port => Number.isInteger(port) && port > 0 && port <= 65535) ||
        typeof packet.timestamp !== 'string' || !Number.isFinite(Date.parse(packet.timestamp))) throw new Error('invalid TCP packet summary row');
    add(sockets, tuple(packet.sourceAddress, packet.sourcePort, packet.destinationAddress, packet.destinationPort),
      { time: Date.parse(packet.timestamp), eventId: String(index + 1), source: 'supplied-packet-summary', interface: summary.interface });
  }
}

export function reconcileInspection(run, events, packetSummary) {
  const intents = new Map();
  const declared = [];
  const outcomes = new Map();
  const sockets = new Map();
  suppliedPackets(run, packetSummary, sockets);
  const exchanges = new Map();
  const gaps = new Set(run.httpCapture?.gaps || []);
  const saturatedTargets = new Map();
  const observedLayers = new Set();
  for (const event of events) {
    if (event.runId !== run.runId || event.project?.workspaceKey !== run.workspaceKey) {
      throw new Error('audit snapshot does not match the inspection run and workspace');
    }
    const intent = httpIntent(event);
    if (intent) {
      declared.push(intent);
      add(intents, intent.key, intent);
      continue;
    }
    if (event.eventType === 'tool.result' && event.traceId && !event.source.startsWith('guard.')) {
      const result = event.payload?.result ?? event.payload?.output;
      if (result && typeof result === 'object' && !Array.isArray(result)
          && SHA256.test(result.responseBodyDigest || '') && result.representation === 'http-entity') {
        const key = JSON.stringify([event.source, event.sessionId, event.traceId]);
        // Multiple result records for one call leave the representation ambiguous.
        outcomes.set(key, outcomes.has(key) ? null : { eventId: event.eventId, digest: result.responseBodyDigest });
      }
      continue;
    }
    if (event.source !== 'guard.network' || event.producerTrust !== 'host-internal') continue;
    const p = event.payload || {};
    if (event.eventType === 'network.source.coverage' || p.sourceRecordDigest) observedLayers.add(p.evidenceSource);
    if (event.eventType === 'network.source.discontinuity') gaps.add(p.evidenceSource);
    if (event.eventType === 'network.http.coverage') {
      for (const gap of p.coverageGaps || []) gaps.add(gap);
    }
    if (['nosh-l4', 'nosh-egress', 'managed_gateway', 'packet-summary'].includes(p.evidenceSource)
        && (p.protocol === 'tcp' || p.protocol === 6)) {
      const key = tuple(p.sourceAddress, p.sourcePort, p.destinationAddress, p.destinationPort);
      const time = p.timestampUnixNs ? Number(p.timestampUnixNs) / 1e6 : Date.parse(p.observedAt || p.timestamp);
      add(sockets, key, { time, eventId: event.eventId, source: p.evidenceSource });
    }
    if (!['http-evidence', 'http-capture'].includes(p.evidenceSource) || !p.exchangeId) continue;
    const exchange = exchanges.get(p.exchangeId) || {};
    if (p.recordKind === 'http-request') exchange.request = event;
    else if (p.recordKind === 'http-response') exchange.response = event;
    else if (p.recordKind === 'http-redirect') exchange.redirect = event;
    else continue;
    exchanges.set(p.exchangeId, exchange);
  }
  for (const index of [intents, sockets]) {
    for (const bucket of index.values()) bucket.sort((a, b) => a.time - b.time);
  }

  const used = new Set();
  const previous = new Map();
  const rows = [];
  const counts = { matched: 0, ambiguous: 0, observedOnly: 0, intentOnly: 0, bodyMismatch: 0 };
  for (const [exchangeId, { request, response, redirect }] of exchanges) {
    const p = request?.payload || {};
    const r = response?.payload || {};
    const time = Date.parse(p.observedAt || request?.observedAt);
    const key = targetKey(p.method, p.scheme, p.hostname, p.port, p.requestTargetDigest);
    const nearby = candidates(intents, key, time);
    if (nearby.length > 32) add(saturatedTargets, key, { time });
    const possible = nearby.filter(item => (!request?.sessionId || item.sessionId === request.sessionId));
    const disposition = nearby.length > 32 || possible.length > 1 ? 'ambiguous'
      : possible.length ? 'matched' : 'observedOnly';
    counts[disposition]++;
    for (const intent of possible) used.add(intent.eventId);
    const bodyDigest = p.bodyInspection ? (p.bodyInspection.complete ? p.bodyInspection.digest : null)
      : p.requestBodyDigest;
    const requestBodyMismatch = disposition === 'matched' && Boolean(possible[0].bodyDigest && bodyDigest
      && possible[0].bodyDigest !== bodyDigest);
    const outcome = disposition === 'matched' && outcomes.get(possible[0].callKey);
    const responseDigest = r.bodyInspection?.complete ? r.bodyInspection.digest : r.bodyComplete && r.bodyDigest;
    const responseBodyMismatch = Boolean(outcome && responseDigest && outcome.digest !== responseDigest);
    const bodyMismatch = requestBodyMismatch || responseBodyMismatch;
    if (bodyMismatch) counts.bodyMismatch++;
    const socketEvents = candidates(sockets, tuple(p.clientAddress, p.clientPort, p.proxyAddress, p.proxyPort), time);
    if (rows.length < MAX_ROWS) rows.push({
      exchangeId, disposition, method: p.method, displayUrl: p.displayUrl, observedAt: p.observedAt,
      status: r.status ?? null, requestEventId: request?.eventId, responseEventId: response?.eventId,
      declaredIntents: possible.slice(0, 32).map(({ eventId, sessionId, callId, producerTrust }) =>
        ({ eventId, sessionId, callId, producerTrust })),
      rationale: disposition === 'observedOnly' ? 'no compatible structured tool request'
        : 'same run, method, origin, target digest and time window',
      bodyMismatch, requestBodyMismatch, responseBodyMismatch, toolResultEventId: outcome?.eventId,
      requestBody: p.bodyInspection, responseBody: r.bodyInspection,
      repeatedTargetAfter: previous.get(key), redirect: redirect?.payload?.locationDisplayUrl,
      transportEvents: socketEvents.slice(0, 32).map(({ eventId, source, interface: iface }) => ({ eventId, source, interface: iface })),
    });
    if (key) previous.set(key, exchangeId);
  }
  for (const bucket of saturatedTargets.values()) bucket.sort((a, b) => a.time - b.time);
  for (const intent of declared) {
    if (used.has(intent.eventId)) continue;
    // A bounded candidate set cannot support negative claims about omitted candidates.
    if (candidates(saturatedTargets, intent.key, intent.time).length) continue;
    counts.intentOnly++;
    if (rows.length < MAX_ROWS) rows.push({ disposition: 'intentOnly', eventId: intent.eventId,
      sessionId: intent.sessionId, callId: intent.callId, method: intent.method, host: intent.host });
  }
  if (saturatedTargets.size) gaps.add('candidate-limit');
  const burp = run.runtimeInspection.provider === 'burp';
  return { captureId: run.runId, status: run.httpCapture?.status, provider: run.runtimeInspection.provider,
    observationLeg: burp ? 'burp-to-recorder' : 'workload-to-proxy',
    attribution: burp ? 'Burp-forwarded traffic includes edits and Repeater; dropped requests are invisible.'
      : 'Requests observed at the configured proxy.',
    scope: 'Direct proxy bypass, pinned TLS, QUIC and non-HTTP traffic can be outside HTTP coverage.',
    counts, workspaceKey: run.workspaceKey, policyEligible: false, matchWindowSeconds: WINDOW_MS / 1000, gaps: [...gaps],
    signedSources: [...observedLayers], provisional: !['stopped', 'failed'].includes(run.status),
    intervals: run.httpCapture?.intervals || [], rows, truncated: exchanges.size + counts.intentOnly > rows.length };
}
