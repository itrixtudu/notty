import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import { constants as fsConstants } from 'node:fs';
import path from 'node:path';
import { TextDecoder } from 'node:util';

import { redactAuditValue } from '../auditClient.js';
import { inspectionMetadata } from './http-evidence.js';

const MAX_SOURCE_BYTES = 256 * 1024 * 1024;
const MAX_SOURCE_RECORDS = 1_000_000;
const SHA256_DIGEST_PATTERN = /^sha256:[a-f0-9]{64}$/;
const STRICT_UTF8_DECODER = new TextDecoder('utf-8', { fatal: true });
const NETWORK_SOURCES = new Set([
  'ig-dns',
  'managed_dns',
  'managed_gateway',
  'nosh-dns',
  'nosh-egress',
  'nosh-l4',
  'http-capture',
  'http-evidence',
  'packet-summary',
]);

const SAFE_FIELDS = new Set([
  'schemaVersion',
  'apiVersion',
  'source',
  'type',
  'recordKind',
  'messageKind',
  'observedAt',
  'timestamp',
  'timestampNs',
  'timestampUnixNs',
  'timestampMonotonicNs',
  'runId',
  'mode',
  'provider',
  'captureAuthority',
  'captureMode',
  'exchangeId',
  'method',
  'scheme',
  'hostname',
  'host',
  'port',
  'displayUrl',
  'requestTargetDigest',
  'requestBodyDigest',
  'requestBodyBytes',
  'representationHeadersDigest',
  'credentialed',
  'tlsInterception',
  'upstreamTlsVerified',
  'clientAddress',
  'clientPort',
  'proxyAddress',
  'proxyPort',
  'status',
  'contentType',
  'contentEncoding',
  'headersDigest',
  'bodyDigest',
  'bodyBytes',
  'decodedBodyDigest',
  'decodedBodyBytes',
  'bodyComplete',
  'delivery',
  'rangeResponse',
  'upstreamAddress',
  'upstreamPort',
  'locationDisplayUrl',
  'locationDigest',
  'complete',
  'requests',
  'responses',
  'redirects',
  'errors',
  'opaqueConnects',
  'incompleteBodies',
  'droppedRecords',
  'reviewOnlyRecords',
  'coverageGaps',
  'contentAssuranceGaps',
  'contentManifestDigest',
  'collectorImageDigest',
  'collectorAddonDigest',
  'collectorWrapperDigest',
  'transactionId',
  'requester',
  'qtype',
  'qname',
  'responseName',
  'answer',
  'answers',
  'upstream',
  'resolver',
  'resolverAddress',
  'resolverPort',
  'attributedRunner',
  'transport',
  'encrypted',
  'truncated',
  'family',
  'protocol',
  'hook',
  'sourceAddress',
  'sourcePort',
  'destinationAddress',
  'destinationPort',
  'remoteAddress',
  'remotePort',
  'verdict',
  'decision',
  'decisionClass',
  'reason',
  'reasonCode',
  'ruleId',
  'packetBytes',
  'domain',
  'dnsRecordType',
  'answerAddress',
  'containmentId',
  'enforcementApplied',
  'policyHash',
  'policyDigest',
  'policyGeneration',
  'profileRevision',
  'networkName',
  'sourceIpv4',
  'sourceIpv6',
  'gatewayIpv4',
  'wouldDenyCount',
  'deniedCount',
  'counterSession',
  'counterEpoch',
  'eventsSeen',
  'decoderErrors',
  'lostEvents',
  'final',
  'counters',
]);

function sha256(bytes) {
  return `sha256:${crypto.createHash('sha256').update(bytes).digest('hex')}`;
}

function stableTraceId(...values) {
  return `net-${crypto.createHash('sha256')
    .update(values.map((value) => String(value ?? '')).join('\0'))
    .digest('hex')}`;
}

function validTimestamp(value) {
  if (typeof value !== 'string' || !Number.isFinite(Date.parse(value))) return null;
  return new Date(value).toISOString();
}

function networkEventType(sourceName, record) {
  if (record?.recordKind === 'http-request') return 'network.http.request';
  if (record?.recordKind === 'http-response') return 'network.http.response';
  if (record?.recordKind === 'http-redirect') return 'network.http.redirect';
  if (record?.recordKind === 'http-capture-stats') return 'network.http.coverage';
  if (sourceName.includes('dns') || record?.source === 'managed_dns') {
    const direction = record?.messageKind || record?.type || record?.recordKind;
    if (direction === 'query') return 'network.dns.request';
    if (['response', 'answer'].includes(direction)) return 'network.dns.response';
    return 'network.dns.observation';
  }
  if (record?.recordKind === 'decision') return 'network.egress.decision';
  if (record?.recordKind === 'loss' || record?.type === 'loss') {
    return 'network.source.discontinuity';
  }
  if (record?.recordKind === 'stats' || record?.type?.includes?.('snapshot')) {
    return 'network.source.coverage';
  }
  return 'network.connection.observation';
}

function projectedRecord(record, sourceName, lineDigest, lineNumber) {
  const output = {
    evidenceSource: sourceName,
    sourceLine: String(lineNumber),
    sourceRecordDigest: lineDigest,
  };
  if (!record || typeof record !== 'object' || Array.isArray(record)) {
    return { ...output, representation: 'non-object-json' };
  }
  for (const [key, value] of Object.entries(record)) {
    if (SAFE_FIELDS.has(key)) output[key] = value;
  }
  Object.assign(output, inspectionMetadata(record));
  return redactAuditValue(output, { maxDepth: 8, maxStringBytes: 64 * 1024 });
}

async function trustedEvidenceBytes(descriptor, evidenceDir) {
  const selected = path.resolve(descriptor.path);
  const root = await fs.realpath(path.resolve(evidenceDir));
  const resolved = await fs.realpath(selected);
  if (resolved !== root && !resolved.startsWith(`${root}${path.sep}`)) {
    throw new Error(`network evidence path escapes its run directory: ${descriptor.name}`);
  }
  const handle = await fs.open(
    resolved,
    fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW || 0),
  );
  try {
    const stat = await handle.stat();
    const expectedUid = typeof process.geteuid === 'function'
      ? process.geteuid()
      : stat.uid;
    if (
      !stat.isFile()
      || stat.nlink !== 1
      || stat.uid !== expectedUid
      || stat.size > MAX_SOURCE_BYTES
    ) {
      throw new Error(`network evidence source is not a trusted bounded file: ${descriptor.name}`);
    }
    const bytes = await handle.readFile();
    if (sha256(bytes) !== descriptor.hash) {
      throw new Error(`network evidence digest changed after finalization: ${descriptor.name}`);
    }
    return bytes;
  } finally {
    await handle.close();
  }
}

function validatePresentDescriptor(descriptor) {
  if (
    typeof descriptor.hash !== 'string'
    || !SHA256_DIGEST_PATTERN.test(descriptor.hash)
  ) {
    throw new Error(`network evidence digest is missing or invalid: ${descriptor.name}`);
  }
  if (
    !Number.isSafeInteger(descriptor.bytes)
    || descriptor.bytes < 0
    || descriptor.bytes > MAX_SOURCE_BYTES
  ) {
    throw new Error(`network evidence byte count is missing or invalid: ${descriptor.name}`);
  }
  if (
    !Number.isSafeInteger(descriptor.records)
    || descriptor.records < 0
    || descriptor.records > MAX_SOURCE_RECORDS
  ) {
    throw new Error(`network evidence record count is missing or invalid: ${descriptor.name}`);
  }
}

function parsedLines(bytes, sourceName) {
  if (!bytes.length) return [];
  let text;
  try {
    text = STRICT_UTF8_DECODER.decode(bytes);
  } catch {
    throw new Error(`network evidence is not valid UTF-8: ${sourceName}`);
  }
  if (!text.endsWith('\n')) {
    throw new Error(`network evidence has an incomplete final record: ${sourceName}`);
  }
  const lines = text.slice(0, -1).split('\n').filter(Boolean);
  if (lines.length > MAX_SOURCE_RECORDS) {
    throw new Error(`network evidence exceeds the record limit: ${sourceName}`);
  }
  return lines.map((line, index) => {
    try {
      return {
        line,
        lineNumber: index + 1,
        digest: sha256(Buffer.from(line, 'utf8')),
        record: JSON.parse(line),
      };
    } catch (cause) {
      throw new Error(
        `network evidence contains invalid JSON at ${sourceName}:${index + 1}`,
        { cause },
      );
    }
  });
}

async function priorTraceIds(auditLedger, runId) {
  if (typeof auditLedger?.traceIds === 'function') {
    return new Set(await auditLedger.traceIds(runId, { source: 'guard.network' }));
  }
  if (!auditLedger?.events) return new Set();
  const traces = new Set();
  let after = '0';
  while (true) {
    const page = await auditLedger.events(runId, {
      after,
      limit: 1_000,
      source: 'guard.network',
    });
    for (const event of page.events) {
      if (event.traceId) traces.add(event.traceId);
    }
    if (!page.hasMore || page.nextAfter === after) break;
    after = page.nextAfter;
  }
  return traces;
}

/**
 * Copies already-finalized Guard network evidence into the canonical ledger.
 * Each source line is represented by a stable digest and an allow-listed,
 * redacted metadata projection. Calling this function again is idempotent when
 * an AuditLedger is supplied because stable trace IDs are read from the ledger.
 */
export async function importNetworkEvidence(options = {}) {
  const { run, evidence } = options;
  if (!run?.runId || !run?.workspaceKey || !run?.evidenceDir) {
    throw new TypeError('network audit import requires a bound Guard run');
  }
  if (!evidence?.manifest || evidence.manifest.runId !== run.runId) {
    throw new TypeError('network audit import requires finalized evidence for the run');
  }
  const appendEvent = options.appendEvent || (options.auditLedger
    ? (event) => options.auditLedger.append({
        runId: run.runId,
        workspaceKey: run.workspaceKey,
        ...event,
      })
    : null);
  if (!appendEvent) throw new TypeError('network audit import requires appendEvent or auditLedger');

  const seen = await priorTraceIds(options.auditLedger, run.runId);
  const summary = { sources: 0, records: 0, appended: 0, skipped: 0, gaps: 0 };
  const observedSources = new Set();
  for (const descriptor of evidence.manifest.sources || []) {
    if (!NETWORK_SOURCES.has(descriptor.name)) continue;
    const sourcePresent = descriptor.present === true
      && typeof descriptor.path === 'string'
      && descriptor.path.length > 0;
    let sourceEntries = [];
    if (sourcePresent) {
      // Validate the finalized file and every JSON record before recording a
      // positive coverage claim. A bad digest or crash tail must not leave a
      // durable `complete:true` event in the canonical ledger.
      validatePresentDescriptor(descriptor);
      const bytes = await trustedEvidenceBytes(descriptor, run.evidenceDir);
      sourceEntries = parsedLines(bytes, descriptor.name);
      if (run.ordinaryInspection && sourceEntries.some(entry => entry.record?.runId !== run.runId)) {
        throw new Error('inspection evidence contains a record for another run');
      }
      if (descriptor.bytes !== bytes.length) {
        throw new Error(`network evidence byte count changed after finalization: ${descriptor.name}`);
      }
      if (descriptor.records !== sourceEntries.length) {
        throw new Error(`network evidence record count changed after finalization: ${descriptor.name}`);
      }
      observedSources.add(descriptor.name);
      summary.sources += 1;
    }
    const coverageTrace = stableTraceId(
      run.runId,
      descriptor.name,
      sourcePresent,
      descriptor.hash,
      descriptor.records,
      descriptor.complete,
      'coverage',
    );
    if (!seen.has(coverageTrace)) {
      await appendEvent({
        source: 'guard.network',
        eventType: sourcePresent && descriptor.complete === true
          ? 'network.source.coverage'
          : 'network.source.discontinuity',
        traceId: coverageTrace,
        payloadState: 'captured',
        payload: {
          evidenceSource: descriptor.name,
          present: descriptor.present === true,
          required: descriptor.required === true,
          complete: descriptor.complete === true,
          bytes: String(descriptor.bytes || 0),
          records: String(descriptor.records || 0),
          digest: descriptor.hash || null,
          lostEvents: String(descriptor.lostEvents || 0),
          parseErrors: String(descriptor.parseErrors || 0),
          completionMarker: descriptor.completionMarker || null,
          error: descriptor.error || null,
        },
      });
      seen.add(coverageTrace);
      summary.appended += 1;
    } else {
      summary.skipped += 1;
    }
    if (!sourcePresent || descriptor.complete !== true) summary.gaps += 1;
    if (!sourcePresent) continue;

    for (const entry of sourceEntries) {
      summary.records += 1;
      const traceId = stableTraceId(
        run.runId,
        descriptor.name,
        entry.lineNumber,
        entry.digest,
      );
      if (seen.has(traceId)) {
        summary.skipped += 1;
        continue;
      }
      await appendEvent({
        source: 'guard.network',
        eventType: networkEventType(descriptor.name, entry.record),
        observedAt: validTimestamp(
          entry.record?.observedAt || entry.record?.timestamp,
        ) || undefined,
        traceId,
        payloadState: 'redacted',
        payload: projectedRecord(
          entry.record,
          descriptor.name,
          entry.digest,
          entry.lineNumber,
        ),
      });
      seen.add(traceId);
      summary.appended += 1;
    }
  }

  const expectedLayers = [
    {
      layer: 'dns',
      sources: ['ig-dns', 'managed_dns', 'nosh-dns'],
      missing: ['DNS request metadata', 'DNS response metadata'],
    },
    {
      layer: 'transport',
      sources: ['managed_gateway', 'nosh-egress', 'nosh-l4', 'packet-summary'],
      missing: ['L3/L4 connection metadata'],
    },
    {
      layer: 'http',
      sources: ['http-capture', 'http-evidence'],
      missing: [
        'HTTP request metadata',
        'HTTP response metadata',
        'request body hashes',
        'response body hashes',
      ],
    },
  ];
  const missingLayers = [];
  for (const expected of expectedLayers) {
    if (expected.sources.some((name) => observedSources.has(name))) continue;
    missingLayers.push(expected.layer);
    summary.gaps += 1;
    const traceId = stableTraceId(
      run.runId,
      evidence.manifest.generatedAt,
      expected.layer,
      'network-layer-unobserved',
    );
    if (seen.has(traceId)) {
      summary.skipped += 1;
      continue;
    }
    await appendEvent({
      source: 'guard.network',
      eventType: 'network.source.discontinuity',
      traceId,
      payloadState: 'captured',
      payload: {
        evidenceSource: `${expected.layer}-observation`,
        present: false,
        required: false,
        complete: false,
        reason: 'capture-layer-not-observed',
        missingEvidence: expected.missing,
      },
    });
    seen.add(traceId);
    summary.appended += 1;
  }

  const auditCoverageComplete = evidence.manifest.complete === true
    && summary.gaps === 0;

  const completionTrace = stableTraceId(
    run.runId,
    evidence.manifest.generatedAt,
    auditCoverageComplete,
    missingLayers.join(','),
    'network-import-complete',
  );
  if (!seen.has(completionTrace)) {
    await appendEvent({
      source: 'guard.network',
      eventType: auditCoverageComplete
        ? 'network.capture.complete'
        : 'network.capture.incomplete',
      traceId: completionTrace,
      payloadState: 'captured',
      payload: {
        evidenceManifest: path.basename(evidence.manifestPath || 'evidence-manifest.json'),
        securityEvidenceComplete: evidence.manifest.complete === true,
        auditCoverageComplete,
        endedAt: evidence.manifest.endedAt || null,
        importedSources: String(summary.sources),
        importedRecords: String(summary.records),
        coverageGaps: String(summary.gaps),
        missingLayers,
      },
    });
    summary.appended += 1;
  } else {
    summary.skipped += 1;
  }
  return summary;
}

