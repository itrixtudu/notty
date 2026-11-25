'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const { pathToFileURL } = require('node:url');

const appRoot = path.resolve(__dirname, '..');
const observedAt = '2026-08-22T12:00:00.000Z';

async function modules() {
  const [capture, evidence, content] = await Promise.all([
    import(pathToFileURL(
      path.join(appRoot, 'lib/guardd/http-capture-manager.js'),
    ).href),
    import(pathToFileURL(
      path.join(appRoot, 'lib/guardd/http-evidence.js'),
    ).href),
    import(pathToFileURL(
      path.join(appRoot, 'lib/guardd/http-content-store.js'),
    ).href),
  ]);
  return { capture, evidence, content };
}

function captureFixture(t) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'nosh-http-capture-manager-'));
  const bundleDir = path.join(directory, 'bundle');
  const dockerfile = path.join(directory, 'Dockerfile');
  fs.mkdirSync(bundleDir, { mode: 0o700 });
  fs.writeFileSync(
    dockerfile,
    [
      'FROM scratch',
      '# nosh-http-capture-ca-secret=v1',
      'RUN --mount=type=secret,id=nosh-http-ca true',
      '',
    ].join('\n'),
    { mode: 0o600 },
  );
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
  return { directory, bundleDir, dockerfile };
}

function successfulDocker(calls, fixture) {
  let containerAttempt, networkAttempt;
  return function spawnSyncImpl(command, args) {
    assert.equal(command, 'docker');
    calls.push([...args]);
    if (args[0] === 'network' && args[1] === 'create') {
      networkAttempt = args.find(value => value.startsWith('io.notty.guard.http-attempt=')).split('=')[1];
      return { status: 0, stdout: 'd'.repeat(64), stderr: '' };
    }
    if (args[0] === 'network' && args[1] === 'ls') {
      return { status: 0, stdout: networkAttempt ? 'd'.repeat(64) : '', stderr: '' };
    }
    if (['container', 'network'].includes(args[0]) && args[1] === 'inspect' && args.includes('--format')) {
      const attempt = args[0] === 'container' ? containerAttempt : networkAttempt;
      const id = (args[0] === 'container' ? 'c' : 'd').repeat(64);
      if (args.includes('{{.Id}}')) return { status: 0, stdout: id, stderr: '' };
      return { status: 0, stdout: JSON.stringify({ id, labels: { 'io.notty.guard.http-attempt': attempt } }), stderr: '' };
    }
    if (args[0] === 'run') {
      containerAttempt = args.find(value => value.startsWith('io.notty.guard.http-attempt=')).split('=')[1];
      const confdir = path.join(fixture.bundleDir, 'http-capture', 'conf');
      if (args.includes('inspection')) {
        const evidence = args[args.indexOf('--evidence') + 1].slice('/private/'.length);
        fs.writeFileSync(path.join(fixture.bundleDir, 'http-capture', evidence), '', { flag: 'wx', mode: 0o600 });
      }
      fs.writeFileSync(
        path.join(confdir, 'mitmproxy-ca-cert.pem'),
        `-----BEGIN CERTIFICATE-----\n${'A'.repeat(320)}\n-----END CERTIFICATE-----\n`,
        { mode: 0o600 },
      );
      return { status: 0, stdout: 'c'.repeat(64), stderr: '' };
    }
    if (args[0] === 'inspect' && args.some((value) => value.includes('.State.Running'))) {
      return { status: 0, stdout: 'true\n', stderr: '' };
    }
    if (args[0] === 'inspect' && args.some((value) => value.includes('.IPAddress'))) {
      return { status: 0, stdout: '172.30.0.2\n', stderr: '' };
    }
    if (args[0] === 'inspect' && args.some(value => value.includes('.MacAddress'))) {
      return { status: 0, stdout: '02:42:ac:11:00:02', stderr: '' };
    }
    if (args[0] === 'inspect' && args.includes('{{json .State}}')) {
      return { status: 0, stdout: '{"Running":false,"ExitCode":0}\n', stderr: '' };
    }
    return { status: 0, stdout: '', stderr: '' };
  };
}

test('managed capture creates a bridge and injects only the reviewed proxy and CA inputs', async (t) => {
  const { capture } = await modules();
  const fixture = captureFixture(t);
  const calls = [];
  const session = await capture.startManagedHttpCapture({
    runId: 'capture-run-one',
    bundleDir: fixture.bundleDir,
    dockerfile: fixture.dockerfile,
    scriptsDirectory: path.join(appRoot, 'scripts'),
  }, {
    spawnSyncImpl: successfulDocker(calls, fixture),
  });

  assert.deepEqual(calls[0], [
    'image', 'inspect', capture.MANAGED_MITMPROXY_IMAGE,
  ]);
  const networkCreate = calls.find((args) => args[0] === 'network' && args[1] === 'create');
  assert.deepEqual(networkCreate.slice(0, 4), [
    'network', 'create', '--driver', 'bridge',
  ]);
  assert.ok(networkCreate.includes('io.notty.guard.http-run=capture-run-one'));
  const run = calls.find((args) => args[0] === 'run');
  assert.ok(run);
  assert.ok(run.includes('--network'));
  assert.ok(run.includes(session.networkName));
  assert.ok(run.includes('--network-alias'));
  assert.ok(run.includes(capture.HTTP_CAPTURE_PROXY_ALIAS));
  assert.ok(run.includes('--read-only'));
  assert.ok(run.includes('--pull=never'));
  assert.ok(!run.includes('--rm'));
  assert.ok(run.includes('no-new-privileges=true'));
  assert.ok(run.includes(capture.MANAGED_MITMPROXY_IMAGE));

  const build = capture.managedHttpBuildOptions(session);
  assert.equal(build.networkName, session.networkName);
  assert.deepEqual(build.secret, {
    id: 'nosh-http-ca',
    source: session.caPath,
  });
  assert.deepEqual(build.buildArgs, [
    'HTTP_PROXY=http://nosh-http-proxy:8080',
    'HTTPS_PROXY=http://nosh-http-proxy:8080',
    'FTP_PROXY=http://nosh-http-proxy:8080',
    'ALL_PROXY=http://nosh-http-proxy:8080',
    'NO_PROXY=',
    'http_proxy=http://nosh-http-proxy:8080',
    'https_proxy=http://nosh-http-proxy:8080',
    'ftp_proxy=http://nosh-http-proxy:8080',
    'all_proxy=http://nosh-http-proxy:8080',
    'no_proxy=',
    'NOSH_HTTP_CAPTURE=1',
    'NOSH_HTTP_CAPTURE_CA_FILE=/usr/local/share/ca-certificates/nosh-http-capture.crt',
  ]);
  assert.throws(
    () => capture.managedHttpBuildOptions({ ...session, stopped: true }),
    /active managed HTTP capture session is required/,
  );
});

test('capture stop returns a finalizer-ready source, correlation, and removable network', async (t) => {
  const { capture, evidence, content } = await modules();
  const fixture = captureFixture(t);
  const calls = [];
  const dependencies = { spawnSyncImpl: successfulDocker(calls, fixture) };
  const session = await capture.startManagedHttpCapture({
    runId: 'capture-run-two',
    bundleDir: fixture.bundleDir,
    dockerfile: fixture.dockerfile,
    scriptsDirectory: path.join(appRoot, 'scripts'),
  }, dependencies);
  const request = evidence.createHttpRequestEvidence({
    runId: session.runId,
    observedAt,
    provider: 'mitmproxy',
    providerEventId: 'private-provider-event',
    method: 'GET',
    url: 'https://registry.example.test:8443/package.tgz',
    headers: { Accept: 'application/octet-stream' },
    requestBody: Buffer.alloc(0),
    tlsInterception: 'intercepted',
    upstreamTlsVerified: true,
    clientAddress: '172.30.0.3',
    clientPort: 41_234,
    proxyAddress: session.proxyIpv4,
    proxyPort: session.proxyPort,
  });
  const response = evidence.createHttpResponseEvidence({
    runId: session.runId,
    observedAt,
    provider: 'mitmproxy',
    exchangeId: request.exchangeId,
    status: 302,
    contentType: 'application/octet-stream',
    contentEncoding: null,
    headersDigest: null,
    body: 'package bytes',
    decodedBody: 'package bytes',
    bodyComplete: true,
    delivery: 'observed',
    rangeResponse: false,
  });
  const redirect = evidence.createHttpRedirectEvidence({
    runId: session.runId,
    observedAt,
    provider: 'mitmproxy',
    exchangeId: request.exchangeId,
    status: 302,
    location: '/next?sig=private',
    baseUrl: 'https://registry.example.test:8443/package.tgz',
  });
  const store = new content.HttpContentStore({
    root: session.casRoot,
    containmentRoot: session.root,
  });
  const object = await store.put(Buffer.from('package bytes'));
  const contentManifest = content.createHttpContentManifest({
    runId: session.runId,
    generatedAt: observedAt,
    mode: 'offline-replay',
    entries: [{
      request: evidence.httpRequestIdentity(request),
      response: {
        status: 302,
        bodyDigest: object.digest,
        bodyBytes: object.bytes,
        contentType: 'application/octet-stream',
        contentEncoding: null,
        location: '/next?sig=private',
        locationDigest: redirect.locationDigest,
      },
      sourceExchangeId: request.exchangeId,
      capturedAt: observedAt,
    }],
  });
  await store.writeManifest(contentManifest);
  const stats = evidence.createHttpCaptureStats({
    runId: session.runId,
    observedAt,
    provider: 'mitmproxy',
    complete: true,
    requests: 1,
    responses: 1,
    redirects: 1,
    errors: 0,
    opaqueConnects: 0,
    incompleteBodies: 0,
    droppedRecords: 0,
    reviewOnlyRecords: 0,
    coverageGaps: [],
    contentAssuranceGaps: [],
    contentManifestDigest: contentManifest.contentHash,
    ...session.collectorIdentity,
  });
  fs.writeFileSync(
    session.evidencePath,
    `${[request, response, redirect, stats].map((record) => JSON.stringify(record)).join('\n')}\n`,
    { mode: 0o600 },
  );

  const stopped = await capture.stopManagedHttpCapture(session, dependencies);
  assert.equal(session.stopped, true);
  assert.equal(stopped.records.length, 4);
  assert.equal(stopped.source.name, 'http');
  assert.equal(stopped.source.file, 'raw/http.ndjson');
  assert.equal(stopped.source.required, true);
  assert.equal(stopped.source.complete, true);
  assert.equal(stopped.source.completionMarker, 'nosh-http-capture-complete');
  assert.deepEqual(stopped.contentManifest, contentManifest);
  assert.ok(Buffer.isBuffer(stopped.source.content));
  assert.equal(fs.existsSync(session.evidencePath), true);
  assert.equal(fs.existsSync(session.confdir), false);
  const exitInspection = calls.findIndex((args) => args.includes('{{json .State}}'));
  const removal = calls.findIndex((args) => args[0] === 'rm');
  assert.ok(exitInspection > 0 && removal > exitInspection);

  const hint = evidence.httpDownstreamCorrelationHint(request, { pass: 'cold' });
  const observations = capture.correlateManagedHttpEvidence(stopped.records, {
    proxyIpv4: session.proxyIpv4,
    proxyPort: session.proxyPort,
    networkAttempts: [{
      pass: 'cold',
      firstTimestampNs: String(BigInt(hint.timestampUnixNs) - 1_000_000n),
      lastTimestampNs: String(BigInt(hint.timestampUnixNs) + 1_000_000n),
      sourceAddress: hint.source.address,
      sourcePort: hint.source.port,
      ip: hint.destination.ip,
      protocol: hint.destination.protocol,
      port: hint.destination.port,
    }],
    contentManifest: stopped.contentManifest,
  });
  assert.equal(observations.complete, false);
  assert.equal(observations.exchanges.length, 1);
  assert.equal(observations.exchanges[0].pass, 'cold');
  assert.deepEqual(observations.exchanges[0].destination, {
    ip: session.proxyIpv4,
    protocol: 'tcp',
    port: session.proxyPort,
  });
  assert.equal(observations.exchanges[0].destinationRole, 'workload-to-proxy');
  assert.ok(observations.gaps.includes(
    'managed HTTP origin route lacks independent proxy-leg L4 provenance',
  ));
  assert.deepEqual(observations.exchanges[0].cas, {
    objectSha256: object.digest,
    manifestSha256: contentManifest.contentHash,
    available: true,
  });
  const mismatchedRedirectManifest = content.createHttpContentManifest({
    runId: session.runId,
    generatedAt: observedAt,
    mode: 'offline-replay',
    entries: [{
      ...contentManifest.entries[0],
      response: {
        ...contentManifest.entries[0].response,
        location: '/different',
        locationDigest: evidence.createHttpRedirectEvidence({
          runId: session.runId,
          observedAt,
          provider: 'mitmproxy',
          exchangeId: request.exchangeId,
          status: 302,
          location: '/different',
          baseUrl: 'https://registry.example.test:8443/package.tgz',
        }).locationDigest,
      },
    }],
  });
  assert.throws(
    () => capture.correlateManagedHttpEvidence(stopped.records, {
      proxyIpv4: session.proxyIpv4,
      proxyPort: session.proxyPort,
      networkAttempts: [],
      contentManifest: mismatchedRedirectManifest,
    }),
    /CAS manifest does not match normalized evidence/,
  );
  const bypassed = capture.correlateManagedHttpEvidence(stopped.records, {
    proxyIpv4: session.proxyIpv4,
    proxyPort: session.proxyPort,
    contentManifest: stopped.contentManifest,
    networkAttempts: [{
      pass: 'cold',
      timestampNs: hint.timestampUnixNs,
      sourceAddress: hint.source.address,
      sourcePort: hint.source.port,
      ip: hint.destination.ip,
      protocol: hint.destination.protocol,
      port: hint.destination.port,
    }, {
      pass: 'cold',
      timestampNs: hint.timestampUnixNs,
      sourceAddress: hint.source.address,
      sourcePort: 41_235,
      ip: '203.0.113.9',
      protocol: 'tcp',
      port: 8443,
    }],
  });
  assert.equal(bypassed.complete, false);
  assert.ok(bypassed.gaps.includes(
    'scoped L4 evidence observed direct HTTP(S)/QUIC proxy bypass',
  ));

  capture.cleanupManagedHttpCaptureNetwork(session, dependencies);
  assert.equal(session.networkCreated, false);
  assert.ok(calls.some((args) => (
    args[0] === 'network'
    && args[1] === 'rm'
    && args[2] === session.networkId
  )));
});

async function writeEmptyEvidence(session, evidence) {
  const stats = evidence.createHttpCaptureStats({
    runId: session.runId, observedAt, provider: 'mitmproxy', complete: true,
    requests: 0, responses: 0, redirects: 0, errors: 0, opaqueConnects: 0,
    incompleteBodies: 0, droppedRecords: 0, reviewOnlyRecords: 0,
    coverageGaps: [], contentAssuranceGaps: [], contentManifestDigest: null,
    ...session.collectorIdentity,
  });
  fs.writeFileSync(session.evidencePath, `${JSON.stringify(stats)}\n`, { mode: 0o600 });
  if (session.purpose === 'debug') {
    fs.writeFileSync(session.flowPath, '', { mode: 0o600 });
    fs.writeFileSync(session.debugPath, `${JSON.stringify({
      recordKind: 'debug-capture-stats', phase: session.phase, bytes: 0,
      complete: true, issues: [], flows: 0,
    })}\n`, { mode: 0o600 });
  }
}

test('runtime debug capture joins an existing bridge and exposes only a public CA mount', async (t) => {
  const { capture, evidence } = await modules();
  const fixture = captureFixture(t);
  const calls = [];
  const dependencies = { spawnSyncImpl: successfulDocker(calls, fixture) };
  const session = await capture.startManagedHttpCapture({
    runId: 'runtime-debug', bundleDir: fixture.bundleDir,
    scriptsDirectory: path.join(appRoot, 'scripts'), phase: 'dev', purpose: 'debug',
    networkName: 'existing-egress-run',
    proxyIpv4: '172.30.0.2',
  }, dependencies);
  assert.equal(session.ownsNetwork, false);
  assert.equal(session.networkCreated, false);
  assert.ok(calls.some(args => args[0] === 'network' && args[1] === 'inspect'));
  assert.ok(!calls.some(args => args[0] === 'network' && args[1] === 'create'));
  const run = calls.find(args => args[0] === 'run');
  assert.equal(run[run.indexOf('--ip') + 1], '172.30.0.2');
  const runtime = capture.managedHttpRuntimeOptions(session);
  assert.deepEqual(runtime.mount, {
    source: session.caPath, target: '/run/nosh-http-ca.pem', readonly: true,
  });
  assert.equal(runtime.environment.HTTPS_PROXY, 'http://172.30.0.2:8080');
  assert.equal(runtime.environment.NODE_USE_ENV_PROXY, '1');
  await writeEmptyEvidence(session, evidence);
  const stopped = await capture.stopManagedHttpCapture(session, dependencies);
  assert.equal(stopped.debugArtifacts.containsSecrets, true);
  assert.equal(stopped.debugArtifacts.stats.complete, true);
  assert.ok(fs.existsSync(session.flowPath));
  assert.equal(fs.existsSync(session.confdir), false);
  capture.cleanupManagedHttpCaptureNetwork(session, dependencies);
  assert.ok(!calls.some(args => args[0] === 'network' && args[1] === 'rm'));
});

test('build passes retain one CA until the owned network is cleaned up', async (t) => {
  const { capture, evidence } = await modules();
  const fixture = captureFixture(t);
  const dependencies = { spawnSyncImpl: successfulDocker([], fixture) };
  const common = { runId: 'compare-debug', bundleDir: fixture.bundleDir,
    dockerfile: fixture.dockerfile, scriptsDirectory: path.join(appRoot, 'scripts'),
    purpose: 'debug' };
  const cold = await capture.startManagedHttpCapture({ ...common, pass: 'cold' }, dependencies);
  await writeEmptyEvidence(cold, evidence);
  await capture.stopManagedHttpCapture(cold, dependencies);
  assert.ok(fs.existsSync(cold.caPath));
  const warm = await capture.startManagedHttpCapture({
    ...common, pass: 'warm', networkName: cold.networkName, caOwner: cold.caOwner,
  }, dependencies);
  assert.equal(warm.caPath, cold.caPath);
  assert.notEqual(warm.flowPath, cold.flowPath);
  assert.notEqual(warm.containerName, cold.containerName);
  await writeEmptyEvidence(warm, evidence);
  await capture.stopManagedHttpCapture(warm, dependencies);
  capture.cleanupManagedHttpCaptureNetwork(warm, dependencies);
  assert.ok(fs.existsSync(warm.caPath));
  capture.cleanupManagedHttpCaptureNetwork(cold, dependencies);
  assert.equal(fs.existsSync(cold.confdir), false);
});

test('ordinary scan persists ownership before allocation, reuses identity on recovery, and removes its CA and rule text', async t => {
  const { capture, evidence } = await modules();
  const fixture = captureFixture(t);
  const calls = [], receipts = [];
  const deps = { spawnSyncImpl: successfulDocker(calls, fixture),
    onAttempt: state => receipts.push({ state, calls: calls.length }) };
  let session = await capture.startManagedHttpCapture({
    runId: 'ordinary-scan', phase: 'dev', purpose: 'inspection', bundleDir: fixture.bundleDir,
    scanRules: [{ id: 'one', keyword: 'private keyword' }], scriptsDirectory: path.join(appRoot, 'scripts'),
  }, deps);
  const old = { ...session };
  assert.ok(receipts.some(({ state, calls: count }) => state.networkCreationUnknown
    && count <= calls.findIndex(args => args[0] === 'network' && args[1] === 'create')));
  assert.ok(receipts.some(({ state, calls: count }) => state.containerCreationUnknown
    && count <= calls.findIndex(args => args[0] === 'run')));
  assert.ok(!JSON.stringify(calls).includes('private keyword'));
  assert.ok(!JSON.stringify(receipts).includes('private keyword'));
  assert.equal(session.flowPath, null);
  session = await capture.recoverManagedHttpCapture(session, deps);
  assert.equal(session.networkId, old.networkId);
  assert.equal(session.caDigest, old.caDigest);
  assert.equal(session.proxyIpv4, old.proxyIpv4);
  assert.equal(session.proxyMac, old.proxyMac);
  assert.notEqual(session.attemptId, old.attemptId);
  assert.notEqual(session.evidencePath, old.evidencePath);
  await writeEmptyEvidence(session, evidence);
  assert.equal((await capture.stopManagedHttpCapture(session, deps)).source.complete, true);
  capture.cleanupManagedHttpCaptureNetwork(session, deps);
  assert.equal(fs.existsSync(session.confdir), false);
  assert.equal(calls.filter(args => args[0] === 'network' && args[1] === 'rm').length, 1);
});

test('an unexpected proxy address tears down only the proxy on a borrowed network', async (t) => {
  const { capture } = await modules();
  const fixture = captureFixture(t);
  const calls = [];
  await assert.rejects(capture.startManagedHttpCapture({
    runId: 'wrong-reserved-ip', bundleDir: fixture.bundleDir, phase: 'run',
    scriptsDirectory: path.join(appRoot, 'scripts'), networkName: 'existing-run',
    proxyIpv4: '172.30.0.9',
  }, { spawnSyncImpl: successfulDocker(calls, fixture) }), /reserved address/);
  assert.ok(calls.some(args => args[0] === 'rm'));
  assert.ok(!calls.some(args => args[0] === 'network' && args[1] === 'rm'));
  assert.equal(fs.existsSync(path.join(fixture.bundleDir, 'http-capture', 'conf')), false);
});

test('a successful docker stop cannot hide collector failure and cleanup removes the CA', async (t) => {
  const { capture } = await modules();
  const fixture = captureFixture(t);
  const calls = [];
  const execute = successfulDocker(calls, fixture);
  const session = await capture.startManagedHttpCapture({
    runId: 'bad-collector-exit', bundleDir: fixture.bundleDir, phase: 'run',
    scriptsDirectory: path.join(appRoot, 'scripts'),
  }, { spawnSyncImpl: execute });
  await assert.rejects(capture.stopManagedHttpCapture(session, {
    spawnSyncImpl(command, args) {
      if (args.includes('{{json .State}}')) {
        return { status: 0, stdout: '{"Running":false,"ExitCode":137}', stderr: '' };
      }
      return execute(command, args);
    },
  }), /exit.*137/);
  assert.ok(calls.some(args => args[0] === 'rm'));
  assert.equal(fs.existsSync(session.confdir), false);
});

test('exit inspection execution failures still remove the proxy and its private CA', async (t) => {
  const { capture } = await modules();
  const fixture = captureFixture(t);
  const calls = [];
  const execute = successfulDocker(calls, fixture);
  const session = await capture.startManagedHttpCapture({
    runId: 'inspect-exec-failure', bundleDir: fixture.bundleDir, phase: 'run',
    scriptsDirectory: path.join(appRoot, 'scripts'),
  }, { spawnSyncImpl: execute });
  await assert.rejects(capture.stopManagedHttpCapture(session, {
    spawnSyncImpl(command, args) {
      if (args.includes('{{json .State}}')) return { error: new Error('inspect spawn failed') };
      return execute(command, args);
    },
  }), error => {
    assert.match(error.message, /inspect spawn failed/);
    assert.equal(error.managedHttpResources.containerMayExist, false);
    return true;
  });
  assert.ok(calls.some(args => args[0] === 'rm'));
  assert.equal(fs.existsSync(session.confdir), false);
});

test('network removal failure retains the shared build CA and its ownership receipt', async (t) => {
  const { capture, evidence } = await modules();
  const fixture = captureFixture(t);
  const execute = successfulDocker([], fixture);
  const session = await capture.startManagedHttpCapture({ runId: 'network-cleanup-failure',
    bundleDir: fixture.bundleDir, dockerfile: fixture.dockerfile, pass: 'cold',
    scriptsDirectory: path.join(appRoot, 'scripts') }, { spawnSyncImpl: execute });
  await writeEmptyEvidence(session, evidence);
  await capture.stopManagedHttpCapture(session, { spawnSyncImpl: execute });
  assert.throws(() => capture.cleanupManagedHttpCaptureNetwork(session, {
    spawnSyncImpl(command, args) {
      if (args[0] === 'network' && args[1] === 'rm') return { status: 1, stderr: 'network still attached' };
      return execute(command, args);
    },
  }), /network still attached/);
  assert.equal(fs.existsSync(session.confdir), true);
  assert.equal(fs.existsSync(path.join(session.confdir, '.nosh-owner.json')), true);
  assert.equal(session.networkCreated, true);
});

test('a stopped collector whose removal is uncertain retains its CA until container cleanup succeeds', async t => {
  const { capture } = await modules();
  const fixture = captureFixture(t);
  const execute = successfulDocker([], fixture);
  const session = await capture.startManagedHttpCapture(runtimeInput(fixture, 'stop-removal-unknown'),
    { spawnSyncImpl: execute });
  await assert.rejects(capture.stopManagedHttpCapture(session, {
    spawnSyncImpl(command, args) {
      if (args[0] === 'rm') return { status: 1, stdout: '', stderr: 'connection reset by peer' };
      return execute(command, args);
    },
  }), error => {
    assert.equal(error.managedHttpResources.containerMayExist, true);
    assert.equal(error.managedHttpResources.caMayExist, true);
    return true;
  });
  assert.equal(session.stopped, true);
  assert.equal(fs.existsSync(session.confdir), true);
  await assert.rejects(capture.cleanupManagedHttpCaptureCa(session), /container cleanup must finish/);
  capture.cleanupManagedHttpCaptureContainer(session, { spawnSyncImpl: execute });
  await capture.cleanupManagedHttpCaptureCa(session);
  assert.equal(fs.existsSync(session.confdir), false);
});

test('a stopped capture retains retryable CA cleanup metadata until key removal succeeds', async (t) => {
  const { capture, evidence } = await modules();
  const fixture = captureFixture(t);
  const calls = [];
  const dependencies = { spawnSyncImpl: successfulDocker(calls, fixture) };
  const session = await capture.startManagedHttpCapture({
    runId: 'retry-ca-cleanup', bundleDir: fixture.bundleDir, phase: 'run',
    scriptsDirectory: path.join(appRoot, 'scripts'), networkName: 'existing-run',
  }, dependencies);
  await writeEmptyEvidence(session, evidence);
  let resources;
  await assert.rejects(capture.stopManagedHttpCapture(session, {
    ...dependencies,
    async removePrivateCaImpl(directory) {
      assert.equal(directory, session.confdir);
      throw new Error('simulated CA removal failure');
    },
  }), error => {
    assert.match(error.message, /simulated CA removal failure/);
    resources = error.managedHttpResources;
    assert.equal(resources.containerMayExist, false);
    assert.equal(resources.caMayExist, true);
    assert.equal(resources.caDirectory, session.confdir);
    return true;
  });
  assert.equal(session.stopped, true);
  assert.equal(session.caCleanupPending, true);
  assert.equal(fs.existsSync(session.caPath), true);
  assert.equal(fs.existsSync(session.evidencePath), true);
  const recovered = { stopped: true, confdir: resources.caDirectory, caOwner: resources.caOwner, caCleanupPending: true };
  await capture.cleanupManagedHttpCaptureCa(recovered);
  assert.equal(recovered.caCleanupPending, false);
  assert.equal(fs.existsSync(session.confdir), false);
  await capture.cleanupManagedHttpCaptureCa(recovered);
  assert.equal(recovered.caCleanupPending, false);
});

test('CA recovery refuses active captures and directories outside the capture conf path', async (t) => {
  const { capture } = await modules();
  const fixture = captureFixture(t);
  const unrelated = path.join(fixture.bundleDir, 'conf');
  fs.mkdirSync(unrelated, { mode: 0o700 });
  await assert.rejects(capture.cleanupManagedHttpCaptureCa({ stopped: true, confdir: unrelated }), /exact private conf/);
  await assert.rejects(capture.cleanupManagedHttpCaptureCa({
    stopped: false, confdir: path.join(fixture.bundleDir, 'http-capture', 'conf'),
  }), /stopped capture/);
  assert.equal(fs.existsSync(unrelated), true);
});

test('capture refuses a missing pinned image without creating a network or pulling', async (t) => {
  const { capture } = await modules();
  const fixture = captureFixture(t);
  const calls = [];
  await assert.rejects(capture.startManagedHttpCapture({
    runId: 'missing-image', phase: 'run', bundleDir: fixture.bundleDir,
    scriptsDirectory: path.join(appRoot, 'scripts'),
  }, { spawnSyncImpl(_command, args) {
    calls.push(args);
    return { status: 1, stdout: '', stderr: 'No such image' };
  } }), /not locally available/);
  assert.equal(calls.length, 1);
  assert.deepEqual(calls[0], ['image', 'inspect', capture.MANAGED_MITMPROXY_IMAGE]);
});

test('startup failure records the CA directory when private cleanup needs a retry', async (t) => {
  const { capture } = await modules();
  const fixture = captureFixture(t);
  const calls = [];
  const execute = successfulDocker(calls, fixture);
  let resources;
  await assert.rejects(capture.startManagedHttpCapture({
    runId: 'startup-ca-retry', phase: 'run', bundleDir: fixture.bundleDir,
    scriptsDirectory: path.join(appRoot, 'scripts'), networkName: 'existing-run',
  }, {
    spawnSyncImpl(command, args) {
      if (args.some(value => value.includes('.State.Running'))) {
        return { status: 0, stdout: 'false\n', stderr: '' };
      }
      return execute(command, args);
    },
    async removePrivateCaImpl() { throw new Error('simulated startup CA cleanup failure'); },
  }), error => {
    assert.ok(error instanceof AggregateError);
    resources = error.managedHttpResources;
    assert.equal(resources.containerMayExist, false);
    assert.equal(resources.caMayExist, true);
    assert.equal(resources.caDirectory, path.join(fixture.bundleDir, 'http-capture', 'conf'));
    return true;
  });
  assert.equal(fs.existsSync(path.join(resources.caDirectory, 'mitmproxy-ca-cert.pem')), true);
  const recovered = { stopped: true, confdir: resources.caDirectory, caOwner: resources.caOwner, caCleanupPending: true };
  await capture.cleanupManagedHttpCaptureCa(recovered);
  assert.equal(fs.existsSync(resources.caDirectory), false);
  assert.equal(recovered.caCleanupPending, false);
});

test('post-run viewer uses a private read-only archive and publishes only loopback', async (t) => {
  const { capture } = await modules();
  const fixture = captureFixture(t);
  const flowPath = path.join(fixture.bundleDir, 'flows.mitm');
  fs.writeFileSync(flowPath, '', { mode: 0o600 });
  const viewer = await capture.managedHttpViewerOptions({ flowPath, listenPort: 9081 }, {
    spawnSyncImpl: successfulDocker([], fixture),
  });
  assert.equal(viewer.url, 'http://127.0.0.1:9081');
  assert.ok(viewer.args.includes('127.0.0.1:9081:8081'));
  assert.ok(viewer.args.includes('--no-server'));
  assert.equal(viewer.args[viewer.args.indexOf('--rfile') + 1], '/capture/flows.mitm');
  assert.ok(viewer.args.includes('PYTHONUNBUFFERED=1'));
  assert.ok(viewer.args.includes('--pull=never'));
  assert.ok(viewer.args.some(arg => arg.includes('dst=/capture/flows.mitm,readonly')));
  fs.chmodSync(flowPath, 0o644);
  await assert.rejects(capture.managedHttpViewerOptions({ flowPath }), /private regular/);
});

test('upstream trust mounts only a separately supplied public CA while retaining TLS validation', async (t) => {
  const { capture } = await modules();
  const fixture = captureFixture(t);
  const upstreamCaPath = path.join(fixture.bundleDir, 'upstream.pem');
  fs.writeFileSync(upstreamCaPath, `-----BEGIN CERTIFICATE-----\n${'A'.repeat(320)}\n-----END CERTIFICATE-----\n`);
  const calls = [];
  await capture.startManagedHttpCapture({
    runId: 'upstream-trust', bundleDir: fixture.bundleDir, phase: 'run',
    scriptsDirectory: path.join(appRoot, 'scripts'), upstreamCaPath,
  }, { spawnSyncImpl: successfulDocker(calls, fixture) });
  const run = calls.find(args => args[0] === 'run');
  assert.ok(run.includes(`type=bind,src=${upstreamCaPath},dst=/upstream-ca.pem,readonly`));
  assert.ok(run.includes('--upstream-ca'));
  assert.ok(!run.some(value => value.includes('ssl_insecure=true')));
  fs.appendFileSync(upstreamCaPath, '-----BEGIN PRIVATE KEY-----\nprivate\n');
  await assert.rejects(capture.startManagedHttpCapture({
    runId: 'invalid-upstream-trust', bundleDir: fixture.bundleDir, phase: 'run',
    scriptsDirectory: path.join(appRoot, 'scripts'), upstreamCaPath,
  }), /only a public CA certificate/);
});

test('capture startup removes both the partial proxy and its bridge on readiness failure', async (t) => {
  const { capture } = await modules();
  const fixture = captureFixture(t);
  const calls = [];
  const execute = successfulDocker(calls, fixture);
  let failure;
  try {
    await capture.startManagedHttpCapture({
      runId: 'capture-run-failure',
      bundleDir: fixture.bundleDir,
      dockerfile: fixture.dockerfile,
      scriptsDirectory: path.join(appRoot, 'scripts'),
    }, {
      spawnSyncImpl(command, args) {
        assert.equal(command, 'docker');
        if (args[0] === 'inspect' && args.some((value) => value.includes('.State.Running'))) {
          return { status: 0, stdout: 'false\n', stderr: '' };
        }
        return execute(command, args);
      },
    });
  } catch (error) {
    failure = error;
  }
  assert.match(failure?.message || '', /managed HTTP capture container exited before readiness/);
  assert.equal(failure.managedHttpResources.containerMayExist, false);
  assert.equal(failure.managedHttpResources.networkMayExist, false);
  assert.ok(calls.some((args) => args[0] === 'rm' && args[1] === '--force'));
  assert.ok(calls.some((args) => args[0] === 'network' && args[1] === 'rm'));
});

test('capture stop preserves exact cleanup identities until forced containment succeeds', async (t) => {
  const { capture } = await modules();
  const fixture = captureFixture(t);
  const execute = successfulDocker([], fixture);
  const session = await capture.startManagedHttpCapture({
    runId: 'capture-stop-containment-failure',
    bundleDir: fixture.bundleDir,
    dockerfile: fixture.dockerfile,
    scriptsDirectory: path.join(appRoot, 'scripts'),
  }, {
    spawnSyncImpl: execute,
  });
  let failure;
  try {
    await capture.stopManagedHttpCapture(session, {
      spawnSyncImpl(command, args) {
        if (args[0] === 'stop' || (args[0] === 'rm' && args[1] === '--force')) {
          return { status: 1, stdout: '', stderr: 'simulated containment failure' };
        }
        return execute(command, args);
      },
    });
  } catch (error) {
    failure = error;
  }
  assert.ok(failure instanceof AggregateError);
  assert.equal(session.stopped, false);
  assert.equal(session.containerStarted, true);
  assert.deepEqual(failure.managedHttpResources, {
    attemptId: session.attemptId,
    containerId: session.containerId,
    containerName: session.containerName,
    containerCreationUnknown: false,
    containerMayExist: true,
    networkId: session.networkId,
    networkName: session.networkName,
    networkCreationUnknown: false,
    networkMayExist: true,
    caOwner: session.caOwner,
    caDirectory: session.confdir,
    caMayExist: true,
  });
});

function runtimeInput(fixture, runId) {
  return { runId, phase: 'dev', purpose: 'debug', bundleDir: fixture.bundleDir,
    scriptsDirectory: path.join(appRoot, 'scripts') };
}

test('a container name collision never removes the existing container', async t => {
  const { capture } = await modules();
  const fixture = captureFixture(t);
  const calls = [];
  const execute = successfulDocker(calls, fixture);
  let resources;
  await assert.rejects(capture.startManagedHttpCapture(runtimeInput(fixture, 'collision'), {
    spawnSyncImpl(command, args) {
      if (args[0] === 'run') return { status: 125, stderr: 'Conflict. Container name already in use.' };
      if (args[0] === 'container' && args[1] === 'inspect') {
        return { status: 0, stdout: JSON.stringify({ id: 'f'.repeat(64), labels: {} }) };
      }
      return execute(command, args);
    },
  }), error => {
    resources = error.managedHttpResources;
    return /Conflict/.test(error.message);
  });
  assert.equal(calls.some(args => args[0] === 'rm'), false);
  assert.ok(calls.some(args => args[0] === 'network' && args[1] === 'rm' && args[2] === 'd'.repeat(64)));
  assert.equal(resources.containerMayExist, false);
  assert.equal(resources.networkMayExist, false);
  assert.equal(resources.caMayExist, false);
});

test('a lost create response reconciles the exact owned container before cleanup', async t => {
  const { capture } = await modules();
  const fixture = captureFixture(t);
  const calls = [];
  const execute = successfulDocker(calls, fixture);
  await assert.rejects(capture.startManagedHttpCapture(runtimeInput(fixture, 'lost-response'), {
    spawnSyncImpl(command, args, options) {
      assert.ok(options.timeout > 0 && options.timeout <= 20000);
      if (args[0] === 'run') {
        execute(command, args);
        return { error: Object.assign(new Error('Docker timed out after creation'), { code: 'ETIMEDOUT' }) };
      }
      return execute(command, args);
    },
  }), error => {
    assert.equal(error.managedHttpResources.containerId, 'c'.repeat(64));
    assert.equal(error.managedHttpResources.containerMayExist, false);
    assert.equal(error.managedHttpResources.networkMayExist, false);
    return /timed out/.test(error.message);
  });
  assert.ok(calls.some(args => args[0] === 'rm' && args.at(-1) === 'c'.repeat(64)));
  assert.equal(calls.some(args => args[0] === 'rm' && args.at(-1).startsWith('nosh-http-proxy-')), false);
});

test('an unknown creation outcome preserves CA, network and retry ownership metadata', async t => {
  const { capture } = await modules();
  const fixture = captureFixture(t);
  const calls = [];
  const execute = successfulDocker(calls, fixture);
  let resources;
  await assert.rejects(capture.startManagedHttpCapture(runtimeInput(fixture, 'unknown-create'), {
    spawnSyncImpl(command, args) {
      if (args[0] === 'run') {
        execute(command, args);
        return { error: Object.assign(new Error('Docker connection lost'), { code: 'ETIMEDOUT' }) };
      }
      if (args[0] === 'container' && args[1] === 'inspect') {
        return { status: 1, stderr: 'Docker daemon unavailable' };
      }
      return execute(command, args);
    },
  }), error => {
    resources = JSON.parse(JSON.stringify(error.managedHttpResources));
    return /connection lost/.test(error.message);
  });
  assert.equal(resources.containerMayExist, true);
  assert.equal(resources.containerCreationUnknown, true);
  assert.equal(resources.networkMayExist, true);
  assert.equal(resources.caMayExist, true);
  assert.equal(calls.some(args => args[0] === 'rm' || (args[0] === 'network' && args[1] === 'rm')), false);
  assert.ok(fs.existsSync(resources.caDirectory));
  const recovered = { ...resources, ownsNetwork: true, networkCreated: true,
    confdir: resources.caDirectory, caCleanupPending: true, preserveCa: true };
  capture.cleanupManagedHttpCaptureContainer(recovered, { spawnSyncImpl: execute });
  capture.cleanupManagedHttpCaptureNetwork(recovered, { spawnSyncImpl: execute });
  assert.equal(recovered.containerMayExist, false);
  assert.equal(recovered.networkCreated, false);
  assert.equal(fs.existsSync(resources.caDirectory), false);
});

test('a lost network create response reconciles its attempt label before cleanup', async t => {
  const { capture } = await modules();
  const fixture = captureFixture(t);
  const calls = [];
  const execute = successfulDocker(calls, fixture);
  await assert.rejects(capture.startManagedHttpCapture(runtimeInput(fixture, 'lost-network-response'), {
    spawnSyncImpl(command, args) {
      const result = execute(command, args);
      if (args[0] === 'network' && args[1] === 'create') {
        return { error: Object.assign(new Error('network response lost'), { code: 'ETIMEDOUT' }) };
      }
      return result;
    },
  }), error => {
    assert.equal(error.managedHttpResources.networkId, 'd'.repeat(64));
    assert.equal(error.managedHttpResources.networkMayExist, false);
    return /response lost/.test(error.message);
  });
  assert.equal(calls.some(args => args[0] === 'run'), false);
  assert.ok(calls.some(args => args[0] === 'network' && args[1] === 'rm' && args[2] === 'd'.repeat(64)));
});

test('startup evidence is bounded, redacted and collected before owned removal', async t => {
  const { capture } = await modules();
  const fixture = captureFixture(t);
  const calls = [];
  const execute = successfulDocker(calls, fixture);
  let logOptions;
  await assert.rejects(capture.startManagedHttpCapture(runtimeInput(fixture, 'diagnostic-exit'), {
    spawnSyncImpl(command, args, options) {
      if (args.includes('{{json .State.Running}}')) return { status: 0, stdout: 'false' };
      if (args.includes('{{json .State}}')) return { status: 0, stdout: '{"Status":"exited","ExitCode":23,"OOMKilled":false}' };
      if (args[0] === 'logs') {
        calls.push(args);
        logOptions = options;
        return { status: 0, stdout: 'broker failed TOKEN=synthetic-private\nAuthorization: Bearer synthetic-token\n' };
      }
      return execute(command, args);
    },
  }), error => {
    assert.match(error.message, /exit=23/);
    assert.match(error.message, /broker failed/);
    assert.doesNotMatch(error.message, /synthetic-private|synthetic-token/);
    return true;
  });
  assert.ok(logOptions.timeout <= 3000);
  assert.equal(logOptions.maxBuffer, 16384);
  assert.ok(calls.findIndex(args => args[0] === 'logs') < calls.findIndex(args => args[0] === 'rm'));
});

test('startup preserves a pre-existing CA directory without ownership', async t => {
  const { capture } = await modules();
  const fixture = captureFixture(t);
  const confdir = path.join(fixture.bundleDir, 'http-capture/conf');
  fs.mkdirSync(confdir, { recursive: true, mode: 0o700 });
  fs.writeFileSync(path.join(confdir, 'keep'), 'existing private state');
  const calls = [];
  await assert.rejects(capture.startManagedHttpCapture(runtimeInput(fixture, 'foreign-ca'), {
    spawnSyncImpl: successfulDocker(calls, fixture),
  }), /EEXIST/);
  assert.equal(fs.readFileSync(path.join(confdir, 'keep'), 'utf8'), 'existing private state');
  assert.equal(calls.some(args => args[0] === 'run' || (args[0] === 'network' && args[1] === 'create')), false);
});

test('CA cleanup refuses a replaced directory even with its old ownership receipt', async t => {
  const { capture } = await modules();
  const fixture = captureFixture(t);
  const dependencies = { spawnSyncImpl: successfulDocker([], fixture) };
  const session = await capture.startManagedHttpCapture(runtimeInput(fixture, 'changed-ca'), {
    ...dependencies,
  });
  capture.cleanupManagedHttpCaptureContainer(session, dependencies);
  fs.renameSync(session.confdir, session.confdir + '-saved');
  fs.mkdirSync(session.confdir, { mode: 0o700 });
  fs.writeFileSync(path.join(session.confdir, 'keep'), 'replacement');
  await assert.rejects(capture.cleanupManagedHttpCaptureCa(session), /ownership/);
  assert.equal(fs.readFileSync(path.join(session.confdir, 'keep'), 'utf8'), 'replacement');
  assert.ok(fs.existsSync(session.confdir + '-saved'));
});

test('CA cleanup refuses a missing ownership receipt in an existing directory', async t => {
  const { capture } = await modules();
  const fixture = captureFixture(t);
  const dependencies = { spawnSyncImpl: successfulDocker([], fixture) };
  const session = await capture.startManagedHttpCapture(runtimeInput(fixture, 'missing-ca-receipt'), {
    ...dependencies,
  });
  capture.cleanupManagedHttpCaptureContainer(session, dependencies);
  fs.unlinkSync(path.join(session.confdir, '.nosh-owner.json'));
  await assert.rejects(capture.cleanupManagedHttpCaptureCa(session), { code: 'ENOENT' });
  assert.ok(fs.existsSync(session.caPath));
});

test('startup uses one deadline across Docker and readiness operations', async t => {
  const { capture } = await modules();
  const fixture = captureFixture(t);
  const execute = successfulDocker([], fixture);
  const clock = Date.now;
  let now = clock();
  t.mock.method(Date, 'now', () => now);
  const timeouts = [];
  await assert.rejects(capture.startManagedHttpCapture(runtimeInput(fixture, 'startup-deadline'), {
    spawnSyncImpl(command, args, options) {
      timeouts.push(options.timeout);
      const result = execute(command, args);
      if (args[0] === 'network' && args[1] === 'create') now += 25000;
      if (args[0] === 'run') {
        assert.ok(options.timeout <= 5000);
        now += 6000;
      }
      return result;
    },
  }), /did not become ready|deadline/);
  assert.ok(timeouts.every(timeout => timeout > 0 && timeout <= 20000));
});

test('a nonzero Docker transport result is not proof that creation was rejected', async t => {
  const { capture } = await modules();
  const fixture = captureFixture(t);
  const calls = [];
  const execute = successfulDocker(calls, fixture);
  await assert.rejects(capture.startManagedHttpCapture(runtimeInput(fixture, 'daemon-eof'), {
    spawnSyncImpl(command, args) {
      if (args[0] === 'run') return { status: 1, stderr: 'Docker daemon connection closed: EOF' };
      if (args[0] === 'container' && args[1] === 'inspect') return { status: 1, stderr: 'No such container' };
      return execute(command, args);
    },
  }), error => {
    assert.equal(error.managedHttpResources.containerCreationUnknown, true);
    assert.equal(error.managedHttpResources.containerMayExist, true);
    assert.equal(error.managedHttpResources.caMayExist, true);
    return /EOF/.test(error.message);
  });
  assert.equal(calls.some(args => args[0] === 'rm' || (args[0] === 'network' && args[1] === 'rm')), false);
});

test('stop refuses changed ownership and retains recovery metadata without deleting by name', async t => {
  const { capture } = await modules();
  const fixture = captureFixture(t);
  const calls = [];
  const execute = successfulDocker(calls, fixture);
  const session = await capture.startManagedHttpCapture(runtimeInput(fixture, 'changed-owner'), { spawnSyncImpl: execute });
  await assert.rejects(capture.stopManagedHttpCapture(session, {
    spawnSyncImpl(command, args) {
      if (args[0] === 'container' && args[1] === 'inspect') {
        return { status: 0, stdout: JSON.stringify({ id: session.containerId, labels: {} }) };
      }
      return execute(command, args);
    },
  }), error => {
    assert.equal(error.managedHttpResources.containerId, session.containerId);
    assert.equal(error.managedHttpResources.containerMayExist, true);
    return /ownership/.test(error.message);
  });
  assert.equal(calls.some(args => args[0] === 'stop' || args[0] === 'rm'), false);
  assert.ok(fs.existsSync(session.caPath));
});
