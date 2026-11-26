#!/usr/bin/env node
// Container-only acceptance test. The repository and scratch directory must be
// bind-mounted at the SAME absolute paths visible to the Docker daemon.
// Requires a user-provided local Nosh image (Node 24+), curl in that image or
// NOSH_CAPTURE_SMOKE_CURL_IMAGE, the pinned
// mitmproxy image, Docker access, and openssl already present in this container.
// NOSH_CAPTURE_SMOKE_IMAGE=nosh:local node scripts/smoke/http-capture.mjs
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  MANAGED_MITMPROXY_IMAGE,
  startManagedHttpCapture,
  recoverManagedHttpCapture,
  stopManagedHttpCapture,
  cleanupManagedHttpCaptureNetwork,
  managedHttpViewerOptions,
} from '../../lib/guardd/http-capture-manager.js';
import * as burp from '../../lib/guardd/burp-capture-manager.js';

const repository = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
if (!fs.existsSync('/.dockerenv') && process.env.DOCKER_CONTAINER !== '1') {
  throw new Error('Run this acceptance test inside the project container.');
}
const image = process.env.NOSH_CAPTURE_SMOKE_IMAGE;
if (!image) throw new Error('Provide NOSH_CAPTURE_SMOKE_IMAGE naming a local Node 24+ Nosh image. No image will be acquired.');
const curlImage = process.env.NOSH_CAPTURE_SMOKE_CURL_IMAGE || image;

function execute(command, args, options = {}) {
  const result = spawnSync(command, args, {
    encoding: 'utf8', maxBuffer: 4 * 1024 * 1024, timeout: 30_000,
    ...options,
  });
  if (result.error?.code === 'ENOENT') {
    throw new Error(`Missing ${command}; provide it to run the HTTPS capture acceptance test.`);
  }
  if (result.error) throw result.error;
  if (result.status !== 0 && !options.allowFailure) {
    throw new Error(`${command} failed (${result.status}): ${result.stderr || result.stdout}`);
  }
  return result;
}
const docker = (args, options) => execute('docker', args, options);
for (const selected of new Set([image, curlImage, MANAGED_MITMPROXY_IMAGE])) {
  const local = docker(['image', 'inspect', selected], { allowFailure: true });
  if (local.status !== 0) throw new Error(`Missing local image ${selected}; provide it before running this test. No image will be acquired.`);
}
execute('openssl', ['version']);
for (const [command, selectedImage] of [['node', image], ['curl', curlImage]]) {
  const available = docker(['run', '--rm', '--pull=never', '--network', 'none',
    '--entrypoint', command, selectedImage, '--version'], { allowFailure: true });
  if (available.status !== 0) {
    throw new Error(`Missing ${command} in ${selectedImage}; provide that tool in the local test image before running this test.`);
  }
}
const user = `${process.getuid()}:${process.getgid()}`;
const scratchParent = path.resolve(process.env.NOSH_CAPTURE_SMOKE_DIRECTORY || path.join(repository, '.nosh'));
fs.mkdirSync(scratchParent, { recursive: true, mode: 0o700 });
const scratch = fs.mkdtempSync(path.join(scratchParent, 'http-smoke-'));
fs.chmodSync(scratch, 0o700);
const fixture = path.join(scratch, 'fixture');
fs.mkdirSync(fixture, { mode: 0o700 });
const rootCa = path.join(fixture, 'origin-ca.pem');
const originKey = path.join(fixture, 'origin.key');
const originCert = path.join(fixture, 'origin.crt');
const serial = `${process.pid}-${Date.now()}`;
const containers = [];
let session;
let scanner;
let burpSession, burpOptions, burpOrigin;

const server = `
const fs = require('node:fs');
const https = require('node:https');
const crypto = require('node:crypto');
const server = https.createServer({key:fs.readFileSync('/fixture/origin.key'),cert:fs.readFileSync('/fixture/origin.crt')}, (req,res) => {
  if (req.url === '/sse') {
    res.writeHead(200, {'content-type':'text/event-stream'});
    res.write('data: one\\n\\n');
    setTimeout(() => res.write('data: two\\n\\n'), 700);
    setTimeout(() => res.end(), 1000);
  } else { res.writeHead(200, {'content-type':'text/plain'}); res.end('captured https'); }
});
server.on('upgrade', (req,socket) => {
  const accept = crypto.createHash('sha1').update(req.headers['sec-websocket-key']+'258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64');
  socket.write('HTTP/1.1 101 Switching Protocols\\r\\nUpgrade: websocket\\r\\nConnection: Upgrade\\r\\nSec-WebSocket-Accept: '+accept+'\\r\\n\\r\\n');
  let buffered = Buffer.alloc(0);
  socket.on('data', chunk => {
    buffered = Buffer.concat([buffered, chunk]);
    while (buffered.length >= 6) {
      const length = buffered[1] & 127;
      if (length > 125) { socket.destroy(); return; }
      if (buffered.length < length + 6) return;
      const opcode = buffered[0] & 15;
      const payload = Buffer.from(buffered.subarray(6, 6+length));
      for (let i=0;i<length;i++) payload[i] ^= buffered[2+(i%4)];
      buffered = buffered.subarray(6+length);
      if (opcode === 8) { socket.end(Buffer.from([0x88,0])); return; }
      socket.write(Buffer.concat([Buffer.from([0x81,payload.length]),payload]));
    }
  });
});
server.listen(8443,'0.0.0.0');
`;

function client(entrypoint, args, { trusted = true, env = [], inspector = session } = {}) {
  const name = `nosh-http-smoke-client-${serial}-${containers.length}`;
  containers.push(name);
  return docker([
    'run', '--rm', '--pull=never', '--name', name, '--network', inspector.networkName,
    '--user', user, '--env', 'NO_PROXY=', '--env', 'no_proxy=',
    ...(trusted ? ['--mount', `type=bind,src=${inspector.caPath},dst=/ca.pem,readonly`] : []),
    ...env.flatMap(value => ['--env', value]), '--entrypoint', entrypoint,
    entrypoint === 'curl' ? curlImage : image, ...args,
  ], { allowFailure: true });
}

try {
  // Fixture keys are generated locally inside this test container. Only the
  // public origin CA is passed to the validating managed proxy.
  execute('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
    '-subj', '/CN=Nosh capture smoke CA', '-keyout', path.join(fixture, 'origin-ca.key'), '-out', rootCa]);
  execute('openssl', ['req', '-new', '-newkey', 'rsa:2048', '-nodes',
    '-subj', '/CN=capture-fixture', '-keyout', originKey, '-out', path.join(fixture, 'origin.csr')]);
  const extensions = path.join(fixture, 'extensions.cnf');
  fs.writeFileSync(extensions, 'subjectAltName=DNS:capture-fixture\nextendedKeyUsage=serverAuth\n');
  execute('openssl', ['x509', '-req', '-in', path.join(fixture, 'origin.csr'),
    '-CA', rootCa, '-CAkey', path.join(fixture, 'origin-ca.key'), '-set_serial', '1',
    '-days', '1', '-extfile', extensions, '-out', originCert]);
  fs.writeFileSync(path.join(fixture, 'server.cjs'), server, { mode: 0o600 });
  session = await startManagedHttpCapture({
    runId: `http-smoke-${serial}`, bundleDir: scratch,
    scriptsDirectory: path.join(repository, 'scripts'), phase: 'dev', purpose: 'debug',
    upstreamCaPath: rootCa,
  });
  const originName = `nosh-http-smoke-origin-${serial}`;
  containers.push(originName);
  docker(['run', '--detach', '--pull=never', '--name', originName,
    '--user', user,
    '--network', session.networkName, '--network-alias', 'capture-fixture',
    '--mount', `type=bind,src=${fixture},dst=/fixture,readonly`,
    '--entrypoint', 'node', image, '/fixture/server.cjs']);
  let ready = false;
  for (let attempt = 0; attempt < 50; attempt += 1) {
    const result = docker(['exec', originName, 'node', '-e',
      "const s=require('net').connect(8443,'127.0.0.1');s.on('connect',()=>{s.end();process.exit(0)});s.on('error',()=>process.exit(1));"], { allowFailure: true });
    if (result.status === 0) { ready = true; break; }
    await new Promise(resolve => setTimeout(resolve, 100));
  }
  assert.ok(ready, 'fixture HTTPS server must become ready');
  const proxy = `http://${session.proxyIpv4}:${session.proxyPort}`;
  const curl = client('curl', ['--fail', '--silent', '--show-error', '--max-time', '15',
    '--proxy', proxy, '--cacert', '/ca.pem', 'https://capture-fixture:8443/hello']);
  assert.equal(curl.status, 0, `curl is required in the provided image: ${curl.stderr}`);
  assert.equal(curl.stdout, 'captured https');
  const node = client('node', ['--input-type=module', '-e', `
    import assert from 'node:assert/strict';
    assert.ok(Number(process.versions.node.split('.')[0]) >= 24, 'Node 24+ is required');
    assert.equal(await (await fetch('https://capture-fixture:8443/hello')).text(),'captured https');
    const response=await fetch('https://capture-fixture:8443/sse');
    const reader=response.body.getReader();
    const first=await reader.read(); const firstAt=Date.now();
    assert.match(new TextDecoder().decode(first.value),/data: one/);
    assert.doesNotMatch(new TextDecoder().decode(first.value),/data: two/);
    let rest=''; for(;;){const part=await reader.read();if(part.done)break;rest+=new TextDecoder().decode(part.value);}
    assert.match(rest,/data: two/); assert.ok(Date.now()-firstAt >= 500,'SSE must arrive before completion');
  `], { env: [`HTTP_PROXY=${proxy}`, `HTTPS_PROXY=${proxy}`, 'NODE_USE_ENV_PROXY=1', 'NODE_EXTRA_CA_CERTS=/ca.pem'] });
  assert.equal(node.status, 0, node.stderr);
  const websocket = client('node', ['--input-type=module', '-e', `
    import http from 'node:http'; import tls from 'node:tls'; import fs from 'node:fs'; import assert from 'node:assert/strict';
    const timer=setTimeout(()=>{throw new Error('WebSocket timeout')},10000);
    const request=http.request({host:${JSON.stringify(session.proxyIpv4)},port:${session.proxyPort},method:'CONNECT',path:'capture-fixture:8443'});
    request.on('error',error=>{throw error});
    request.on('connect',(response,socket)=>{
      assert.equal(response.statusCode,200);
      const secure=tls.connect({socket,servername:'capture-fixture',ca:fs.readFileSync('/ca.pem')});
      secure.on('error',error=>{throw error});
      secure.on('secureConnect',()=>secure.write('GET /ws HTTP/1.1\\r\\nHost: capture-fixture:8443\\r\\nUpgrade: websocket\\r\\nConnection: Upgrade\\r\\nSec-WebSocket-Version: 13\\r\\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\\r\\n\\r\\n'));
      let buffer=Buffer.alloc(0), upgraded=false, completed=false;
      secure.on('data',chunk=>{
        if(completed)return;
        buffer=Buffer.concat([buffer,chunk]);
        if(!upgraded){const end=buffer.indexOf('\\r\\n\\r\\n');if(end<0)return;assert.match(buffer.subarray(0,end).toString(),/101 Switching/);buffer=buffer.subarray(end+4);upgraded=true;secure.write(Buffer.concat([Buffer.from([0x81,0x84,0,0,0,0]),Buffer.from('ping')]));}
        if(buffer.length>=6){assert.equal(buffer.subarray(2,6).toString(),'ping');completed=true;clearTimeout(timer);secure.end(Buffer.from([0x88,0x80,0,0,0,0]));}
      });
    }); request.end();
  `]);
  assert.equal(websocket.status, 0, websocket.stderr);
  const untrusted = client('curl', ['--silent', '--show-error', '--max-time', '10',
    '--proxy', proxy, 'https://capture-fixture:8443/untrusted'], { trusted: false });
  assert.equal(untrusted.status, 60, 'clients without the run CA must reject interception');
  console.log('HTTPS, curl, Node fetch, SSE, WebSocket and untrusted-CA rejection passed.');
  const result = await stopManagedHttpCapture(session);
  assert.equal(fs.existsSync(session.confdir), false, 'per-run interception private key must be removed');
  assert.ok(fs.existsSync(session.evidencePath), 'normalized records must remain inspectable');
  assert.ok(result.debugArtifacts.stats.flows >= 4);
  const reopened = docker(['run', '--rm', '--pull=never', '--network', 'none',
    '--user', user,
    '--mount', `type=bind,src=${session.flowPath},dst=/flows.mitm,readonly`,
    '--entrypoint', 'python3', MANAGED_MITMPROXY_IMAGE, '-c',
    'import json;from mitmproxy.io import FlowReader;f=list(FlowReader(open("/flows.mitm","rb")).stream());print(json.dumps([{ "path":x.request.path,"body":(x.response.raw_content or b"").decode("utf-8","replace") if x.response else None,"ws":len(x.websocket.messages) if x.websocket else 0} for x in f]))']);
  const flows = JSON.parse(reopened.stdout);
  assert.ok(flows.some(flow => flow.path === '/hello' && flow.body === 'captured https'));
  assert.ok(flows.some(flow => flow.path === '/sse' && flow.body.includes('data: two')));
  assert.ok(flows.some(flow => flow.path === '/ws' && flow.ws >= 2));
  console.log('Private-key cleanup and native flow reopen passed.');
  const viewer = await managedHttpViewerOptions({ flowPath: session.flowPath,
    listenPort: Number(process.env.NOSH_CAPTURE_SMOKE_VIEWER_PORT || 18081) });
  const viewerName = `nosh-http-smoke-viewer-${serial}`;
  containers.push(viewerName);
  // Retain an exited test viewer until finally so startup diagnostics survive.
  docker(['run', '--detach', '--name', viewerName, ...viewer.args.slice(1).filter(arg => arg !== '--rm')]);
  const published = JSON.parse(docker(['inspect', '--format', '{{json .NetworkSettings.Ports}}', viewerName]).stdout);
  assert.deepEqual(published['8081/tcp'], [{ HostIp: '127.0.0.1', HostPort: new URL(viewer.url).port }]);
  let viewerToken;
  let viewerLogs = '';
  let viewerState;
  for (let attempt = 0; attempt < 100; attempt += 1) {
    const logs = docker(['logs', '--tail', '30', viewerName], { allowFailure: true });
    viewerLogs = `${logs.stdout}\n${logs.stderr}`.slice(-16384);
    viewerToken = viewerLogs.match(/\?token=([a-f0-9]{32})/)?.[1];
    if (viewerToken) break;
    const state = docker(['inspect', '--format', '{{json .State}}', viewerName]);
    viewerState = JSON.parse(state.stdout);
    if (viewerState.Running !== true) break;
    await new Promise(resolve => setTimeout(resolve, 100));
  }
  assert.ok(viewerToken, `mitmweb must become ready and print its private authentication URL (status=${viewerState?.Status}, exit=${viewerState?.ExitCode}, OOM=${viewerState?.OOMKilled}): ${viewerLogs.replace(/token=[^\s]+/g, 'token=[redacted]')}`);
  // Read from inside the viewer so the test driver needs no host networking.
  // The real publish configuration above must expose only host loopback.
  const viewed = docker(['exec', viewerName, 'python3', '-c', `
import json, urllib.request, urllib.error
url = 'http://127.0.0.1:8081/flows'
try:
    urllib.request.urlopen(url, timeout=5)
    raise AssertionError('viewer API accepted an unauthenticated request')
except urllib.error.HTTPError as error:
    assert error.code in (401, 403), error.code
request = urllib.request.Request(url, headers={'Authorization': 'Bearer ' + ${JSON.stringify(viewerToken)}})
with urllib.request.urlopen(request, timeout=5) as response:
    flows = json.load(response)
assert any(flow.get('request', {}).get('path') == '/hello' for flow in flows)
assert any(flow.get('request', {}).get('path') == '/sse' for flow in flows)
assert any(flow.get('request', {}).get('path') == '/ws' for flow in flows)
print('Authenticated loopback viewer reopened all captured protocols.')
`]);
  assert.match(viewed.stdout, /Authenticated loopback viewer/);
  scanner = await startManagedHttpCapture({
    runId: `scan-smoke-${serial}`, purpose: 'inspection', phase: 'run',
    bundleDir: path.join(scratch, 'scan'), scriptsDirectory: path.join(repository, 'scripts'),
    networkName: session.networkName, upstreamCaPath: rootCa,
    scanRules: [{ id: 'match', keyword: 'captured' }],
  });
  const address = scanner.proxyIpv4;
  const ca = scanner.caDigest;
  const scanClient = `nosh-http-smoke-persistent-${serial}`;
  containers.push(scanClient);
  docker(['run', '--detach', '--pull=never', '--name', scanClient, '--network', scanner.networkName,
    '--user', user, '--env', `HTTPS_PROXY=http://${address}:${scanner.proxyPort}`,
    '--env', 'NODE_USE_ENV_PROXY=1', '--env', 'NODE_EXTRA_CA_CERTS=/ca.pem',
    '--mount', `type=bind,src=${scanner.caPath},dst=/ca.pem,readonly`,
    '--entrypoint', 'node', image, '-e', 'setInterval(()=>{},60000)']);
  const existingWorkloadRequest = () => docker(['exec', scanClient, 'node', '--input-type=module', '-e',
    `const response=await fetch('https://capture-fixture:8443/scan',{
      signal:AbortSignal.timeout(4000), method:'POST', headers:{'Content-Type':'text/plain'},
      body:'never-persist-this-payload-captured'}); console.log(await response.text())`]).stdout.trim();
  assert.equal(existingWorkloadRequest(), 'captured https');
  const mac = scanner.proxyMac;
  docker(['kill', scanner.containerId]);
  scanner = await recoverManagedHttpCapture(scanner);
  assert.equal(scanner.proxyIpv4, address);
  assert.equal(scanner.caDigest, ca);
  assert.equal(scanner.proxyMac, mac);
  assert.equal(existingWorkloadRequest(), 'captured https');
  const scanResult = await stopManagedHttpCapture(scanner);
  for (const kind of ['http-request', 'http-response']) {
    const { bodyInspection } = scanResult.records.find(record => record.recordKind === kind);
    assert.equal(bodyInspection.complete, true);
    assert.equal(bodyInspection.scan.status, 'complete');
    assert.deepEqual(bodyInspection.scan.matches, [{ id: 'match', count: 1 }]);
  }
  assert.equal(scanner.flowPath, null);
  assert.deepEqual(fs.readdirSync(scanner.casRoot), []);
  assert.doesNotMatch(fs.readFileSync(scanner.evidencePath, 'utf8'), /never-persist-this-payload|captured https/);
  console.log('Runtime scan matched both directions without retaining bodies and recovered its endpoint and CA.');
  if (process.env.NOSH_CAPTURE_SMOKE_BURP === '1') {
    const uid = Number(process.env.NOSH_CAPTURE_SMOKE_BURP_UID);
    const gid = Number(process.env.NOSH_CAPTURE_SMOKE_BURP_GID);
    assert.ok(process.getuid() === 0 && Number.isSafeInteger(uid) && uid > 0
      && Number.isSafeInteger(gid) && gid > 0, 'Burp smoke requires Guard privileges and a dedicated nonroot test UID/GID');
    burpOptions = { root: path.join(scratch, 'burp-state'), bundleDir: path.join(scratch, 'burp-evidence'),
      ownerUid: uid, ownerGid: gid, workspace: scratch, runId: `burp-test-${serial}`,
      phase: 'dev', purpose: 'inspection', scriptsDirectory: path.join(repository, 'scripts'),
      upstreamCaPath: rootCa, scanRules: [{ id: 'match', keyword: 'captured' }],
      onAttempt: partial => { burpSession = partial; } };
    const urlFile = path.join(scratch, 'desktop-url');
    // First-use license/setup can require the operator. Keep the rotating URL out of logs.
    let opened = false;
    const desktop = setInterval(async () => {
      if (opened || !burpSession?.captureId) return;
      try {
        const current = await burp.readManagedBurpCapture(burpSession.captureId, burpOptions);
        if (!current.uiBridgeProcess) return;
        opened = true;
        const { url } = await burp.openManagedBurpCapture(current.captureId, burpOptions);
        fs.writeFileSync(urlFile, url + '\n', { mode: 0o600, flag: 'wx' });
        console.log(`If Burp needs setup, open the loopback URL stored in ${urlFile}`);
      } catch { /* setup can still be preparing */ }
    }, 1000);
    try {
      burpSession = await burp.startManagedBurpCapture(burpOptions);
    } finally { clearInterval(desktop); }
    burpOrigin = { name: originName, network: burpSession.recorder.networkId };
    docker(['network', 'connect', '--alias', 'capture-fixture', burpOrigin.network, originName]);
    const burpProxy = `http://${burpSession.proxyIpv4}:${burpSession.proxyPort}`;
    const request = () => {
      const result = client('curl', ['--silent', '--show-error', '--fail', '--proxy', burpProxy,
        '--cacert', '/ca.pem', 'https://capture-fixture:8443/burp'], { inspector: burpSession });
      assert.equal(result.status, 0, result.stderr);
      assert.equal(result.stdout, 'captured https');
    };
    request();
    docker(['kill', burpSession.recorder.containerId]);
    const desktopAddress = burpSession.proxyIpv4;
    burpSession = await burp.recoverManagedBurpCapture(burpSession);
    assert.equal(burpSession.proxyIpv4, desktopAddress);
    request();
    docker(['network', 'disconnect', burpOrigin.network, originName]);
    burpOrigin = null;
    await burp.finishManagedBurpProfile(burpSession.captureId, burpOptions);
    burpSession = await burp.stopManagedBurpCapture(burpSession.captureId, burpOptions);
    const bodyRecords = fs.readFileSync(burpSession.recorder.evidencePath, 'utf8').trim().split('\n').map(JSON.parse);
    assert.ok(bodyRecords.some(r => r.bodyInspection?.scan.matches.some(m => m.id === 'match' && m.count === 1)));
    assert.equal(burpSession.flowPath, null);
    assert.equal(fs.existsSync(burpSession.burpRoot), false);
    assert.equal(burpSession.stopped, true);
    console.log('Ordinary Burp TLS forwarding, recorder recovery, scan-only evidence and desktop cleanup passed.');
  }
  console.log('HTTPS, curl, Node fetch, SSE, WebSocket, native flow reopen, authenticated loopback viewer, CA rejection and key cleanup passed.');
} finally {
  if (burpOrigin) docker(['network', 'disconnect', burpOrigin.network, burpOrigin.name], { allowFailure: true });
  if (burpSession && !burpSession.stopped) {
    await burp.finishManagedBurpProfile(burpSession.captureId, burpOptions);
    await burp.stopManagedBurpCapture(burpSession.captureId, burpOptions);
  }
  if (scanner && !scanner.stopped) {
    try { await stopManagedHttpCapture(scanner); } catch (error) { console.error(error.message); }
  }
  if (session && !session.stopped) {
    try { await stopManagedHttpCapture(session); } catch (error) { console.error(error.message); }
  }
  for (const container of containers.reverse()) {
    docker(['rm', '--force', container], { allowFailure: true });
  }
  if (session) cleanupManagedHttpCaptureNetwork(session);
  fs.rmSync(scratch, { recursive: true, force: true });
}
