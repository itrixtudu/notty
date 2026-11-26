#!/usr/bin/env node
// Host-side loopback relay: the desktop remains on an internal Docker bridge.
import net from 'node:net';
import { spawnSync } from 'node:child_process';
import { readManagedBurpCapture } from '../lib/guardd/burp-capture-manager.js';

const [captureId, root] = process.argv.slice(2);
const input = { root, allOwners: process.getuid() === 0 };
const sockets = new Set();
let target;
let server;
function close() {
  for (const socket of sockets) socket.destroy();
  server?.close();
  process.exit(0);
}
async function verify() {
  const session = await readManagedBurpCapture(captureId, input);
  if (session.stopped || ['stopping', 'complete', 'partial'].includes(session.state)) throw new Error('capture closed');
  const result = spawnSync('docker', ['inspect', session.containerId], { encoding: 'utf8', timeout: 10000, maxBuffer: 1024 * 1024 });
  if (result.error || result.status !== 0) throw new Error('desktop unavailable');
  const [container] = JSON.parse(result.stdout);
  const network = container?.NetworkSettings?.Networks?.[session.networkName];
  if (container?.Id !== session.containerId || container.Image !== session.imageId || !container.State?.Running
      || container.Config?.Labels?.['io.notty.burp.capture'] !== captureId
      || container.Config?.Labels?.['io.notty.burp.attempt'] !== session.attemptId
      || network?.NetworkID !== session.networkId || net.isIP(network.IPAddress) !== 4) throw new Error('desktop identity changed');
  target = network.IPAddress;
  return session;
}
try {
  const session = await verify();
  server = net.createServer(client => {
    // Raw bytes retain the exact Host, Origin and authenticated WebSocket data.
    const upstream = net.connect({ host: target, port: 6080 });
    sockets.add(client); sockets.add(upstream);
    client.on('error', () => upstream.destroy()); upstream.on('error', () => client.destroy());
    client.on('close', () => { sockets.delete(client); upstream.destroy(); });
    upstream.on('close', () => { sockets.delete(upstream); client.destroy(); });
    client.pipe(upstream); upstream.pipe(client);
  });
  server.maxConnections = 32;
  await new Promise((resolve, reject) => { server.once('error', reject); server.listen(session.uiPort, '127.0.0.1', resolve); });
  process.send?.({ ready: true });
  let checking = false;
  setInterval(async () => {
    if (checking) return;
    checking = true;
    try { await verify(); } catch { close(); }
    finally { checking = false; }
  }, 2000);
} catch (error) {
  process.send?.({ error: error.message });
  close();
}
