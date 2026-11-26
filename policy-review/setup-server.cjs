'use strict';

// No TCP listener: the host authenticates requests before proxying this socket.
const http = require('node:http');
const fs = require('node:fs');
const next = require('next');

const socketPath = process.env.NOSH_SETUP_SOCKET;
if (!socketPath || !process.env.NOSH_SETUP_ORIGIN) {
  throw new Error('setup requires its private socket and launcher origin');
}
const app = next({ dev: false, hostname: '127.0.0.1' });
const handler = app.getRequestHandler();
app.prepare().then(() => {
  const server = http.createServer((req, res) => {
    if (req.url === '/_setup/health') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end('{"ready":true,"abi":1}');
      return;
    }
    const pathname = new URL(req.url, process.env.NOSH_SETUP_ORIGIN).pathname;
    const publicAsset = ['GET', 'HEAD'].includes(req.method)
      && (pathname === '/' || pathname.startsWith('/_next/') || pathname.startsWith('/vendor/'));
    if (!publicAsset && req.headers['x-nosh-setup-authenticated'] !== '1') {
      res.writeHead(401); res.end('Authenticated setup request required'); return;
    }
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.setHeader('X-Frame-Options', 'DENY');
    handler(req, res);
  });
  process.umask(0o077);
  server.listen(socketPath, () => fs.chmodSync(socketPath, 0o600));
  const stop = () => server.close(() => process.exit(0));
  process.on('SIGTERM', stop);
  process.on('SIGINT', stop);
}).catch(error => { console.error(error.message); process.exit(1); });
