#!/usr/bin/env python3
"""Private browser gateway. Desktop transport is never exposed without auth."""
import base64
import hmac
import http.client
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import secrets
import select
import socket
import time
import threading
from urllib.parse import urlsplit

PAGE = b'''<!doctype html><meta charset="utf-8"><title>Nosh Burp</title><p id="status">Opening private Burp desktop...</p><script>
(async()=>{const token=new URLSearchParams(location.hash.slice(1)).get('token');history.replaceState(null,'',location.pathname);if(token){const r=await fetch('/session',{method:'POST',headers:{'Content-Type':'application/json','X-Nosh-Burp':'1'},body:JSON.stringify({token})});if(!r.ok)throw Error('Link expired; run nosh capture open again');}const r=await fetch('/authenticated');if(!r.ok)throw Error('Open the private link from nosh capture open');location.replace('/novnc/vnc.html?autoconnect=1&resize=remote&path=websockify');})().catch(e=>document.getElementById('status').textContent=e.message);
</script>'''

class Handler(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    def log_message(self, *args):
        pass  # Never log cookies, bootstrap tokens, or desktop URLs.
    def reply(self, status, data=b'', headers=None):
        self.send_response(status)
        self.send_header('Content-Length', str(len(data)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Frame-Options', 'DENY')
        self.send_header('Referrer-Policy', 'no-referrer')
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(data)
    def authorized(self):
        try:
            cookies = SimpleCookie(self.headers.get('Cookie', ''))
            value = cookies.get('nosh_burp')
            return value is not None and hmac.compare_digest(value.value, self.server.cookie)
        except Exception:
            return False
    def handle_request(self):
        origin = self.server.origin
        if (self.headers.get_all('Host') != [urlsplit(origin).netloc]
                or self.headers.get('Origin') not in (None, origin)
                or self.headers.get('Sec-Fetch-Site') not in (None, 'none', 'same-origin')
                or any(key.lower() == 'forwarded' or key.lower().startswith('x-forwarded-') for key in self.headers)):
            return self.reply(403)
        if self.headers.get('Transfer-Encoding') or len(self.headers.get_all('Content-Length', [])) > 1:
            self.close_connection = True
            return self.reply(400)
        if self.command == 'POST':
            if self.path != '/session' or self.headers.get('Origin') != origin or self.headers.get('X-Nosh-Burp') != '1':
                return self.reply(403)
            size = int(self.headers.get('Content-Length', '0'))
            if not 0 < size <= 1024:
                return self.reply(400)
            request = json.loads(self.rfile.read(size))
            if not isinstance(request, dict) or set(request) != {'token'}:
                return self.reply(400)
            token = request.get('token', '')
            # Manager rotates the private bootstrap file for each open action.
            path = self.server.token_path
            stat = path.stat()
            expected = path.read_text().strip()
            if (not isinstance(token, str) or not expected or time.time() - stat.st_mtime > 300
                    or not hmac.compare_digest(token, expected) or token in self.server.used_tokens):
                return self.reply(401)
            with self.server.token_lock:
                if token in self.server.used_tokens:
                    return self.reply(401)
                self.server.used_tokens.add(token)
            return self.reply(200, b'{}', {'Set-Cookie': f'nosh_burp={self.server.cookie}; HttpOnly; SameSite=Strict; Path=/'})
        if self.path == '/':
            return self.reply(200, PAGE, {'Content-Type': 'text/html; charset=utf-8'})
        if not self.authorized():
            return self.reply(401)
        if self.path == '/authenticated':
            return self.reply(200)
        websocket = self.path == '/websockify' and self.headers.get('Upgrade', '').lower() == 'websocket'
        if websocket and self.headers.get('Origin') != origin:
            return self.reply(403)
        if not websocket and not self.path.startswith('/novnc/'):
            return self.reply(404)
        target = '/websockify' if websocket else self.path[len('/novnc'):]
        if '..' in urlsplit(target).path.split('/') or '\\' in target:
            return self.reply(400)
        if websocket:
            with socket.create_connection(('127.0.0.1', 6081), timeout=10) as upstream:
                allowed = ('Upgrade', 'Connection', 'Sec-WebSocket-Key', 'Sec-WebSocket-Version', 'Sec-WebSocket-Protocol')
                headers = ''.join(f'{name}: {self.headers[name]}\r\n' for name in allowed if self.headers.get(name))
                upstream.sendall(('GET /websockify HTTP/1.1\r\nHost: 127.0.0.1:6081\r\n'+headers+'\r\n').encode())
                response = bytearray()
                while not response.endswith(b'\r\n\r\n') and len(response) < 16384:
                    chunk = upstream.recv(1)
                    if not chunk: raise OSError('desktop connection ended')
                    response.extend(chunk)
                if not response.startswith(b'HTTP/1.1 101 '):
                    return self.reply(502)
                self.wfile.write(response); self.wfile.flush()
                self.close_connection = True
                upstream.settimeout(None); self.connection.settimeout(None)
                while True:
                    ready, _, _ = select.select([upstream, self.connection], [], [], 60)
                    for source in ready:
                        data = source.recv(65536)
                        if not data: return
                        (self.connection if source is upstream else upstream).sendall(data)
        else:
            connection = http.client.HTTPConnection('127.0.0.1', 6081, timeout=10)
            try:
                connection.request('GET', target)
                response = connection.getresponse()
                data = response.read(16 * 1024 * 1024 + 1)
                if len(data) > 16 * 1024 * 1024: return self.reply(502)
                self.reply(response.status, data, {'Content-Type': response.getheader('Content-Type', 'application/octet-stream')})
            finally:
                connection.close()
    def do_GET(self):
        try: self.handle_request()
        except (OSError, ValueError, TypeError, http.client.HTTPException): self.reply(400)
    do_POST = do_GET

def serve(origin, token_path, port=6080):
    parsed = urlsplit(origin)
    if parsed.scheme != 'http' or parsed.hostname != '127.0.0.1' or not parsed.port or parsed.path:
        raise ValueError('exact published loopback origin is required')
    server = ThreadingHTTPServer(('0.0.0.0', port), Handler)
    server.daemon_threads = True
    server.origin, server.token_path = origin, Path(token_path)
    server.cookie, server.used_tokens = secrets.token_urlsafe(32), set()
    server.token_lock = threading.Lock()
    server.serve_forever()

if __name__ == '__main__':
    serve(os.environ['NOSH_BURP_UI_ORIGIN'], Path(os.environ.get('NOSH_BURP_ROOT', '/private')) / 'ui-token')
