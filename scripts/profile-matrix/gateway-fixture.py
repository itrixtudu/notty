#!/usr/bin/env python3
"""Controlled upstreams; count requests and retain observed NAT sources."""
import http.server
import json
from pathlib import Path
import signal
import sys
import threading

directory = Path(sys.argv[1])
lock = threading.Lock()
records = {}


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        address, port = self.server.server_address
        with lock:
            item = records[f'{address}:{port}']
            item['count'] += 1
            item['source'] = self.client_address[0]
            temporary = directory / 'counts.tmp'
            temporary.write_text(json.dumps(records))
            temporary.replace(directory / 'counts.json')
        body = (address + '\n').encode()
        self.send_response(200)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args):
        pass


for address, port in [('198.18.0.1', 18080), ('198.18.0.2', 18080), ('198.18.0.1', 18081)]:
    records[f'{address}:{port}'] = {'count': 0, 'source': None}
    server = http.server.ThreadingHTTPServer((address, port), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
(directory / 'counts.json').write_text(json.dumps(records))
(directory / 'ready').touch()
signal.pause()
