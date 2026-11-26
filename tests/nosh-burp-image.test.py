import http.client
import importlib.util
import json
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch
from http.server import ThreadingHTTPServer

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('burp_web', ROOT / 'scripts/nosh-burp-web.py')
web = importlib.util.module_from_spec(spec); spec.loader.exec_module(web)

class BrowserGatewayTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.token = Path(self.temp.name) / 'token'; self.token.write_text('fixture-bootstrap')
        self.server = ThreadingHTTPServer(('127.0.0.1', 0), web.Handler)
        self.server.origin = 'http://127.0.0.1:' + str(self.server.server_port)
        self.server.token_path = self.token; self.server.cookie = 'fixture-session'; self.server.used_tokens = set(); self.server.token_lock = threading.Lock()
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True); self.thread.start()
    def tearDown(self):
        self.server.shutdown(); self.server.server_close(); self.thread.join(); self.temp.cleanup()
    def request(self, method, path, headers=None, body=None):
        connection = http.client.HTTPConnection('127.0.0.1', self.server.server_port)
        connection.request(method, path, body=body, headers=headers or {})
        response = connection.getresponse(); data = response.read(); result = (response.status, dict(response.getheaders()), data)
        connection.close(); return result
    def test_unauthenticated_desktop_and_websocket_are_denied(self):
        self.assertEqual(self.request('GET', '/novnc/vnc.html')[0], 401)
        self.assertEqual(self.request('GET', '/websockify', {'Upgrade':'websocket'})[0], 401)
    def test_cross_origin_and_wrong_host_rejected(self):
        self.assertEqual(self.request('GET', '/', {'Origin':'https://example.org'})[0], 403)
        self.assertEqual(self.request('GET', '/', {'Host':'evil.invalid'})[0], 403)
    def test_bootstrap_is_single_use_and_cookie_authorizes(self):
        headers = {'Origin':self.server.origin,'X-Nosh-Burp':'1','Content-Type':'application/json'}
        body = json.dumps({'token':'fixture-bootstrap'})
        code, response, _ = self.request('POST', '/session', headers, body)
        self.assertEqual(code, 200)
        self.assertIn('HttpOnly; SameSite=Strict', response['Set-Cookie'])
        self.assertEqual(self.request('POST', '/session', headers, body)[0], 401)
        self.assertEqual(self.request('GET', '/authenticated', {'Cookie':'nosh_burp=fixture-session'})[0], 200)
    def test_reopen_accepts_rotated_token_and_rejects_previous_token(self):
        headers = {'Origin':self.server.origin,'X-Nosh-Burp':'1'}
        first = json.dumps({'token':'fixture-bootstrap'})
        self.assertEqual(self.request('POST', '/session', headers, first)[0], 200)
        self.token.write_text('reopened-bootstrap')
        self.assertEqual(self.request('POST', '/session', headers, first)[0], 401)
        second = json.dumps({'token':'reopened-bootstrap'})
        self.assertEqual(self.request('POST', '/session', headers, second)[0], 200)
        self.assertEqual(self.request('POST', '/session', headers, second)[0], 401)
    def test_websocket_requires_exact_origin_even_with_cookie(self):
        self.assertEqual(self.request('GET','/websockify',{'Cookie':'nosh_burp=fixture-session','Upgrade':'websocket'})[0],403)
    def test_image_does_not_acquire_dependencies(self):
        image=(ROOT/'docker/Dockerfile.nosh-burp').read_text()
        self.assertNotIn('apt-get', image); self.assertNotIn('curl ',image)
        self.assertIn('USER 1000:1000',image)
        script=(ROOT/'scripts/build-nosh-burp.sh').read_text()
        self.assertIn('--network=none',script); self.assertIn('--pull=false',script)

class ImageReceiptTests(unittest.TestCase):
    def test_public_pin_is_root_owned_and_owner_build_can_read(self):
        spec = importlib.util.spec_from_file_location('burp_install', ROOT / 'scripts/install-nosh-burp-image.py')
        installer = importlib.util.module_from_spec(spec); spec.loader.exec_module(installer)
        image = 'sha256:' + 'a' * 64; checksum = 'b' * 64
        inspect = json.dumps([{'Id': image, 'Config': {'Labels': {
            'io.notty.burp.ui-abi': '1', 'io.notty.burp.version': '2026.11.1',
            'io.notty.burp.jar-sha256': checksum}}}])
        with patch.object(installer.os, 'getuid', return_value=1000), patch('sys.argv', ['installer', '--image', image, '--jar-sha256', checksum]), patch.object(installer.subprocess, 'check_output', return_value=inspect), patch.object(installer.subprocess, 'run') as run, patch('builtins.print'):
            installer.main()
        command = run.call_args_list[-1].args[0]
        self.assertEqual(command[:9], ['sudo', 'install', '-o', 'root', '-g', 'root', '-m', '0644', command[8]])
        self.assertEqual(command[-1], '/etc/nosh-guard/burp-image.json')

if __name__ == '__main__': unittest.main()
