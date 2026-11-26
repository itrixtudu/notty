#!/usr/bin/env python3
"""Real local UI-container smoke. Never acquires dependencies or images."""
import hashlib
import http.client
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time
from urllib.parse import urlsplit

# Temporary state must meet the same private-directory contract as production.
os.umask(0o077)
repo = Path(__file__).resolve().parents[2]
with tempfile.TemporaryDirectory(prefix='nosh-web-smoke-') as directory:
    root = Path(directory)
    workspace = root / 'project'
    workspace.mkdir()
    env = {**os.environ, 'XDG_STATE_HOME': str(root / 'state'),
           'XDG_CONFIG_HOME': str(root / 'config'), 'XDG_DATA_HOME': str(root / 'data')}
    cli = ['python3', '-I', '-S', str(repo / 'scripts/nosh-setup-web.py'), '--workdir', str(workspace)]
    started = False
    try:
        result = subprocess.run(cli + ['--connection-json'], env=env, text=True, capture_output=True, check=True)
        info = json.loads(result.stdout)
        started = True
        origin = info['origin']
        url = urlsplit(info['url'])
        assert url.hostname == '127.0.0.1'

        def request(method, path, body=None, extra=None):
            client = http.client.HTTPConnection(url.netloc, timeout=10)
            client.request(method, path, json.dumps(body) if body is not None else None, extra or {})
            response = client.getresponse()
            data = response.read()
            value = response.status, data, dict(response.getheaders())
            client.close()
            return value

        assert request('GET', '/api/setup/state')[0] == 401
        status, _, headers = request('POST', '/api/setup/session', {'token': url.fragment.split('=', 1)[1]},
                                     {'Origin': origin, 'X-Nosh-Setup': '1'})
        assert status == 200
        auth = {'Cookie': headers['Set-Cookie'].split(';')[0], 'Origin': origin, 'X-Nosh-Setup': '1'}
        assert request('GET', '/', extra=auth)[0] == 200
        assert request('GET', '/api/setup/state', extra={**auth, 'Host': 'evil.example'})[0] == 403
        assert request('PUT', '/api/setup/state', {}, {**auth, 'Origin': 'http://evil.example'})[0] == 403
        status, body, _ = request('GET', '/api/setup/state', extra=auth)
        assert status == 200
        state = json.loads(body)
        assert state['revision'] == 0
        assert request('PUT', '/api/setup/state', {'document': state['document'], 'revision': 0}, auth)[0] == 200
        assert (workspace / '.nosh/setup.json').is_file()
        assert request('PUT', '/api/setup/state', {'document': state['document'], 'revision': 0}, auth)[0] == 409
        runtime = Path('/tmp') / f'nosh-setup-{os.getuid()}' / hashlib.sha256(str(workspace).encode()).hexdigest()[:24]
        cid = (runtime / 'container.id').read_text().strip()
        container = json.loads(subprocess.check_output(['docker', 'inspect', cid], text=True))[0]
        assert container['HostConfig']['NetworkMode'] == 'none'
        assert not container['HostConfig']['PortBindings']
        assert container['HostConfig']['ReadonlyRootfs'] is True
        assert len(container['Mounts']) == 2
        assert all(mount['Destination'] in ('/run/nosh-setup/socket', '/run/nosh-setup/reviews')
                   for mount in container['Mounts'])
        restarted = subprocess.run(cli + ['--restart', '--connection-json'], env=env,
                                   text=True, capture_output=True, check=True, timeout=150)
        replacement = json.loads(restarted.stdout)
        assert replacement['workspace'] == str(workspace)
        assert (runtime / 'container.id').read_text().strip() != cid
        previous = subprocess.run(['docker', 'inspect', cid], capture_output=True, text=True, timeout=10)
        assert previous.returncode != 0 and 'no such' in previous.stderr.lower()
        assert (workspace / '.nosh/setup.json').is_file()
        print('PASS: authenticated loopback UI, configuration conflict checks, isolated container, clean restart')
    finally:
        if started:
            subprocess.run(cli + ['--stop'], env=env, check=True, stdout=subprocess.DEVNULL)
            for _ in range(100):
                status = json.loads(subprocess.check_output(cli + ['--status'], env=env, text=True))
                if not status.get('running'):
                    break
                time.sleep(0.1)
            else:
                raise RuntimeError('setup service failed to stop')
