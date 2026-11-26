#!/usr/bin/env python3
"""Opt-in Docker acceptance using disposable state, synthetic credentials, and no models.

Requires already-provided local workload/service images from this revision.
Exit 77 means a required dependency is missing or the test was not opted into.
Never pulls, builds, installs, reads personal credentials, or contacts providers.
"""

import argparse
import base64
import http.client
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import uuid

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'lib'))
from nosh import runtime_pair as pairs


def run(arguments, *, input=None, timeout=35):
    result = subprocess.run(arguments, input=input, capture_output=True, text=True, timeout=timeout, check=False)
    if result.returncode:
        # Commands may return synthetic authentication material. Never echo it.
        raise RuntimeError(f'{arguments[0]} {arguments[1]} failed (exit {result.returncode}); no captured secrets printed')
    return result.stdout


def node(identity, source):
    return run(['docker', 'exec', '-i', identity, 'node', '--input-type=module', '-'], input=source).strip()


def helper(record, filename, *arguments):
    return run(['docker', 'exec', record['serviceId'], 'node', '/app/scripts/' + filename, *arguments])


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def secret(output, label):
    match = re.search(r'^' + re.escape(label) + r': (\S+)\s*$', output, re.MULTILINE)
    require(bool(match), 'one-time helper output did not contain the expected synthetic credential')
    return match[1]


def http_status(port, username=None, password=None):
    headers = {}
    if password is not None:
        headers['Authorization'] = 'Basic ' + base64.b64encode(f'{username}:{password}'.encode()).decode()
    connection = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
    try:
        connection.request('GET', '/', headers=headers)
        response = connection.getresponse()
        return response.status, response.read(65536)
    finally:
        connection.close()


def stopped(record):
    return all(not item['State']['Running'] for item in json.loads(run(
        ['docker', 'container', 'inspect', record['workloadId'], record['serviceId']])))


def wait_until(predicate, message, seconds=15):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.2)
    raise RuntimeError(message)


def acceptance(arguments):
    with tempfile.TemporaryDirectory(prefix='nosh-isolation-') as temporary:
        root = Path(temporary)
        workspace = root / 'workspace'
        workspace.mkdir()
        os.environ['XDG_STATE_HOME'] = str(root / 'state')
        name = 'nosh-isolation-' + uuid.uuid4().hex[:12]
        # Bind decoy servers at the real service ports inside the workload.
        # The published route and Unix transport must still reach the service.
        decoys = ("const http=require('node:http'),fs=require('node:fs');let n=0;"
                  "for(const port of [3000,1337])http.createServer((q,r)=>r.end('workload-decoy'))"
                  ".listen(port,'0.0.0.0',()=>{if(++n===2)fs.writeFileSync('/tmp/decoys-ready','yes')});")
        launch = ['docker', 'run', '--name', name, '--workdir', str(workspace),
                  '--mount', f'type=bind,src={workspace},dst={workspace}',
                  '-p', '127.0.0.1::3000', arguments.workload_image, 'node', pairs.SERVICE_MARKER,
                  '--services', 'collab,notty-mcp', '--', 'node', '-e', decoys]
        command = [sys.executable, '-I', '-S', str(ROOT / 'scripts/nosh-pair.py'), 'start',
                   '--workdir', str(workspace), '--service-image', arguments.service_image,
                   '--launch-json', json.dumps(launch)]
        record = None
        try:
            bootstrap = run(command, timeout=80)
            record = pairs.load_pair(name=name, workdir=workspace)
            pairs.validate_pair(record)
            username = secret(bootstrap, 'Basic username')
            password = secret(bootstrap, 'Basic password (shown once)')
            otp = secret(bootstrap, 'Spawn OTP (shown once)')
            workload, service = record['workloadId'], record['serviceId']
            inspection = json.loads(run(['docker', 'container', 'inspect', workload, service]))
            service_inspection = next(item for item in inspection if item['Id'] == service)
            port = int(service_inspection['NetworkSettings']['Ports']['3000/tcp'][0]['HostPort'])
            namespace_source = "import fs from 'node:fs'; console.log(JSON.stringify(['pid','mnt','net'].map(n=>fs.readlinkSync('/proc/self/ns/'+n))));"
            first = json.loads(node(workload, namespace_source))
            second = json.loads(node(service, namespace_source))
            require(all(a != b for a, b in zip(first, second)), 'pair shares a PID, mount, or network namespace')
            wait_until(lambda: node(workload, "import fs from 'node:fs';console.log(fs.existsSync('/tmp/decoys-ready'));") == 'true',
                       'synthetic workload did not start after service readiness')
            require(http_status(port)[0] == 401, 'published service route was replaced by the workload or omitted authentication')
            status, body = http_status(port, username, password)
            require(200 <= status < 400 and body != b'workload-decoy', 'fresh Basic credential failed or reached workload decoy')
            print('PASS separate namespaces and service publication despite workload port takeover', flush=True)

            metadata = json.loads(helper(record, 'collab-capability-cli.mjs', 'issue', '--agent', 'synthetic-review', '--channel', 'review'))
            credential = json.loads(node(workload, "import fs from 'node:fs';console.log(fs.readFileSync(" +
                                         json.dumps(metadata['credentialFile']) + ",'utf8'));"))
            def capability_status(route):
                return int(node(workload, "import {createRequire} from 'node:module';const require=createRequire('/app/package.json');"
                    "const {createCredentialFetch}=require('/app/lib/collab/credentials.cjs');const c=" + json.dumps(credential) + ";"
                    "const r=await createCredentialFetch(c)(new URL(" + json.dumps(route) + ",c.url));"
                    "console.log(r.status);await r.body?.cancel();"))
            require(capability_status('/admin/v1/bootstrap') == 403, 'workload capability gained admin authority')
            require(capability_status('/mcp') not in (401, 403), 'fresh workload capability was rejected')
            helper(record, 'collab-capability-cli.mjs', 'revoke', '--principal', metadata['principalId'])
            require(capability_status('/mcp') == 401, 'revoked capability retained authority')
            print('PASS scoped Unix capability and revocation', flush=True)

            rotated = helper(record, 'auth-state-cli.mjs', 'basic', 'rotate')
            replacement = secret(rotated, 'Basic password (shown once)')
            require(http_status(port, username, password)[0] == 401, 'old Basic credential survived rotation')
            status, body = http_status(port, username, replacement)
            require(200 <= status < 400 and body != b'workload-decoy', 'replacement Basic credential failed or reached workload decoy')
            consumed = node(service, "import {consumeSpawnOtp} from '/app/lib/mcpSpawnOtp.js';"
                "import {closeAuthState} from '/app/lib/authState.js';const otp=" + json.dumps(otp) + ";"
                "consumeSpawnOtp({otp});let refused=false;try{consumeSpawnOtp({otp})}catch(e){refused=e.code==='spawn_terminal_otp_used'};"
                "console.log(refused);closeAuthState();")
            require(consumed == 'true', 'spawn OTP could be reused')
            status_document = helper(record, 'auth-state-cli.mjs', 'status', '--json')
            protected = [password, replacement, otp]
            for output in (json.dumps(inspection), status_document, run(['docker', 'logs', service])):
                require(not any(value in output for value in protected), 'administrator secret leaked into config, status, or logs')
            for file in (pairs.pair_directory(name=name) / 'state').rglob('*'):
                if file.is_file():
                    data = file.read_bytes()
                    require(not any(value.encode() in data for value in protected), 'administrator plaintext persisted in service state')
            # Send fixture values over stdin, never argv/env. Workload /proc
            # must contain neither those secrets nor service processes.
            proc_check = node(workload, "import fs from 'node:fs';const secrets=" + json.dumps(protected) + ";let bad=false;"
                "for(const p of fs.readdirSync('/proc').filter(v=>/^\\d+$/.test(v))){for(const f of ['cmdline','environ']){"
                "try{const s=fs.readFileSync('/proc/'+p+'/'+f,'utf8');if(secrets.some(v=>s.includes(v))||"
                "s.includes('/app/scripts/nosh-services.mjs')||s.includes('/app/server.js'))bad=true}catch{}}}"
                "try{fs.readdirSync('/var/lib/notty/auth');bad=true}catch{};console.log(!bad);")
            require(proc_check == 'true', 'workload can access service process data or authentication state')
            print('PASS Basic rotation, single-use OTP, status-only metadata, and plaintext/state exclusion', flush=True)

            run(['docker', 'kill', workload])
            wait_until(lambda: stopped(record), 'workload death did not stop service companion')
            pairs.stop_pair(name=name, workdir=workspace, remove=True)
            record = None
            run(command, timeout=80)
            record = pairs.load_pair(name=name, workdir=workspace)
            pairs.validate_pair(record)
            run(['docker', 'kill', record['serviceId']])
            wait_until(lambda: stopped(record), 'service death did not stop workload companion')
            print('PASS companion containment after either role dies', flush=True)
        finally:
            signal.alarm(0)
            if record:
                pairs.stop_pair(name=name, workdir=workspace, remove=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--run', action='store_true', help='explicitly launch disposable synthetic service/workload containers')
    parser.add_argument('--workload-image', default='nosh:latest')
    parser.add_argument('--service-image', default='nosh-service:latest')
    arguments = parser.parse_args()
    if not arguments.run:
        print('SKIP: opt in with --run after providing Docker and current local workload/service images.')
        return 77
    if not shutil.which('docker'):
        print('SKIP: Docker CLI is missing. Provide Docker to run container isolation acceptance.')
        return 77
    try:
        run(['docker', 'info', '--format', '{{.ServerVersion}}'])
        pairs._image(arguments.workload_image)
        pairs._image(arguments.service_image, service=True)
    except (OSError, ValueError, subprocess.SubprocessError, RuntimeError):
        print('SKIP: provide a reachable local Docker daemon and both requested local images (service ABI 1). No acquisition attempted.')
        return 77
    def deadline(_signal, _frame):
        raise RuntimeError('bounded isolation acceptance deadline exceeded')
    signal.signal(signal.SIGALRM, deadline)
    signal.alarm(240)
    acceptance(arguments)
    print('PASS unmanaged Docker service isolation; Guard and QEMU require their own acceptance environments.')
    return 0


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (OSError, ValueError, subprocess.SubprocessError, RuntimeError) as error:
        print(f'FAIL: {error}', file=sys.stderr)
        sys.exit(1)
