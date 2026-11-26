#!/usr/bin/env python3
"""Supervise an isolated desktop and Burp. Readiness requires its actual CA."""
import json
import os
from pathlib import Path
import signal
import ssl
import subprocess
import time
import urllib.request


def main():
    os.umask(0o077)
    if os.getuid() == 0:
        raise ValueError('Burp desktop must run as the session owner, not root')
    root = Path(os.environ.get('NOSH_BURP_ROOT', '/private'))
    if root != Path('/private') or root.resolve() != root:
        raise ValueError('expected private session mount at /private')
    host = os.environ['NOSH_BURP_UPSTREAM_HOST']
    port = int(os.environ['NOSH_BURP_UPSTREAM_PORT'])
    if not host or not 1 <= port <= 65535 or any(c.isspace() for c in host):
        raise ValueError('invalid recorder endpoint')
    home = root / 'home'; home.mkdir(mode=0o700, exist_ok=True)
    os.environ.update(HOME=str(home), DISPLAY=':99')
    config = {
      'proxy': {'request_listeners': [{'running': True, 'listener_port': 8080, 'listen_mode': 'all_interfaces', 'certificate_mode': 'per_host'}],
                'intercept_client_requests': {'do_intercept': False}, 'intercept_server_responses': {'do_intercept': False}},
      'project_options': {'connections': {'upstream_proxy': {'servers': [{'enabled': True, 'destination_host': '*', 'proxy_host': host, 'proxy_port': port}]}}},
    }
    (root / 'project-config.json').write_text(json.dumps(config))
    # These are generated outputs; a restarted desktop must prove readiness again.
    (root / 'ready.json').unlink(missing_ok=True)
    (root / 'truststore').unlink(missing_ok=True)
    subprocess.run(['keytool', '-importcert', '-noprompt', '-alias', 'nosh-recorder', '-file', str(root / 'upstream-ca.pem'),
                    '-keystore', str(root / 'truststore'), '-storepass', 'changeit'], check=True)
    processes = []
    def start(argv):
        process = subprocess.Popen(argv, start_new_session=True)
        processes.append(process)
        return process
    def cleanup():
        for process in reversed(processes):
            if process.poll() is None:
                try: os.killpg(process.pid, signal.SIGTERM)
                except ProcessLookupError: pass
        deadline = time.monotonic() + 10
        for process in reversed(processes):
            try: process.wait(timeout=max(0.1, deadline - time.monotonic()))
            except subprocess.TimeoutExpired:
                try: os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError: pass
    def shutdown(*args):
        cleanup()
        raise SystemExit(0)
    signal.signal(signal.SIGTERM, shutdown); signal.signal(signal.SIGINT, shutdown)
    try:
        start(['Xvfb', ':99', '-screen', '0', '1280x800x24', '-nolisten', 'tcp', '-ac'])
        for _ in range(100):
            if Path('/tmp/.X11-unix/X99').exists(): break
            if processes[0].poll() is not None: raise RuntimeError('virtual display failed')
            time.sleep(0.1)
        else: raise RuntimeError('virtual display did not become ready')
        start(['openbox', '--sm-disable'])
        start(['x11vnc', '-display', ':99', '-localhost', '-rfbport', '5900', '-forever', '-shared', '-nopw', '-noxdamage'])
        start(['websockify', '--web=/usr/share/novnc', '127.0.0.1:6081', '127.0.0.1:5900'])
        start(['python3', '-I', '/usr/local/libexec/nosh-burp-web.py'])
        start(['nice', '-n', '10', 'java', '-Xmx1g', '-Duser.home=' + str(home), '-Djava.util.prefs.userRoot=' + str(home / 'prefs'),
               '-Djavax.net.ssl.trustStore=' + str(root / 'truststore'), '-Djavax.net.ssl.trustStorePassword=changeit',
               '-jar', '/opt/nosh-burp/burp.jar', '--disable-auto-update', '--data-dir=' + str(home / 'burp-data'), '--use-defaults', '--config-file=' + str(root / 'project-config.json')])
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({'http': 'http://127.0.0.1:8080'}))
        ready = False
        while True:
            if any(process.poll() is not None for process in processes):
                raise RuntimeError('a required Burp desktop process exited')
            if not ready:
                try:
                    with opener.open('http://burp/cert', timeout=2) as response:
                        cert = response.read(65537)
                    if not cert or len(cert) > 65536: raise ValueError('invalid Burp CA size')
                    pem = ssl.DER_cert_to_PEM_cert(cert)
                    # Parse the returned object as a certificate, not merely base64.
                    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT); context.load_verify_locations(cadata=pem)
                    (root / 'burp-ca.pem').write_text(pem)
                    temporary = root / '.ready.json'
                    temporary.write_text(json.dumps({'proxyPort': 8080, 'uiPort': 6080, 'caFile': '/private/burp-ca.pem'}))
                    temporary.replace(root / 'ready.json'); ready = True
                except (OSError, ValueError): pass
            time.sleep(0.25)
    finally:
        cleanup()

if __name__ == '__main__':
    main()
