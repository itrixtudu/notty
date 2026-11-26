"""Local-only setup launcher and authenticated HTTP boundary (Python stdlib).

The browser server has no network namespace access. The host keeps ownership of
workspaces, Docker, credentials, and action execution. Missing setup images are built using the bundled Docker build script.
"""
from __future__ import annotations

import argparse
import base64
import fcntl
import hashlib
import http.client
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import secrets
import select
import shlex
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import threading
import time
from urllib.parse import parse_qs, urlsplit
import webbrowser

from nosh.maintenance import launch_reservation

ABI = "1"
MAX_BODY = 8 * 1024 * 1024
RESTART_TIMEOUT_SECONDS = 65
BROWSER_TIMEOUT_SECONDS = 5


class Progress:
    """Visible waits without contaminating machine-readable stdout."""
    def __init__(self, phase):
        self.phase = phase
        self.started = time.monotonic()
        self.last = self.started
        print(phase + '...', file=sys.stderr, flush=True)

    def tick(self):
        now = time.monotonic()
        if now - self.last >= 5:
            print(f'{self.phase} ({int(now - self.started)}s elapsed)...', file=sys.stderr, flush=True)
            self.last = now


def docker_query(arguments, **kwargs):
    try:
        return subprocess.run(arguments, timeout=10, **kwargs)
    except subprocess.TimeoutExpired as error:
        raise ValueError(f'Docker inspection timed out after 10 seconds: {shlex.join(arguments)}. '
                         'Check docker info, then retry nosh setup.') from error


def open_browser(url):
    result = []
    def open_url():
        try:
            result.append(webbrowser.open(url))
        except Exception:
            result.append(False)
    worker = threading.Thread(target=open_url, daemon=True)
    worker.start()
    worker.join(timeout=BROWSER_TIMEOUT_SECONDS)
    if not result or not result[0]:
        print('Setup is ready; automatic browser opening did not finish successfully. '
              'Open the private URL printed above.', file=sys.stderr, flush=True)


def private_directory(path):
    path = Path(path)
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise ValueError(f"expected a caller-owned private directory: {path}")
    return path


def runtime_directory(workspace):
    # Keep AF_UNIX names below Linux's 108-byte limit, independent of XDG paths.
    root = private_directory(Path('/tmp') / f'nosh-setup-{os.getuid()}')
    return private_directory(root / hashlib.sha256(str(workspace).encode()).hexdigest()[:24])


def control(runtime, operation, *, timeout=3):
    with socket.socket(socket.AF_UNIX) as client:
        deadline = time.monotonic() + timeout
        client.settimeout(timeout)
        client.connect(str(runtime / 'control.sock'))
        client.sendall(json.dumps({'operation': operation}).encode() + b'\n')
        data = bytearray()
        while b'\n' not in data:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("setup control response timed out")
            client.settimeout(remaining)
            chunk = client.recv(4096)
            if not chunk or len(data) > 16384:
                raise ValueError('invalid setup control response')
            data.extend(chunk)
        response = json.loads(data)
        if 'error' in response:
            raise ValueError(response['error'])
        return response


def inspect_image(image, repo=None):
    if not shutil.which('docker'):
        raise ValueError('Docker is missing; provide Docker to launch the setup UI container')
    Progress('Inspecting local Docker setup image')
    endpoint = os.environ.get('DOCKER_HOST')
    if not endpoint:
        context = docker_query(['docker', 'context', 'inspect', '--format', '{{.Endpoints.docker.Host}}'],
                                 capture_output=True, text=True)
        if context.returncode:
            raise ValueError('cannot inspect the local Docker context')
        endpoint = context.stdout.strip()
    if not endpoint.startswith('unix:///'):
        raise ValueError('setup requires a local Docker Unix socket; remote Docker contexts are unsupported')
    result = docker_query(['docker', 'image', 'inspect', image], capture_output=True, text=True)
    if result.returncode:
        detail = result.stderr.strip()
        if 'no such image' not in detail.lower():
            raise ValueError(f'cannot inspect setup image {image!r}: {detail}')
        if repo is None or '@' in image or image.startswith('sha256:'):
            raise ValueError(f'local setup image {image!r} is missing; provide the pinned image or select a buildable tag')
        daemon = docker_query(['docker', 'info'], capture_output=True, text=True)
        if daemon.returncode:
            raise ValueError(f'cannot access local Docker daemon: {daemon.stderr.strip()}')
        script = Path(repo) / 'scripts/build-nosh-setup.sh'
        if not script.is_file() or not (Path(repo) / 'docker/Dockerfile.nosh-setup').is_file():
            raise ValueError('setup image build sources are missing; provide a complete Nosh installation')
        print(f'Building missing setup image {image!r}...', file=sys.stderr, flush=True)
        progress = Progress('Building setup image')
        finished = threading.Event()
        def report_build():
            while not finished.wait(5):
                progress.tick()
        reporter = threading.Thread(target=report_build, daemon=True)
        reporter.start()
        try:
            built = subprocess.run(['bash', str(script)], cwd=repo,
                                   env={**os.environ, 'NOSH_SETUP_UI_IMAGE': image},
                                   stdout=sys.stderr, stderr=sys.stderr)
        finally:
            finished.set()
            reporter.join(timeout=1)
        if built.returncode:
            raise ValueError(f'setup image build failed (exit {built.returncode}); see build output above')
        return inspect_image(image)
    item = json.loads(result.stdout)[0]
    if item.get('Config', {}).get('Labels', {}).get('io.notty.setup.ui-abi') != ABI:
        raise ValueError('setup image ABI mismatch; provide an image built from docker/Dockerfile.nosh-setup')
    image_id = item['Id']
    if len(image_id) != 71 or not image_id.startswith('sha256:'):
        raise ValueError('Docker did not return an exact setup image identity')
    return image_id


def container_command(image_id, runtime, reviews, origin):
    return ['docker', 'run', '--rm', '--pull', 'never', '--network', 'none',
            '--read-only', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges:true',
            '--user', f'{os.getuid()}:{os.getgid()}', '--pids-limit', '128', '--memory', '1g',
            '--tmpfs', '/tmp:rw,nosuid,nodev,noexec,size=67108864',
            '--mount', f'type=bind,src={runtime / "ui"},dst=/run/nosh-setup/socket',
            '--mount', f'type=bind,src={reviews},dst=/run/nosh-setup/reviews',
            '--env', 'NOSH_SETUP_SOCKET=/run/nosh-setup/socket/ui.sock',
            '--env', 'NOSH_SETUP_SESSION_DIR=/run/nosh-setup/reviews',
            '--env', f'NOSH_SETUP_ORIGIN={origin}', '--env', 'HOME=/tmp',
            '--cidfile', str(runtime / 'container.id'), image_id]


class UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, path):
        super().__init__('localhost', timeout=30)
        self.socket_path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(self.timeout)
        self.sock.connect(str(self.socket_path))


class SetupHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = False


class SetupHandler(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def setup(self):
        self.request.settimeout(10)
        super().setup()

    def log_message(self, *_args):
        # Requests may contain evidence identifiers; never log credentials/URLs.
        pass

    def reply(self, status, payload, headers=None):
        data = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(data)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('Referrer-Policy', 'no-referrer')
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(data)

    def body(self):
        if self.headers.get('Transfer-Encoding'):
            raise ValueError('chunked requests are not supported')
        lengths = self.headers.get_all('Content-Length', [])
        if len(lengths) > 1:
            raise ValueError('ambiguous content length')
        length = int(self.headers.get('Content-Length', '0'))
        if length < 0 or length > MAX_BODY:
            raise ValueError('request body exceeds limit')
        self.connection.settimeout(10)
        data = self.rfile.read(length)
        if len(data) != length:
            raise ValueError('incomplete request body')
        return data

    def handle_request(self):
        app = self.server.app
        try:
            if (self.client_address[0] != '127.0.0.1'
                    or self.headers.get_all('Host') != [app.host]
                    or any(key.lower().startswith('x-forwarded-') or key.lower() == 'forwarded'
                           for key in self.headers)):
                self.close_connection = True
                return self.reply(403, {'error': 'exact loopback host required'})
            if not self.path.startswith('/') or self.path.startswith('//'):
                return self.reply(400, {'error': 'invalid request target'})
            path = urlsplit(self.path).path
            origin = self.headers.get('Origin')
            if origin and origin != app.origin:
                return self.reply(403, {'error': 'cross-origin request rejected'})
            if self.headers.get('Sec-Fetch-Site') not in (None, 'same-origin', 'none'):
                return self.reply(403, {'error': 'cross-site request rejected'})
            mutation = self.command not in ('GET', 'HEAD')
            if not mutation and (self.headers.get('Transfer-Encoding')
                                 or self.headers.get('Content-Length', '0') != '0'):
                self.close_connection = True
                return self.reply(400, {'error': 'read requests must not contain a body'})
            if mutation and (origin != app.origin or self.headers.get('X-Nosh-Setup') != '1'):
                self.close_connection = True
                return self.reply(403, {'error': 'same-origin setup action required'})
            data = self.body() if mutation else b''
            if path == '/api/setup/session' and self.command == 'POST':
                request = json.loads(data or b'{}')
                if not isinstance(request, dict) or set(request) != {'token'}:
                    raise ValueError('expected a setup bootstrap token')
                token = request['token']
                cookie = app.exchange_token(token)
                if cookie is None:
                    return self.reply(401, {'error': 'setup link expired; run nosh setup again'})
                return self.reply(200, {'authenticated': True}, {
                    'Set-Cookie': f'{app.cookie_name}={cookie}; HttpOnly; SameSite=Strict; Path=/'})
            cookies = SimpleCookie()
            cookies.load(self.headers.get('Cookie', ''))
            morsel = cookies.get(app.cookie_name)
            authenticated = app.authenticated(morsel.value if morsel else '')
            public_asset = (self.command in ('GET', 'HEAD') and
                            (path == '/' or path.startswith('/_next/') or path.startswith('/vendor/')))
            if not authenticated and not public_asset:
                return self.reply(401, {'error': 'open the private link printed by nosh setup'})
            if self.headers.get('Upgrade', '').lower() == 'websocket':
                if origin != app.origin or not authenticated:
                    return self.reply(403, {'error': 'same-origin terminal required'})
                return self.terminal(path)
            if path.startswith('/api/setup/') and not path.startswith('/api/setup/reviews/'):
                from .web_backend import ApiError
                try:
                    payload = app.backend.dispatch(self.command, self.path, json.loads(data or b'{}'))
                    return self.reply(200, payload)
                except ApiError as error:
                    return self.reply(error.status, {'error': str(error), 'code': error.code})
            self.proxy(data, authenticated)
        except (ValueError, CookieError) as error:
            self.close_connection = True
            self.reply(400, {'error': str(error)})
        except (BrokenPipeError, ConnectionResetError):
            pass
        except (OSError, http.client.HTTPException):
            self.close_connection = True
            self.reply(503, {'error': 'setup service unavailable; check nosh setup web-status'})

    def proxy(self, data, authenticated):
        app = self.server.app
        connection = UnixHTTPConnection(app.runtime / 'ui/ui.sock')
        excluded = {'connection', 'transfer-encoding', 'upgrade', 'keep-alive', 'te', 'trailer',
                    'proxy-authorization', 'proxy-authenticate', 'x-nosh-setup-authenticated'}
        headers = {key: value for key, value in self.headers.items() if key.lower() not in excluded}
        headers['X-Nosh-Setup-Authenticated'] = '1' if authenticated else '0'
        try:
            connection.request(self.command, self.path, body=data or None, headers=headers)
            response = connection.getresponse()
            target = urlsplit(self.path)
            if (self.command in ('POST', 'PUT') and 200 <= response.status < 300 and target.path in (
                    '/api/policy-review-session', '/api/policy-review-decision-set', '/api/tool-review')):
                from .web_reviews import sync_review
                identifiers = parse_qs(target.query).get('session', [])
                try:
                    if len(identifiers) != 1:
                        raise ValueError('select a setup review session')
                    sync_review(identifiers[0], root=app.reviews)
                except (ValueError, OSError) as error:
                    return self.reply(422, {'error': f'Review output could not be published: {error}'})
            self.send_response(response.status)
            for key, value in response.getheaders():
                if key.lower() not in excluded | {'content-length', 'x-frame-options'}:
                    self.send_header(key, value)
            self.send_header('Connection', 'close')
            self.send_header('X-Frame-Options', 'DENY')
            self.send_header('Referrer-Policy', 'no-referrer')
            self.end_headers()
            self.close_connection = True
            while True:
                chunk = response.read(65536)
                if not chunk:
                    break
                self.wfile.write(chunk)
        finally:
            connection.close()

    def terminal(self, path):
        """Bounded, masked browser WebSocket frames; no arbitrary command endpoint."""
        from .web_backend import ApiError
        import re
        if not re.fullmatch(r'/api/setup/jobs/[a-f0-9-]+/terminal', path):
            return self.reply(404, {'error': 'terminal not found'})
        job_path = path.removesuffix('/terminal')
        try:
            self.server.app.backend.dispatch('GET', job_path)
            key = self.headers.get('Sec-WebSocket-Key', '')
            if len(base64.b64decode(key, validate=True)) != 16 or self.headers.get('Sec-WebSocket-Version') != '13':
                raise ValueError('invalid WebSocket handshake')
        except (ApiError, ValueError) as error:
            return self.reply(400, {'error': str(error)})
        accept = base64.b64encode(hashlib.sha1((key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').encode()).digest()).decode()
        self.send_response(101)
        self.send_header('Upgrade', 'websocket')
        self.send_header('Connection', 'Upgrade')
        self.send_header('Sec-WebSocket-Accept', accept)
        self.end_headers()
        self.close_connection = True
        self.connection.settimeout(5)

        def send(payload, opcode=1):
            data = json.dumps(payload).encode() if opcode == 1 else payload
            size = len(data)
            header = bytes([0x80 | opcode, size]) if size < 126 else (
                bytes([0x80 | opcode, 126]) + struct.pack('!H', size) if size < 65536 else
                bytes([0x80 | opcode, 127]) + struct.pack('!Q', size))
            self.connection.sendall(header + data)

        pending = bytearray()
        cursor = 0
        previous = None
        try:
            while not self.server.app.stopping.is_set():
                job = self.server.app.backend.dispatch('GET', job_path + f'?cursor={cursor}')
                if job.get('cursor') != cursor or job.get('status') != previous:
                    send({'type': 'output', **job})
                    cursor = job.get('cursor', cursor)
                    previous = job.get('status')
                if select.select([self.connection], [], [], 0.1)[0]:
                    chunk = self.connection.recv(65536)
                    if not chunk:
                        break
                    pending.extend(chunk)
                while len(pending) >= 2:
                    first, second = pending[:2]
                    if first & 0x70 or not first & 0x80 or not second & 0x80:
                        raise ValueError('masked unfragmented frames required')
                    opcode, size, offset = first & 15, second & 127, 2
                    if size == 126:
                        if len(pending) < 4:
                            break
                        size, offset = struct.unpack('!H', pending[2:4])[0], 4
                    elif size == 127:
                        raise ValueError('terminal input frame too large')
                    if opcode >= 8 and size > 125:
                        raise ValueError('invalid control frame')
                    if len(pending) < offset + 4 + size:
                        break
                    mask = pending[offset:offset + 4]
                    data = bytes(value ^ mask[index % 4] for index, value in
                                 enumerate(pending[offset + 4:offset + 4 + size]))
                    del pending[:offset + 4 + size]
                    if opcode == 8:
                        send(b'', 8)
                        return
                    if opcode == 9:
                        send(data, 10)
                        continue
                    if opcode == 10:
                        continue
                    if opcode != 1:
                        raise ValueError('text terminal frames required')
                    message = json.loads(data)
                    if not isinstance(message, dict):
                        raise ValueError('terminal message must be an object')
                    operation = message.get('type')
                    if operation not in ('input', 'resize'):
                        raise ValueError('unsupported terminal message')
                    arguments = {key: value for key, value in message.items() if key != 'type'}
                    self.server.app.backend.dispatch('POST', job_path + '/' + operation, arguments)
        except (OSError, ValueError, ApiError):
            # A failed connection never stops the workspace job.
            return

    do_GET = handle_request
    do_HEAD = handle_request
    do_POST = handle_request
    do_PUT = handle_request
    do_DELETE = handle_request


class Application:
    def __init__(self, workspace, runtime, backend, reviews=None):
        self.workspace = workspace
        self.runtime = runtime
        self.backend = backend
        self.reviews = Path(reviews or runtime / 'reviews')
        self.cookie_name = 'nosh_setup_' + secrets.token_hex(8)
        self.tokens = {}
        self.cookies = set()
        self.auth_lock = threading.Lock()
        self.server = SetupHTTPServer(('127.0.0.1', 0), SetupHandler)
        self.server.app = self
        self.host = f'127.0.0.1:{self.server.server_port}'
        self.origin = f'http://{self.host}'
        self.stopping = threading.Event()
        self.control_closed = threading.Event()
        self.retry_cleanup = threading.Event()
        self.phase = 'ready'
        self.phase_started = time.monotonic()

    def set_phase(self, phase):
        self.phase = phase
        self.phase_started = time.monotonic()
        print('Setup phase: ' + phase, file=sys.stderr, flush=True)

    def connection_info(self):
        with self.auth_lock:
            now = time.monotonic()
            self.tokens = {key: value for key, value in self.tokens.items() if value > now}
            token = secrets.token_urlsafe(32)
            self.tokens[token] = now + 300
        return {'origin': self.origin, 'workspace': str(self.workspace),
                'sessionDir': str(self.reviews),
                'url': self.origin + '/#token=' + token}

    def exchange_token(self, token):
        if not isinstance(token, str):
            return None
        with self.auth_lock:
            deadline = self.tokens.pop(token, 0)
            if deadline <= time.monotonic():
                return None
            cookie = secrets.token_urlsafe(32)
            self.cookies.add(cookie)
            return cookie

    def authenticated(self, cookie):
        with self.auth_lock:
            return cookie in self.cookies

    def control_loop(self):
        location = self.runtime / 'control.sock'
        location.unlink(missing_ok=True)
        with socket.socket(socket.AF_UNIX) as listener:
            listener.bind(str(location))
            os.chmod(location, 0o600)
            listener.listen(8)
            listener.settimeout(0.5)
            while not self.control_closed.is_set():
                try:
                    client, _ = listener.accept()
                except socket.timeout:
                    continue
                with client:
                    client.settimeout(2)
                    try:
                        request = json.loads(client.recv(4096))
                        operation = request.get('operation')
                        if operation == 'open':
                            result = ({'error': 'setup cleanup is still in progress; inspect nosh setup web-status'}
                                      if self.stopping.is_set() else self.connection_info())
                        elif operation == 'status':
                            result = {'origin': self.origin, 'workspace': str(self.workspace), 'running': True,
                                      'phase': self.phase, 'elapsedSeconds': int(time.monotonic() - self.phase_started)}
                        elif operation == 'stop':
                            result = {'stopping': True}
                            self.stopping.set()
                            self.retry_cleanup.set()
                        else:
                            result = {'error': 'unsupported control operation'}
                        client.sendall(json.dumps(result).encode() + b'\n')
                    except (ValueError, OSError):
                        pass
        location.unlink(missing_ok=True)


def serve(workspace, repo, image_id):
    from .web_backend import Backend
    os.umask(0o077)
    runtime = runtime_directory(workspace)
    lock_fd = os.open(runtime / 'lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        os.close(lock_fd)
        return 0
    private_directory(runtime / 'ui')
    backend = Backend(workspace, repo=repo)
    reviews = private_directory(backend.state_dir / 'review-sessions')
    app = Application(workspace, runtime, backend, reviews=reviews)
    os.environ['NOSH_SETUP_SESSION_DIR'] = str(reviews)
    os.environ['NOSH_SETUP_ORIGIN'] = app.origin
    for name in ('ui/ui.sock', 'container.id'):
        (runtime / name).unlink(missing_ok=True)
    process = None
    http_thread = None
    controller = None
    previous_signals = {}
    try:
        for signum in (signal.SIGTERM, signal.SIGINT):
            previous_signals[signum] = signal.signal(signum, lambda *_: app.stopping.set())
        process = subprocess.Popen(container_command(image_id, runtime, reviews, app.origin),
                                   stdin=subprocess.DEVNULL, start_new_session=True)
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            if app.stopping.is_set():
                return 0
            if process.poll() is not None:
                raise ValueError('setup UI container exited before readiness; see service.log')
            connection = UnixHTTPConnection(runtime / 'ui/ui.sock')
            connection.timeout = 2
            try:
                connection.request('GET', '/_setup/health')
                response = connection.getresponse()
                ready = response.status == 200
                if ready:
                    break
            except (OSError, http.client.HTTPException):
                pass
            finally:
                connection.close()
            time.sleep(0.2)
        else:
            raise ValueError('setup UI container did not become ready within 60 seconds')
        http_thread = threading.Thread(target=app.server.serve_forever, daemon=True)
        http_thread.start()
        controller = threading.Thread(target=app.control_loop, daemon=True)
        controller.start()
        while not app.stopping.wait(0.5):
            if process.poll() is not None:
                raise ValueError('setup UI container stopped unexpectedly')
    finally:
        app.stopping.set()
        if controller is None:
            controller = threading.Thread(target=app.control_loop, daemon=True)
            controller.start()
        try:
            app.set_phase('stopping_jobs')
            app.backend.shutdown()
            app.set_phase('stopping_ui')
            if http_thread:
                app.server.shutdown()
                http_thread.join(timeout=3)
            app.server.server_close()
            if process is not None:
                import re
                cid = runtime / 'container.id'
                if cid.exists():
                    container_id = cid.read_text().strip()
                    if re.fullmatch('[a-f0-9]{64}', container_id):
                        while True:
                            app.retry_cleanup.clear()
                            try:
                                stopped = subprocess.run(['docker', 'stop', '--time', '10', container_id],
                                                         stdout=subprocess.DEVNULL, timeout=20, check=False)
                                if stopped.returncode:
                                    inspected = docker_query(['docker', 'container', 'inspect', container_id],
                                                             capture_output=True, text=True)
                                    absent = inspected.returncode and any(
                                        message in inspected.stderr.lower()
                                        for message in ('no such container:', 'no such object:'))
                                    if not absent:
                                        raise ValueError('Docker could not stop the setup UI container')
                                if process.poll() is None:
                                    process.wait(timeout=20)
                                break
                            except (OSError, ValueError, subprocess.TimeoutExpired) as error:
                                app.set_phase('cleanup_failed')
                                print(f'{error}. Inspect docker inspect {container_id}; then retry '
                                      f'nosh setup web-stop --workdir {shlex.quote(str(workspace))}.',
                                      file=sys.stderr, flush=True)
                                app.retry_cleanup.wait()
                                app.set_phase('stopping_ui')
        finally:
            app.control_closed.set()
            if controller:
                controller.join(timeout=3)
            if process is not None and process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
            for name in ('ui/ui.sock', 'control.sock', 'container.id'):
                (runtime / name).unlink(missing_ok=True)
            os.close(lock_fd)
            for signum, handler in previous_signals.items():
                signal.signal(signum, handler)
    return 0


def _stop_for_restart(workspace):
    runtime = runtime_directory(workspace)
    descriptor = None
    requested = False
    try:
        descriptor = os.open(runtime / 'lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
        info = os.fstat(descriptor)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or info.st_nlink != 1 or info.st_mode & 0o077):
            raise ValueError('unsafe setup service lock')
        progress = Progress('Waiting for previous setup cleanup')
        deadline = time.monotonic() + RESTART_TIMEOUT_SECONDS
        while True:
            if requested and time.monotonic() - progress.last >= 5:
                try:
                    status = control(runtime, 'status', timeout=max(0.001, min(3, deadline - time.monotonic())))
                    progress.phase = 'Waiting for previous setup cleanup: ' + str(status.get('phase', 'cleanup'))
                except (OSError, ValueError):
                    pass
            progress.tick()
            if not requested:
                try:
                    response = control(runtime, 'stop', timeout=max(0.001, min(3, deadline - time.monotonic())))
                except (FileNotFoundError, ConnectionRefusedError):
                    # No listener is normal for a first launch. A busy lock may
                    # instead belong to a service still starting or cleaning up.
                    pass
                else:
                    if not isinstance(response, dict) or response.get('stopping') is not True:
                        raise ValueError('invalid setup stop acknowledgement')
                    requested = True
                    print('Stopping this workspace\'s setup service and active actions before restarting...',
                          file=sys.stderr, flush=True)
            try:
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise ValueError('setup service cleanup did not finish within 65 seconds') from None
                time.sleep(0.1)
    except (OSError, ValueError) as error:
        quoted_workspace = shlex.quote(str(workspace))
        quoted_log = shlex.quote(str(runtime / 'service.log'))
        progress = 'Shutdown was requested and may still be in progress.' if requested else 'Shutdown could not be confirmed.'
        raise ValueError(f'Cannot restart setup: {error}. {progress} No replacement service was started. '
                         f'Inspect the service with nosh setup web-status --workdir {quoted_workspace} '
                         f'and tail -n 80 {quoted_log}. After resolving the shutdown, '
                         f'retry nosh setup --workdir {quoted_workspace}.') from error
    finally:
        if descriptor is not None:
            os.close(descriptor)


def ensure_running(workspace, repo, *, restart=False):
    with launch_reservation(workspace):
        if restart:
            _stop_for_restart(workspace)
        return _ensure_running(workspace, repo)


def _ensure_running(workspace, repo):
    runtime = runtime_directory(workspace)
    try:
        return control(runtime, 'open')
    except (FileNotFoundError, ConnectionRefusedError):
        pass
    image_id = inspect_image(os.environ.get('NOSH_SETUP_UI_IMAGE', 'nosh-setup:latest'), repo)
    log_fd = os.open(runtime / 'service.log', os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600)
    try:
        process = subprocess.Popen([sys.executable, '-I', '-S', str(repo / 'scripts/nosh-setup-web.py'),
                                    '--serve', '--workdir', str(workspace), '--image-id', image_id],
                                   stdin=subprocess.DEVNULL, stdout=log_fd, stderr=log_fd,
                                   start_new_session=True, close_fds=True)
    finally:
        os.close(log_fd)
    progress = Progress('Waiting for setup readiness')
    deadline = time.monotonic() + 65
    while time.monotonic() < deadline:
        progress.tick()
        try:
            return control(runtime, 'open', timeout=max(0.001, min(3, deadline - time.monotonic())))
        except (FileNotFoundError, ConnectionRefusedError):
            if process.poll() is not None and process.returncode != 0:
                raise ValueError(f'setup service failed to start; inspect {runtime / "service.log"}')
            time.sleep(0.1)
    raise ValueError(f'setup readiness timed out after 65 seconds. Startup was requested and may still '
                     f'be in progress. Run nosh setup web-status --workdir {shlex.quote(str(workspace))} '
                     f'and tail -n 80 {shlex.quote(str(runtime / "service.log"))}; '
                     f'reconnect with nosh setup open --no-browser --workdir {shlex.quote(str(workspace))}.')


def main(argv=None):
    parser = argparse.ArgumentParser(description='Local Nosh setup web service')
    parser.add_argument('--workdir', default=os.getcwd())
    parser.add_argument('--connection-json', action='store_true')
    parser.add_argument('--no-browser', action='store_true')
    parser.add_argument('--status', action='store_true')
    parser.add_argument('--stop', action='store_true')
    parser.add_argument('--restart', action='store_true', help=argparse.SUPPRESS)
    parser.add_argument('--serve', action='store_true', help=argparse.SUPPRESS)
    parser.add_argument('--image-id', help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    workspace = Path(args.workdir).resolve(strict=True)
    if not workspace.is_dir():
        raise ValueError('workspace must be a directory')
    repo = Path(__file__).resolve().parents[3]
    if args.serve:
        return serve(workspace, repo, args.image_id)
    if args.status or args.stop:
        try:
            info = control(runtime_directory(workspace), 'stop' if args.stop else 'status')
        except (FileNotFoundError, ConnectionRefusedError):
            info = {'running': False, 'workspace': str(workspace)}
        print(json.dumps(info))
        return 0
    info = ensure_running(workspace, repo, restart=args.restart)
    if args.connection_json:
        print(json.dumps(info))
    else:
        print('Nosh setup (local access only): ' + info['url'], flush=True)
        if not args.no_browser:
            Progress('Opening setup in browser')
            open_browser(info['url'])
    return 0
