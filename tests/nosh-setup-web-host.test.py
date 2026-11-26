#!/usr/bin/env python3
"""Exercise the actual loopback HTTP boundary without Docker or UI packages."""
import http.client
import base64
from contextlib import contextmanager, redirect_stderr, redirect_stdout
import fcntl
import io
import json
import os
from pathlib import Path
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'lib'))
from nosh.setup.web_host import Application, container_command, inspect_image, private_directory
from nosh.setup import web_host


class Backend:
    def dispatch(self, method, path, body=None):
        return {'method': method, 'path': path, 'body': body}


class HostTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.app = Application(self.root, self.root, Backend())
        self.thread = threading.Thread(target=self.app.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.app.server.shutdown()
        self.app.server.server_close()
        self.thread.join()
        self.temp.cleanup()

    def request(self, method='GET', path='/api/setup/state', data=None, headers=None):
        client = http.client.HTTPConnection(self.app.host)
        client.request(method, path, json.dumps(data) if data is not None else None, headers or {})
        response = client.getresponse()
        result = response.status, json.loads(response.read()), dict(response.getheaders())
        client.close()
        return result

    def login(self):
        info = self.app.connection_info()
        token = info['url'].split('#token=')[1]
        status, _, headers = self.request('POST', '/api/setup/session', {'token': token}, {
            'Origin': self.app.origin, 'X-Nosh-Setup': '1'})
        self.assertEqual(status, 200)
        self.assertIn('HttpOnly', headers['Set-Cookie'])
        self.assertIn('SameSite=Strict', headers['Set-Cookie'])
        return headers['Set-Cookie'].split(';')[0], token

    def test_authentication_and_one_time_bootstrap(self):
        self.assertEqual(self.request()[0], 401)
        cookie, token = self.login()
        self.assertEqual(self.request(headers={'Cookie': cookie})[0], 200)
        self.assertEqual(self.request('POST', '/api/setup/session', {'token': token}, {
            'Origin': self.app.origin, 'X-Nosh-Setup': '1'})[0], 401)

    def test_exact_host_origin_and_csrf(self):
        cookie, _ = self.login()
        for headers in ({'Host': 'localhost:3000'}, {'Host': 'evil.example'},
                        {'X-Forwarded-Host': self.app.host}, {'Forwarded': 'host=localhost'},
                        {'Origin': 'https://evil.example'}, {'Sec-Fetch-Site': 'cross-site'}):
            self.assertEqual(self.request(headers={'Cookie': cookie, **headers})[0], 403)
        self.assertEqual(self.request('PUT', data={}, headers={'Cookie': cookie})[0], 403)
        self.assertEqual(self.request('PUT', data={}, headers={
            'Cookie': cookie, 'Origin': self.app.origin, 'X-Nosh-Setup': '1'})[0], 200)

    def test_expired_bootstrap_and_instance_isolation(self):
        info = self.app.connection_info()
        token = info['url'].split('#token=')[1]
        self.app.tokens[token] = 0
        self.assertIsNone(self.app.exchange_token(token))
        cookie, _ = self.login()
        other = Application(self.root, self.root, Backend())
        try:
            self.assertFalse(other.authenticated(cookie.split('=', 1)[1]))
        finally:
            other.server.server_close()

    def test_listener_is_ipv4_loopback(self):
        self.assertEqual(self.app.server.socket.family, socket.AF_INET)
        self.assertEqual(self.app.server.socket.getsockname()[0], '127.0.0.1')

    def test_websocket_authentication_replay_and_input(self):
        cookie, _ = self.login()
        received = threading.Event()
        messages = []

        class TerminalBackend:
            def dispatch(self, method, path, body=None):
                if method == 'POST':
                    messages.append(body)
                    received.set()
                    return {}
                return {'id': 'ab12', 'status': 'running', 'output': 'ready\r\n', 'cursor': 7}

        self.app.backend = TerminalBackend()
        headers = {'Cookie': cookie, 'Origin': 'http://evil.example', 'Upgrade': 'websocket'}
        self.assertEqual(self.request(path='/api/setup/jobs/ab12/terminal', headers=headers)[0], 403)
        client = socket.create_connection(self.app.server.socket.getsockname(), timeout=3)
        self.addCleanup(client.close)
        key = base64.b64encode(os.urandom(16)).decode()
        handshake = (f'GET /api/setup/jobs/ab12/terminal HTTP/1.1\r\nHost: {self.app.host}\r\n'
                     f'Origin: {self.app.origin}\r\nCookie: {cookie}\r\nUpgrade: websocket\r\n'
                     f'Connection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {key}\r\n\r\n')
        client.sendall(handshake.encode())
        stream = client.makefile('rb')
        self.addCleanup(stream.close)
        self.assertIn(b'101', stream.readline())
        while stream.readline() != b'\r\n':
            pass
        first, size = stream.read(2)
        self.assertEqual(first, 0x81)
        if size == 126:
            size = struct.unpack('!H', stream.read(2))[0]
        message = json.loads(stream.read(size))
        self.assertEqual(message['output'], 'ready\r\n')
        data = json.dumps({'type': 'input', 'data': 'hello\r'}).encode()
        mask = os.urandom(4)
        client.sendall(bytes([0x81, 0x80 | len(data)]) + mask +
                       bytes(value ^ mask[index % 4] for index, value in enumerate(data)))
        self.assertTrue(received.wait(2))
        self.assertEqual(messages, [{'data': 'hello\r'}])
        client.shutdown(socket.SHUT_RDWR)

    def test_runtime_directory_rejects_symlink_or_open_permissions(self):
        target = self.root / 'target'
        target.mkdir(mode=0o700)
        link = self.root / 'link'
        link.symlink_to(target)
        with self.assertRaises(ValueError):
            private_directory(link)
        target.chmod(0o755)
        with self.assertRaises(ValueError):
            private_directory(target)

    def test_container_has_no_network_or_authority_mounts(self):
        command = container_command('sha256:' + 'a' * 64, self.root, self.root / 'reviews', self.app.origin)
        self.assertEqual(command[command.index('--network') + 1], 'none')
        self.assertEqual(command[command.index('--pull') + 1], 'never')
        self.assertNotIn('--privileged', command)
        self.assertNotIn('--publish', command)
        self.assertNotIn('docker.sock', ' '.join(command))
        self.assertNotIn('guard.sock', ' '.join(command))
        self.assertEqual(command.count('--mount'), 2)

    def test_review_save_reports_host_publication_failure(self):
        cookie, _ = self.login()
        identifier = 'a' * 64
        with patch('nosh.setup.web_host.UnixHTTPConnection') as connection, \
                patch('nosh.setup.web_reviews.sync_review', side_effect=ValueError('snapshot changed')) as sync:
            connection.return_value.getresponse.return_value.status = 200
            status, body, _ = self.request('POST', '/api/tool-review?session=' + identifier, {}, {
                'Cookie': cookie, 'Origin': self.app.origin, 'X-Nosh-Setup': '1',
                'X-Nosh-Setup-Authenticated': 'forged'})
            self.assertEqual(status, 422)
            self.assertIn('snapshot changed', body['error'])
            sync.assert_called_once_with(identifier, root=self.app.reviews)
            forwarded = connection.return_value.request.call_args.kwargs['headers']
            self.assertEqual(forwarded['X-Nosh-Setup-Authenticated'], '1')
            connection.return_value.close.assert_called_once()

    def test_missing_docker_is_reported_without_acquisition(self):
        with patch('nosh.setup.web_host.shutil.which', return_value=None), \
                patch('nosh.setup.web_host.subprocess.run') as run:
            with self.assertRaisesRegex(ValueError, 'Docker is missing'):
                inspect_image('nosh-setup:latest')
            run.assert_not_called()


class WaitDiagnosticsTests(unittest.TestCase):
    def test_docker_timeout_is_actionable(self):
        with patch.object(web_host.subprocess, 'run', side_effect=subprocess.TimeoutExpired('docker', 10)):
            with self.assertRaisesRegex(ValueError, '10 seconds.*docker info'):
                web_host.docker_query(['docker', 'image', 'inspect', 'setup'])

    def test_browser_failure_preserves_ready_service(self):
        output = io.StringIO()
        with patch.object(web_host.webbrowser, 'open', side_effect=OSError('unavailable')), redirect_stderr(output):
            web_host.open_browser('http://127.0.0.1:1234/#token=private')
        self.assertIn('Setup is ready', output.getvalue())
        self.assertNotIn('#token=private', output.getvalue())

    def test_blocked_browser_returns_without_waiting_for_opener(self):
        release = threading.Event()
        finished = threading.Event()
        def blocked(url):
            release.wait(2)
            finished.set()
        try:
            with patch.object(web_host.webbrowser, 'open', side_effect=blocked), \
                    patch.object(web_host, 'BROWSER_TIMEOUT_SECONDS', 0.01), redirect_stderr(io.StringIO()) as output:
                web_host.open_browser('http://127.0.0.1:1234/')
                self.assertFalse(finished.is_set())
                self.assertIn('Setup is ready', output.getvalue())
        finally:
            release.set()
            self.assertTrue(finished.wait(2))

    def test_progress_uses_stderr_at_five_second_intervals(self):
        output = io.StringIO()
        with patch.object(web_host.time, 'monotonic', side_effect=[0, 4, 5, 6, 10]), redirect_stderr(output):
            progress = web_host.Progress('Waiting')
            for _ in range(4):
                progress.tick()
        self.assertEqual(len(output.getvalue().splitlines()), 3)

    def test_status_remains_available_during_cleanup(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            app = Application(root, root, Backend())
            controller = threading.Thread(target=app.control_loop)
            controller.start()
            try:
                import time
                deadline = time.monotonic() + 2
                while not (root / 'control.sock').exists() and time.monotonic() < deadline:
                    time.sleep(0.01)
                self.assertTrue(web_host.control(root, 'stop')['stopping'])
                app.set_phase('stopping_jobs')
                status = web_host.control(root, 'status')
                self.assertEqual(status['phase'], 'stopping_jobs')
                self.assertGreaterEqual(status['elapsedSeconds'], 0)
                with self.assertRaisesRegex(ValueError, 'cleanup'):
                    web_host.control(root, 'open')
                self.assertTrue(web_host.control(root, 'stop')['stopping'])
            finally:
                app.control_closed.set()
                controller.join(timeout=3)
                app.server.server_close()


class ImageBuildTests(unittest.TestCase):
    def probe(self, results, image='nosh-setup:latest'):
        repo = Path(__file__).resolve().parents[1]
        with patch.dict(os.environ, {'DOCKER_HOST': 'unix:///var/run/docker.sock'}), \
                patch.object(web_host.shutil, 'which', return_value='/bin/docker'), \
                patch.object(web_host.subprocess, 'run', side_effect=results) as run:
            result = inspect_image(image, repo)
            return result, run.call_args_list

    def valid(self):
        return subprocess.CompletedProcess([], 0, json.dumps([{
            'Id': 'sha256:' + 'a' * 64,
            'Config': {'Labels': {'io.notty.setup.ui-abi': '1'}}}]), '')

    def missing(self):
        return subprocess.CompletedProcess([], 1, '', 'Error: No such image: missing')

    def test_existing_image_skips_build(self):
        result, calls = self.probe([self.valid()])
        self.assertEqual(result, 'sha256:' + 'a' * 64)
        self.assertEqual(len(calls), 1)

    def test_missing_tags_build_and_reinspect(self):
        for tag in ('nosh-setup:latest', 'custom/setup:test'):
            with self.subTest(tag=tag):
                result, calls = self.probe([self.missing(), self.valid(), self.valid(), self.valid()], tag)
                self.assertEqual(result, 'sha256:' + 'a' * 64)
                build = calls[2]
                self.assertEqual(build.kwargs['env']['NOSH_SETUP_UI_IMAGE'], tag)
                self.assertEqual(build.kwargs['stdout'], sys.stderr)
                self.assertEqual(build.kwargs['cwd'], Path(__file__).resolve().parents[1])
                self.assertEqual(calls[3].args[0], ['docker', 'image', 'inspect', tag])

    def test_build_failure_stops(self):
        with self.assertRaisesRegex(ValueError, 'build failed'):
            self.probe([self.missing(), self.valid(), subprocess.CompletedProcess([], 1)])

    def test_post_build_missing_does_not_retry(self):
        with self.assertRaisesRegex(ValueError, 'is missing'):
            self.probe([self.missing(), self.valid(), self.valid(), self.missing()])

    def test_daemon_errors_do_not_build(self):
        with self.assertRaisesRegex(ValueError, 'cannot inspect'):
            self.probe([subprocess.CompletedProcess([], 1, '', 'permission denied')])
        with self.assertRaisesRegex(ValueError, 'cannot access'):
            self.probe([self.missing(), subprocess.CompletedProcess([], 1, '', 'unavailable')])

    def test_missing_digest_does_not_build(self):
        with self.assertRaisesRegex(ValueError, 'pinned image'):
            self.probe([self.missing()], 'repo@sha256:' + 'a' * 64)


class StartupLifecycleTests(unittest.TestCase):
    def exercise_startup(self, *, abort, cleanup_failure=False):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            runtime = root / 'runtime'
            runtime.mkdir(mode=0o700)
            workspace = root / 'workspace'
            workspace.mkdir()
            container_id = 'c' * 64
            handlers = {}
            stopped = []

            class Process:
                returncode = None if abort else 1

                def poll(self):
                    return self.returncode

                def wait(self, timeout=None):
                    self.returncode = 0 if self.returncode is None else self.returncode
                    return self.returncode

                def terminate(self):
                    self.returncode = -signal.SIGTERM

                def kill(self):
                    self.returncode = -signal.SIGKILL

            class JobBackend:
                state_dir = root / 'jobs'

                def shutdown(self):
                    stopped.append('jobs')

            def launch(*_args, **_kwargs):
                (runtime / 'container.id').write_text(container_id)
                if abort:
                    # A shutdown request while docker run is starting must be
                    # handled before the UI socket becomes ready.
                    handlers[signal.SIGTERM](signal.SIGTERM, None)
                return Process()

            def set_handler(signum, handler):
                previous = handlers.get(signum, signal.SIG_DFL)
                handlers[signum] = handler
                return previous

            original_phase = Application.set_phase
            def phase(app, value):
                original_phase(app, value)
                if value == 'cleanup_failed':
                    self.assertEqual((runtime / 'container.id').read_text(), container_id)
                    with (runtime / 'lock').open('r') as lock:
                        with self.assertRaises(BlockingIOError):
                            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    app.retry_cleanup.set()

            previous_umask = os.umask(0o077)
            try:
                with patch.dict(os.environ, {}), \
                        patch.object(web_host, 'runtime_directory', return_value=runtime), \
                        patch('nosh.setup.web_backend.Backend', return_value=JobBackend()), \
                        patch.object(web_host.signal, 'signal', side_effect=set_handler), \
                        patch.object(web_host.subprocess, 'Popen', side_effect=launch), \
                        patch.object(Application, 'set_phase', phase), \
                        patch.object(web_host.subprocess, 'run', side_effect=([subprocess.TimeoutExpired('docker', 20)] if cleanup_failure else []) + [subprocess.CompletedProcess([], 0)]) as run, \
                        patch.object(web_host, 'UnixHTTPConnection') as connection:
                    if abort:
                        self.assertEqual(web_host.serve(workspace, root, 'sha256:' + 'a' * 64), 0)
                    else:
                        with self.assertRaisesRegex(ValueError, 'exited before readiness'):
                            web_host.serve(workspace, root, 'sha256:' + 'a' * 64)
                    connection.assert_not_called()
                    self.assertEqual(run.call_count, 2 if cleanup_failure else 1)
                run.assert_called_with(['docker', 'stop', '--time', '10', container_id],
                                                stdout=subprocess.DEVNULL, timeout=20, check=False)
                self.assertEqual(stopped, ['jobs'])
                self.assertFalse((runtime / 'container.id').exists())
                self.assertEqual(handlers, {signal.SIGTERM: signal.SIG_DFL, signal.SIGINT: signal.SIG_DFL})
                with (runtime / 'lock').open('r') as lock:
                    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            finally:
                os.umask(previous_umask)

    def test_failed_cleanup_retains_ownership_until_retry(self):
        self.exercise_startup(abort=True, cleanup_failure=True)

    def test_shutdown_during_readiness_stops_container_and_releases_lock(self):
        self.exercise_startup(abort=True)

    def test_early_docker_client_exit_still_stops_owned_container(self):
        self.exercise_startup(abort=False)


class RestartLifecycleTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.workspace = self.root / 'workspace'
        self.workspace.mkdir()
        self.runtime = self.root / 'runtime'
        self.runtime.mkdir(mode=0o700)
        self.reserved = False
        self.reservation_count = 0

        @contextmanager
        def reservation(workspace):
            self.assertEqual(workspace, self.workspace)
            self.assertFalse(self.reserved)
            self.reservation_count += 1
            self.reserved = True
            try:
                yield
            finally:
                self.reserved = False

        for target, value in (('runtime_directory', lambda workspace: self.runtime),
                              ('launch_reservation', reservation)):
            patched = patch.object(web_host, target, value)
            patched.start()
            self.addCleanup(patched.stop)

    def lock_service(self):
        descriptor = os.open(self.runtime / 'lock', os.O_CREAT | os.O_RDWR, 0o600)
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        self.addCleanup(os.close, descriptor)
        return descriptor

    def test_first_start_accepts_missing_or_stale_control_socket(self):
        for missing in (FileNotFoundError(), ConnectionRefusedError()):
            with self.subTest(missing=type(missing).__name__), \
                    patch.object(web_host, 'control', side_effect=missing) as control, \
                    patch.object(web_host, '_ensure_running', return_value={'url': 'new'}) as launch:
                self.assertEqual(web_host.ensure_running(self.workspace, self.root, restart=True), {'url': 'new'})
                self.assertEqual(control.call_args.args, (self.runtime, 'stop'))
                launch.assert_called_once_with(self.workspace, self.root)
                self.assertFalse(self.reserved)

    def test_reconnect_does_not_request_stop(self):
        with patch.object(web_host, 'control') as control, \
                patch.object(web_host, '_ensure_running', return_value={'url': 'existing'}) as launch:
            self.assertEqual(web_host.ensure_running(self.workspace, self.root), {'url': 'existing'})
            control.assert_not_called()
            launch.assert_called_once_with(self.workspace, self.root)
        self.assertEqual(self.reservation_count, 1)

    def test_restart_waits_for_service_lock_release_after_stop_acknowledgement(self):
        descriptor = self.lock_service()
        acknowledged = threading.Event()
        launched = threading.Event()
        outcomes = []

        def control(runtime, operation, **kwargs):
            self.assertEqual((runtime, operation), (self.runtime, 'stop'))
            self.assertTrue(self.reserved)
            acknowledged.set()
            return {'stopping': True}

        def launch(workspace, repo):
            self.assertTrue(self.reserved)
            # A stop response alone must not permit replacement. The old
            # service owns this flock through job and container cleanup.
            with (self.runtime / 'lock').open('r') as lock:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            launched.set()
            return {'url': 'replacement'}

        def restart():
            try:
                outcomes.append(web_host.ensure_running(self.workspace, self.root, restart=True))
            except BaseException as error:
                outcomes.append(error)

        stderr = io.StringIO()
        with patch.object(web_host, 'control', side_effect=control) as stopped, \
                patch.object(web_host, '_ensure_running', side_effect=launch), redirect_stderr(stderr):
            thread = threading.Thread(target=restart)
            thread.start()
            try:
                self.assertTrue(acknowledged.wait(2))
                self.assertFalse(launched.wait(0.15))
            finally:
                fcntl.flock(descriptor, fcntl.LOCK_UN)
                thread.join(timeout=2)
            self.assertFalse(thread.is_alive())
            stopped.assert_called_once_with(self.runtime, 'stop', timeout=3)
        self.assertEqual(outcomes, [{'url': 'replacement'}])
        self.assertIn('active actions', stderr.getvalue())
        self.assertEqual(self.reservation_count, 1)

    def test_busy_service_without_listener_is_stopped_when_listener_appears(self):
        descriptor = self.lock_service()
        calls = []

        def control(runtime, operation, **kwargs):
            calls.append((runtime, operation))
            if len(calls) == 1:
                raise FileNotFoundError()
            fcntl.flock(descriptor, fcntl.LOCK_UN)
            return {'stopping': True}

        with patch.object(web_host, 'control', side_effect=control), \
                patch.object(web_host, '_ensure_running', return_value={'url': 'new'}) as launch, \
                redirect_stderr(io.StringIO()):
            self.assertEqual(web_host.ensure_running(self.workspace, self.root, restart=True), {'url': 'new'})
            launch.assert_called_once()
        self.assertEqual(calls, [(self.runtime, 'stop'), (self.runtime, 'stop')])

    def test_stop_errors_and_invalid_acknowledgement_do_not_launch_replacement(self):
        for result in (PermissionError('denied'), TimeoutError('unresponsive'), ValueError('invalid response'), {}):
            with self.subTest(result=result), \
                    patch.object(web_host, 'control', side_effect=[result]), \
                    patch.object(web_host, '_ensure_running') as launch:
                with self.assertRaisesRegex(ValueError, 'No replacement service was started') as error:
                    web_host.ensure_running(self.workspace, self.root, restart=True)
                self.assertIn('nosh setup web-status --workdir', str(error.exception))
                self.assertIn('tail -n 80', str(error.exception))
                launch.assert_not_called()
                self.assertFalse(self.reserved)

    def test_cleanup_timeout_keeps_replacement_stopped(self):
        self.lock_service()
        with patch.object(web_host, 'control', return_value={'stopping': True}) as control, \
                patch.object(web_host, '_ensure_running') as launch, \
                patch.object(web_host, 'RESTART_TIMEOUT_SECONDS', 0), redirect_stderr(io.StringIO()):
            with self.assertRaisesRegex(ValueError, 'cleanup did not finish') as error:
                web_host.ensure_running(self.workspace, self.root, restart=True)
            self.assertIn('Shutdown was requested', str(error.exception))
            self.assertIn('No replacement service was started', str(error.exception))
            launch.assert_not_called()
            control.assert_called_once()

    def test_restart_does_not_contact_another_workspace(self):
        other_workspace = self.root / 'other-workspace'
        other_workspace.mkdir()
        other_runtime = self.root / 'other-runtime'
        other_runtime.mkdir(mode=0o700)
        paths = {self.workspace: self.runtime, other_workspace: other_runtime}
        with patch.object(web_host, 'runtime_directory', side_effect=paths.__getitem__) as directory, \
                patch.object(web_host, 'control', side_effect=FileNotFoundError()) as control, \
                patch.object(web_host, '_ensure_running', return_value={'url': 'new'}):
            web_host.ensure_running(self.workspace, self.root, restart=True)
            directory.assert_called_once_with(self.workspace)
            self.assertEqual(control.call_args.args, (self.runtime, 'stop'))
        self.assertEqual(list(other_runtime.iterdir()), [])

    def test_internal_restart_flag_is_forwarded_without_changing_explicit_stop(self):
        with patch.object(web_host, 'ensure_running', return_value={'url': 'new'}) as ensure, \
                patch.object(web_host, 'control', return_value={'stopping': True}) as control, \
                redirect_stdout(io.StringIO()):
            self.assertEqual(web_host.main(['--workdir', str(self.workspace), '--restart', '--no-browser']), 0)
            self.assertTrue(ensure.call_args.kwargs['restart'])
            self.assertEqual(web_host.main(['--workdir', str(self.workspace), '--stop']), 0)
            self.assertEqual(ensure.call_count, 1)
            self.assertEqual(control.call_args.args, (self.runtime, 'stop'))


if __name__ == '__main__':
    unittest.main()
