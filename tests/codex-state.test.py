import importlib.util
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import contextlib
import io
import shlex
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts/qemu'))
import session
codex = session.codex


class CodexStateTests(unittest.TestCase):
    def test_worker_stage_events_and_result_in_one_pipe_read(self):
        from types import SimpleNamespace
        reader, writer = os.pipe()
        with os.fdopen(reader, 'rb', buffering=0) as stream:
            try:
                os.write(writer, (json.dumps({'event': 'stage', 'stage': 'verifying live container mounts'}) + '\n' +
                                  json.dumps({'status': 0, 'error': '', 'container': 'a' * 64}) + '\n').encode())
                with contextlib.redirect_stderr(io.StringIO()) as stderr:
                    result = codex.read_launch_result(SimpleNamespace(stdout=stream))
                self.assertEqual(result['container'], 'a' * 64)
                self.assertIn('verifying live container mounts', stderr.getvalue())
            finally:
                os.close(writer)

    def test_worker_eof_explains_unknown_container_state(self):
        from types import SimpleNamespace
        reader, writer = os.pipe()
        os.close(writer)
        with os.fdopen(reader, 'rb', buffering=0) as stream:
            with self.assertRaisesRegex(ValueError, 'container state is unknown'):
                codex.read_launch_result(SimpleNamespace(stdout=stream))

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='nosh-codex-test-')
        self.addCleanup(self.temp.cleanup)
        self.home = Path(self.temp.name)
        self.profile = self.home / '.codex'
        self.work = self.home / 'project'
        self.profile.mkdir(mode=0o700)
        self.work.mkdir(mode=0o700)
        (self.profile / 'history.jsonl').write_text('{"fixture":true}\n')
        (self.profile / 'auth.json').write_text('{"fixture":"not-a-real-token"}\n')

    def policy(self, modes=None):
        return codex.policy(self.home, self.profile, self.work, modes or {})










    def test_extra_alias_cannot_replace_the_declared_profile(self):
        result = self.policy()
        binds = [f"{r['source']}:{r['target']}:{r['mode']}" for r in result['resources']]
        codex.validate_binds(result, [*binds, f'{self.work}:{self.work}:rw'])
        with self.assertRaisesRegex(ValueError, 'aliases'):
            codex.validate_binds(result, [f'{self.profile}:/alternate:rw'])
        with self.assertRaisesRegex(ValueError, 'overlaps'):
            codex.validate_binds(result, [f'{self.work}:{self.home}/.codex:rw'])


    def test_backing_topology_rejects_bind_aliases_and_nested_exports(self):
        from nosh import codex_resources as resources
        alias = self.home / 'alias'
        alias.mkdir()
        root = {'device': '8:1', 'root': Path('/'), 'mountpoint': Path('/'), 'filesystem': 'ext4'}
        def bind(target):
            return {'device': '8:1', 'root': self.profile, 'mountpoint': target, 'filesystem': 'ext4'}
        expected = self.policy()
        with mock.patch.object(resources, 'mount_topology', return_value=[root, bind(alias)]):
            with self.assertRaisesRegex(ValueError, 'alias'):
                codex.policy(self.home, self.profile, alias, {})
            with self.assertRaisesRegex(ValueError, 'aliases'):
                codex.validate_binds(expected, [f'{alias}:/alternate:rw'])
        with mock.patch.object(resources, 'mount_topology', return_value=[root, bind(self.work / 'nested')]):
            with self.assertRaisesRegex(ValueError, 'alias'):
                self.policy()

    def test_profile_lock_uses_inode_identity_instead_of_alias_path(self):
        alias = self.home / 'alias'
        alias.mkdir()
        original_stat = Path.stat
        def stat_alias(path, *args, **kwargs):
            return original_stat(self.profile if path == alias else path, *args, **kwargs)
        lock = codex.ProfileLock(self.profile, 'first')
        try:
            with mock.patch.object(Path, 'stat', autospec=True, side_effect=stat_alias):
                peer = codex.ProfileLock(alias, 'alias')
                try:
                    self.assertEqual(os.fstat(lock.fd).st_ino, os.fstat(peer.fd).st_ino)
                finally:
                    peer.close()
        finally:
            lock.close()

    def test_profile_lease_does_not_scan_host_or_container_writers(self):
        with mock.patch.object(Path, 'iterdir', side_effect=AssertionError('process scan')), \
                mock.patch.object(codex.subprocess, 'run', side_effect=AssertionError('container scan')):
            lock = codex.ProfileLock(self.profile, 'collaborator')
            lock.close()





    def test_shared_lease_across_processes_and_release(self):
        lock = codex.ProfileLock(self.profile, 'test')
        command = [sys.executable, str(ROOT / 'scripts/codex-state.py'), 'lease', '--codex-home', str(self.profile)]
        result = subprocess.run(command, input='', text=True, capture_output=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout.strip(), 'locked')
        self.assertEqual(result.stderr, '')
        lock.close()
        result = subprocess.run(command, input='', text=True, capture_output=True)
        self.assertEqual(result.stdout.strip(), 'locked')

    def test_failed_admission_still_stops_workload_when_caller_pipe_closed(self):
        self.policy()
        from types import SimpleNamespace
        args = SimpleNamespace(worker=True, codex_home=str(self.profile), home=str(self.home),
                               uid=os.getuid(), workspace=str(self.work), target_home=str(self.home),
                               generation=None, argv=['docker', 'run', 'fixture'])
        created = 'a' * 64
        with mock.patch.object(codex, 'ProfileLock') as lock, \
                mock.patch.object(codex.subprocess, 'run', return_value=SimpleNamespace(
                    returncode=0, stdout=created, stderr='')), \
                mock.patch.object(codex, '_inspect_container', return_value={'Id': created}), \
                mock.patch.object(codex, 'verify_container', side_effect=ValueError('bad mounts')), \
                mock.patch.object(codex, '_stop_protected_container') as stop, \
                mock.patch.object(codex, 'wait_container') as wait, \
                mock.patch('builtins.print', side_effect=BrokenPipeError):
            self.assertEqual(codex.launch(args), 2)
        stop.assert_called_once_with(created)
        wait.assert_called_once()
        lock.return_value.close.assert_called_once()

    def test_resource_gate_preserves_image_argv_and_verifies_before_release(self):
        from nosh import codex_launch
        calls = []
        def docker(*arguments):
            calls.append(arguments)
            if arguments[:2] == ('image', 'inspect'):
                return json.dumps([{'Config': {'Entrypoint': ['/bin/example-entry'],
                                               'Cmd': ['default arg'], 'Env': ['TERM=xterm-256color']}}])
            if arguments[0] == 'create':
                return 'a' * 64
            if arguments[0] == 'inspect':
                return json.dumps([{'Id': 'a' * 64}])
            return ''
        def verify(*arguments):
            self.assertFalse(any(call[0] == 'exec' for call in calls))
            calls.append(('verified',))
        with mock.patch.object(codex_launch, 'verify_container', side_effect=verify):
            result = codex_launch.gated_launch(['run', '-d', '--name', 'fixture', 'image'], self.work, docker)
        self.assertEqual(result, 'a' * 64)
        create = next(call for call in calls if call[0] == 'create')
        self.assertEqual(create[-2:], ('/bin/example-entry', 'default arg'))
        self.assertIn('/run:rw,nosuid,nodev,noexec,size=67108864,mode=0755', create)
        self.assertIn('--no-healthcheck', create)
        self.assertIn('io.notty.codex.release-gate=1', create)
        self.assertEqual([call[0] for call in calls][-3:], ['inspect', 'verified', 'exec'])

    def test_resource_gate_never_releases_failed_verification(self):
        from nosh import codex_launch
        calls = []
        def docker(*arguments):
            calls.append(arguments)
            if arguments[:2] == ('image', 'inspect'):
                return json.dumps([{'Config': {'Cmd': ['/bin/bash']}}])
            if arguments[0] == 'create':
                return 'a' * 64
            if arguments[0] == 'inspect':
                return json.dumps([{'Id': 'a' * 64}])
            return ''
        with mock.patch.object(codex_launch, 'verify_container', side_effect=ValueError('bad mounts')):
            with self.assertRaisesRegex(ValueError, 'bad mounts'):
                codex_launch.gated_launch(['run', '--name', 'fixture', 'image'], self.work, docker)
        self.assertFalse(any(call[0] == 'exec' for call in calls))
        self.assertEqual(calls[-1], ('rm', '--force', 'a' * 64))

    def test_resource_gate_rejects_early_execution_and_marker_overrides(self):
        from nosh import codex_launch
        for options in (['--env', 'BASH_ENV=/workspace/early.sh'],
                        ['--cap-add', 'SYS_ADMIN'], ['--privileged'],
                        ['--cap-add', 'DAC_READ_SEARCH'], ['--cap-add', 'SYS_MODULE'],
                        ['--tmpfs', '/run:rw'], ['-v', '/tmp:/run/nosh-tool-policy-ready:rw']):
            calls = []
            def docker(*arguments):
                calls.append(arguments)
                return json.dumps([{'Config': {'Cmd': ['/bin/bash']}}])
            with self.subTest(options=options), self.assertRaises(ValueError):
                codex_launch.gated_launch(['run', *options, 'image'], self.work, docker)
            self.assertFalse(any(call[0] == 'create' for call in calls))

    def test_resource_gate_rejects_administration_sources_at_unrelated_destinations(self):
        from nosh import codex_launch
        endpoint = self.home / 'administration.sock'
        with socket.socket(socket.AF_UNIX) as connection:
            connection.bind(str(endpoint))
            for source in (endpoint, Path('/proc')):
                calls = []
                def docker(*arguments):
                    calls.append(arguments)
                    return json.dumps([{'Config': {'Cmd': ['/bin/bash']}}])
                with self.subTest(source=source), self.assertRaisesRegex(ValueError, 'sources'):
                    codex_launch.gated_launch(['run', '-v', f'{source}:/tmp/admin:rw', 'image'],
                                             self.work, docker)
                self.assertFalse(any(call[0] == 'create' for call in calls))

    def test_detached_container_lease_survives_launcher_exit(self):
        binary = self.home / 'bin'
        binary.mkdir()
        marker = self.home / 'running'
        self.addCleanup(lambda: marker.unlink(missing_ok=True))
        worker_file = self.home / 'worker.pid'
        def cleanup_worker():
            marker.unlink(missing_ok=True)
            try:
                pid = int(worker_file.read_text())
                command = Path(f'/proc/{pid}/cmdline').read_bytes().split(b'\0')
                # Only terminate this fixture's detached helper, never a
                # workload or an unrelated process that reused the PID.
                if (b'--worker' in command and os.fsencode(self.profile) in command
                        and os.fsencode(ROOT / 'scripts/codex-state.py') in command):
                    os.kill(pid, signal.SIGTERM)
            except (FileNotFoundError, ProcessLookupError, ValueError):
                pass
        self.addCleanup(cleanup_worker)
        docker = binary / 'docker'
        docker.write_text('#!' + sys.executable + '\n' + """
import json, os, pathlib, sys, time
marker = pathlib.Path(os.environ['FIXTURE_RUNNING'])
args = sys.argv[1:]
if args[0] == 'ps':
    pass
elif args[0] == 'run':
    marker.touch()
    (marker.parent / 'worker.pid').write_text(str(os.getppid()))
    print('a' * 64)
elif args[0] == 'inspect':
    if '--format' in args:
        print('a' * 64 if args[2] == '{{.Id}}' else ('true' if marker.exists() else 'false'))
    else:
        policy = json.loads(os.environ['FIXTURE_POLICY'])
        labels = {'version': '3', 'profile': policy['codex'], 'target-home': policy['target_home'],
                  'generation': policy['generation'], 'resources': 'ro,rw,rw'}
        print(json.dumps([{'Id': 'a' * 64, 'Config': {'Labels': {
            'io.notty.codex.' + key: value for key, value in labels.items()}},
            'State': {'Running': marker.exists(), 'Pid': os.getppid()},
            'Mounts': [{'Type': 'bind', 'Source': r['source'], 'Destination': r['target'],
                        'RW': r['mode'] == 'rw'} for r in policy['resources']]}]))
elif args[0] == 'stop':
    marker.unlink(missing_ok=True)
elif args[0] == 'wait':
    while marker.exists():
        time.sleep(.02)
""")
        docker.chmod(0o700)
        environment = {**os.environ, 'PATH': str(binary) + ':' + os.environ['PATH'],
                       'FIXTURE_RUNNING': str(marker), 'FIXTURE_POLICY': json.dumps(self.policy())}
        result = subprocess.run([sys.executable, str(ROOT / 'scripts/codex-state.py'), 'launch',
                                 '--home', str(self.home), '--workspace', str(self.work),
                                 '--codex-home', str(self.profile), '--', 'docker', 'run', 'fixture'],
                                env=environment, capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), 'a' * 64)
        peer = codex.ProfileLock(self.profile, 'collaborator')
        peer.close()
        # Shared profile content can change without stopping the container.
        (self.profile / 'auth.json').write_text('new synthetic credential')
        time.sleep(1.2)
        self.assertTrue(marker.exists())
        marker.unlink()
        deadline = time.monotonic() + 5
        while True:
            try:
                lock = codex.ProfileLock(self.profile, 'after-exit')
                lock.close()
                break
            except ValueError:
                if time.monotonic() > deadline:
                    raise
                time.sleep(.02)

    def test_exports_share_profile_without_copying_inputs_or_exporting_home(self):
        config = dict(self.policy(), repository=str(ROOT), resourcePolicy=self.policy())
        exports, repo = session.exports_for(config)
        self.assertEqual(exports[0]['source'], exports[0]['target'])
        self.assertEqual(exports[1]['source'], str(self.profile))
        self.assertFalse(exports[1].get('readonly', False))
        self.assertFalse(any(e['source'] == str(self.home) or e['tag'] == 'codex-inputs' for e in exports))
        projected = session.projected_profile(config, exports, '/home/agent')
        self.assertIn({'source': '/run/nosh-codex-state', 'target': '/home/agent/.codex',
                       'mode': 'rw', 'required': True}, projected['mounts'])

    def test_qemu_uses_shared_memory_and_scoped_exports(self):
        config = dict(self.policy(), repository=str(ROOT), uid=os.getuid(), gid=os.getgid(),
                      resourcePolicy=self.policy())
        args = session.parse_args(['start', '--accel', 'tcg'])
        guest = session.SessionGuest(args, {}, self.home, self.work, config)
        guest.port = 2222
        command = guest.qemu_command()
        self.assertIn('q35,memory-backend=sharedmem', command)
        self.assertTrue(any('memory-backend-memfd' in arg and 'share=on' in arg for arg in command))
        self.assertEqual(sum('vhost-user-fs-pci' in arg for arg in command), len(guest.exports))
        self.assertEqual(guest.paths['disk'], self.home / 'guest.qcow2')

    def test_session_defaults_to_start(self):
        self.assertEqual(session.parse_args([]).command, 'start')
        self.assertEqual(session.parse_args(['--detach']).command, 'start')
        self.assertEqual(session.parse_args(['status']).command, 'status')

    def test_start_reuses_running_session(self):
        state = self.home / 'state' / 'project-qemu'
        state.mkdir(parents=True, mode=0o700)
        planned = codex.policy(self.home, self.profile, self.work, target_home=str(session.GUEST_HOME))
        config = dict(planned, repository=str(ROOT), resourcePolicy=planned)
        from nosh.setup import host
        config['workspaceIdentity'] = host.workspace_identity(self.work)
        session.write_json(state / 'session.json', config)
        args = ['--state-dir', str(state.parent), '--workdir', str(self.work)]
        current = dict(status='running', runtime=str(self.home / 'runtime'), port=2222)
        with mock.patch.object(session, 'live_status', return_value=current), \
                mock.patch.object(session, 'preflight') as preflight, \
                mock.patch.object(session, 'state_lock') as lock, \
                mock.patch.object(session.subprocess, 'call', return_value=0) as attach:
            self.assertEqual(session.main(args), 0)
            self.assertIn('-tt', attach.call_args.args[0])
            remote = shlex.split(attach.call_args.args[0][-1])
            self.assertEqual(remote[:3], ['docker', 'exec', '-it'])
            self.assertIn('nosh-qemu-codex', remote)
            self.assertEqual(remote[-1], '/bin/bash')
            attach.reset_mock()
            self.assertEqual(session.main(args + ['--detach']), 0)
            attach.assert_not_called()
            preflight.assert_not_called()
            lock.assert_not_called()

    def test_reset_preserves_history_and_refuses_unknown_content(self):
        state = self.home / 'state' / 'fixture'
        state.mkdir(parents=True, mode=0o700)
        (state / 'session.json').write_text('{}')
        (state / 'guest.qcow2').write_text('fixture')
        (state / 'unexpected').write_text('preserve')
        args = ['reset', '--state-dir', str(state.parent), '--name', 'fixture']
        with self.assertRaisesRegex(ValueError, 'unmanaged'):
            session.main(args)
        (state / 'unexpected').unlink()
        session.main(args)
        self.assertTrue((self.profile / 'history.jsonl').exists())
        self.assertEqual([p.name for p in state.iterdir()], ['session.lock'])


if __name__ == '__main__':
    unittest.main()
