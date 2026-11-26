#!/usr/bin/env python3
"""Fixture-only lifecycle and namespace checks; never contacts Docker."""
import json
import contextlib
import io
import importlib.util
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import socket
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'lib'))
from nosh import runtime_pair as pairs
spec = importlib.util.spec_from_file_location('nosh_pair_cli', ROOT / 'scripts/nosh-pair.py')
cli = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cli)


class PairTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.workspace = self.root / 'project'
        self.workspace.mkdir()
        self.environment = patch.dict(os.environ, {'XDG_STATE_HOME': str(self.root / 'state')})
        self.environment.start()
        self.addCleanup(self.environment.stop)
        self.argv = ['docker', 'run', '--rm', '--name', 'project', '--workdir', str(self.workspace),
                     '--mount', f'type=bind,src={self.workspace},dst={self.workspace}',
                     '-p', '127.0.0.1:3300:3000', '-e', 'NOTTY_BASIC_AUTH_PASSWORD=synthetic-private',
                     '-e', 'NOTTY_MCP_SPAWN_OTP=synthetic-otp', 'workload-image',
                     'node', pairs.SERVICE_MARKER, '--services', 'collab,notty-mcp', '--', 'bash']
        self.calls = []
        self.containers = {}

    def plan(self, argv=None):
        return pairs.build_plan(argv or self.argv, self.workspace, pairs.pair_directory(name='project'),
                                workload_image='sha256:' + '1' * 64,
                                service_image='sha256:' + '2' * 64,
                                pair_id='11111111-1111-1111-1111-111111111111')

    def test_frozen_manager_imports_without_checkout_modules(self):
        manager = pairs._snapshot_manager(self.root / 'pair')
        result = subprocess.run([sys.executable, '-I', '-S', str(manager), '--help'],
                                cwd=self.root, capture_output=True, text=True, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('usage:', result.stdout)

    def test_ordinary_launcher_auth_mount_is_replaced_by_private_service_state(self):
        argv = list(self.argv)
        offset = argv.index('workload-image')
        old_auth = self.root / 'state/notty/auth/workspace'
        argv[offset:offset] = ['-v', f'{old_auth}:/var/lib/notty-auth:rw']
        plan = self.plan(argv)
        for role in ('workload', 'service'):
            self.assertNotIn(str(old_auth), json.dumps(plan[role]))
            self.assertNotIn('/var/lib/notty-auth', json.dumps(plan[role]))
        self.assertTrue(any(argument.endswith('dst=/var/lib/notty') for argument in plan['service']))

    def test_custom_agent_profile_cannot_alias_another_pairs_private_state(self):
        directory = pairs.pair_directory(name='project')
        other_state = pairs.pair_directory(name='another-project') / 'state'
        other_state.mkdir(parents=True, mode=0o700)
        for source in (other_state, directory.parent, directory.parent.parent):
            with self.subTest(source=source), self.assertRaisesRegex(ValueError, 'private service state'):
                pairs._workload_mount('-v', f'{source}:/home/agent/.codex:rw', self.workspace,
                                      directory, resource_profile=source)

    def test_setup_tool_folders_are_shared_only_with_the_workload(self):
        from nosh.setup import docker
        home = self.root / 'home'
        folders = [('.arduino15', True), ('Arduino', True), ('node_modules', True),
                   ('zig-x86_64', True), ('.durdraw', False), ('.config/notty', False)]
        for suffix, _ in folders:
            (home / suffix).mkdir(parents=True)
        workload = {'mode': 'unmanaged', 'image': {'source': 'recipe', 'reference': 'nosh',
                    'features': ['notty-mcp']}, 'hostMounts': ['arduino-packages', 'arduino-sketchbook',
                    'node-modules', 'zig', 'durdraw', 'notty-settings']}
        with patch('pathlib.Path.home', return_value=home), patch.object(docker, 'image_home', return_value='/home/notty'):
            argv = docker.action_argv(ROOT, self.workspace, 'dev', workload, 'start')
            plan = self.plan(argv)
        for suffix, readonly in folders:
            source = home / suffix
            self.assertIn(f'type=bind,src={source},dst=/home/notty/{suffix}' + (',readonly' if readonly else ''), plan['workload'])
            self.assertNotIn(str(source), json.dumps(plan['service']))

    def test_image_rejection_identifies_reference_and_inherited_entrypoint(self):
        document = [{'Id': 'sha256:' + '1' * 64,
                     'Config': {'Entrypoint': ['docker-entrypoint.sh'], 'Volumes': None}}]
        def run(args, **options):
            return subprocess.CompletedProcess(args, 0, json.dumps(document), '')
        with self.assertRaises(ValueError) as caught:
            pairs._image('nosh-dev:latest', run=run)
        message = str(caught.exception)
        self.assertIn('nosh-dev:latest', message)
        self.assertIn('docker-entrypoint.sh', message)
        self.assertIn('ENTRYPOINT []', message)
        self.assertIn('Why:', message)
        self.assertIn('Expected:', message)

    def test_docker_timeout_reports_unknown_final_state(self):
        def run(args, **options):
            raise subprocess.TimeoutExpired(args, 30)
        with self.assertRaises(ValueError) as caught:
            pairs._docker(['start', 'fixture'], run=run)
        message = str(caught.exception)
        self.assertIn('30 seconds', message)
        self.assertIn('final state is not yet verified', message)
        self.assertIn('docker ps -a', message)

    def fake_run(self, args, **options):
        self.calls.append(args)
        output = ''
        if args[:3] == ['docker', 'image', 'inspect']:
            output = json.dumps([{'Id': 'sha256:' + ('2' if args[3] == pairs.SERVICE_IMAGE else '1') * 64,
                                 'Config': {'Labels': {'io.notty.service-abi': '1', 'io.notty.workload-broker-abi': '1'}}}])
        elif args[:2] == ['docker', 'create']:
            role = 'service' if 'io.notty.pair.role=service' in args else 'workload'
            identity = ('b' if role == 'service' else 'a') * 64
            labels = dict(args[index + 1].split('=', 1) for index, value in enumerate(args) if value == '--label')
            mounts = []
            for index, value in enumerate(args):
                if value == '--mount':
                    fields = dict((part.split('=', 1) + [''])[:2] for part in args[index + 1].split(','))
                    mounts.append({'Type': 'bind', 'Source': fields.get('src', fields.get('source')),
                                   'Destination': fields.get('dst', fields.get('target')),
                                   'RW': 'readonly' not in fields})
            self.containers[identity] = {'Id': identity, 'Image': 'sha256:' + ('2' if role == 'service' else '1') * 64,
                'Config': {'Labels': labels}, 'State': {'Running': False}, 'Mounts': mounts,
                'HostConfig': {'NetworkMode': 'bridge', 'ReadonlyRootfs': role == 'service',
                               'CapDrop': ['ALL'], 'SecurityOpt': ['no-new-privileges:true']}}
            output = identity
        elif args[:3] == ['docker', 'container', 'ls']:
            output = '\n'.join(json.dumps({'ID': key, 'Names': ''}) for key in self.containers)
        elif args[:3] == ['docker', 'container', 'inspect']:
            output = json.dumps([self.containers[args[3]]])
        elif args[:2] == ['docker', 'start']:
            self.containers[args[2]]['State']['Running'] = True
        elif args[:2] == ['docker', 'exec']:
            container = args[4] if args[2] == '--user' else args[2]
            labels = self.containers[container]['Config']['Labels']
            directory = Path(next(m['Source'] for m in self.containers[container]['Mounts'] if m['Destination'] == '/run/notty-client'))
            (directory / 'ready.json').write_text(json.dumps({'pairId': labels[pairs.LABEL + 'id'], 'ready': True}))
        elif args[:2] == ['docker', 'stop']:
            self.containers[args[-1]]['State']['Running'] = False
        elif args[:2] == ['docker', 'logs']:
            output = 'nosh workload broker: fixture startup failure TOKEN=synthetic-secret'
        elif args[:2] == ['docker', 'rm']:
            self.containers.pop(args[-1], None)
        else:
            self.fail('unexpected Docker command ' + repr(args[:3]))
        return subprocess.CompletedProcess(args, 0, output, '')

    def test_separate_namespaces_private_state_and_directional_mounts(self):
        plan = self.plan()
        self.assertNotIn('--pid', plan['workload'] + plan['service'])
        self.assertFalse(any(value.startswith('container:') for value in plan['workload'] + plan['service']))
        self.assertIn('--read-only', plan['service'])
        self.assertIn('127.0.0.1:3300:3000', plan['service'])
        self.assertNotIn('127.0.0.1:3300:3000', plan['workload'])
        self.assertNotIn('synthetic-private', ' '.join(plan['workload'] + plan['service']))
        self.assertNotIn('synthetic-otp', ' '.join(plan['workload'] + plan['service']))
        service_mounts = plan['serviceMounts']
        self.assertFalse(service_mounts['/run/notty-workload']['writable'])
        self.assertTrue(service_mounts['/var/lib/notty']['writable'])
        self.assertNotIn(str(self.workspace), [entry['source'] for entry in service_mounts.values()])
        self.assertTrue(any('dst=/run/notty-collab,readonly' in arg for arg in plan['workload']))
        self.assertTrue(any('dst=/run/notty-client,readonly' in arg for arg in plan['workload']))

    def test_start_pins_images_waits_readiness_and_stop_targets_both_ids(self):
        record = pairs.start_pair(self.argv, self.workspace, run=self.fake_run, monitor=False)
        self.assertEqual(record['status'], 'running')
        self.assertEqual(pairs.load_pair(name='project', workdir=self.workspace), record)
        self.assertEqual((pairs.pair_directory(name='project') / 'pair.json').stat().st_mode & 0o777, 0o600)
        self.assertFalse(any('pull' in call or 'build' in call for call in self.calls))
        pairs.stop_pair(name='project', workdir=self.workspace, remove=True, run=self.fake_run)
        self.assertEqual(self.containers, {})
        self.assertFalse((pairs.pair_directory(name='project') / 'pair.json').exists())

    def test_inspection_binds_only_workload_before_start_and_reuses_live_capture(self):
        config = {'provider': 'mitmproxy', 'failureMode': 'required'}
        argv = [*self.argv[:2], '--label', pairs.http_inspection.CONFIG_LABEL + '=' + pairs.http_inspection.fingerprint(config),
                *self.argv[2:]]
        receipt = {'captureId': 'inspection-a', 'containerId': None, 'environment': {'HTTPS_PROXY': 'http://proxy'},
                   'mounts': [{'source': '/guard/public.pem', 'target': '/run/public.pem', 'readOnly': True}],
                   'labels': {pairs.http_inspection.CAPTURE_LABEL: 'inspection-a'}}
        operations = []
        def guard(args, **kwargs):
            operations.append(args[0])
            if args[0] == 'bind':
                self.assertFalse(self.containers[args[-1]]['State']['Running'])
                receipt['containerId'] = args[-1]
            return receipt
        with patch.object(pairs.http_inspection, 'command', side_effect=guard):
            record = pairs.start_pair(argv, self.workspace, run=self.fake_run, monitor=False, inspection=config)
            self.assertEqual(record['workloadId'], receipt['containerId'])
            self.assertIn('/run/public.pem', record['workloadMounts'])
            self.assertNotIn('/run/public.pem', record['serviceMounts'])
            service = next(args for args in self.calls if 'io.notty.pair.role=service' in args)
            self.assertNotIn('HTTPS_PROXY=http://proxy', service)
            self.assertEqual(pairs.start_pair(argv, self.workspace, run=self.fake_run, monitor=False, inspection=config)['inspectionId'],
                             'inspection-a')
        self.assertEqual(operations, ['prepare', 'bind', 'status'])

    def test_purged_pair_recovers_and_preserves_host_state(self):
        old = pairs.start_pair(self.argv, self.workspace, run=self.fake_run, monitor=False)
        directory = pairs.pair_directory(name='project')
        sentinel = directory / 'state' / 'keep'
        sentinel.write_text('persistent')
        self.containers.clear()
        new = pairs.start_pair(self.argv, self.workspace, run=self.fake_run, monitor=False)
        self.assertNotEqual(old['pairId'], new['pairId'])
        self.assertTrue(new.created)
        self.assertEqual(sentinel.read_text(), 'persistent')
        pairs.stop_pair(name='project', workdir=self.workspace, remove=True,
                        expected_pair_id=old['pairId'], run=self.fake_run)
        self.assertEqual(pairs.load_pair(name='project')['pairId'], new['pairId'])

    def test_new_pair_ignores_stale_runtime_and_preserves_state(self):
        directory = pairs.pair_directory(name='project')
        pairs._safe_path(directory, create=True)
        (directory / 'broker').mkdir(mode=0o700)
        with socket.socket(socket.AF_UNIX) as stale:
            old_cwd = os.getcwd()
            try:
                os.chdir(directory / 'broker')
                stale.bind('broker.sock')
            finally:
                os.chdir(old_cwd)
        record = pairs.start_pair(self.argv, self.workspace, run=self.fake_run, monitor=False)
        runtime = directory / 'runtime' / record['pairId']
        self.assertTrue((runtime / 'client/ready.json').exists())
        sentinel = directory / 'state/keep'
        sentinel.write_text('persistent')
        pairs.stop_pair(name='project', remove=True, run=self.fake_run)
        self.assertFalse(runtime.exists())
        self.assertEqual(sentinel.read_text(), 'persistent')
        self.assertTrue((directory / 'broker/broker.sock').exists())

    def test_startup_failure_collects_evidence_before_cleanup(self):
        with patch.object(pairs, 'validate_pair', side_effect=ValueError('fixture failure')):
            with self.assertRaises(pairs.LaunchDiagnostic) as caught:
                pairs.start_pair(self.argv, self.workspace, run=self.fake_run, monitor=False)
        output = str(caught.exception)
        self.assertIn('fixture startup failure', output)
        self.assertNotIn('synthetic-secret', output)
        self.assertNotIn('nosh status', output)
        self.assertFalse(self.containers)
        operations = [call[1] for call in self.calls]
        self.assertLess(operations.index('logs'), operations.index('rm'))

    def test_cleanup_failure_preserves_record(self):
        def run(argv, **kwargs):
            if argv[:2] == ['docker', 'rm']:
                return subprocess.CompletedProcess(argv, 1, '', 'fixture failure')
            return self.fake_run(argv, **kwargs)
        with patch.object(pairs, 'validate_pair', side_effect=ValueError('startup failed')):
            with self.assertRaises(pairs.LaunchDiagnostic) as caught:
                pairs.start_pair(self.argv, self.workspace, run=run, monitor=False)
        self.assertEqual(pairs.load_pair(name='project')['status'], 'cleanup-pending')
        self.assertIn('nosh rm', str(caught.exception))

    def test_disappearing_pid_reports_exit_instead_of_generic_path_error(self):
        item = {'Id': 'a' * 64, 'State': {'Running': True, 'Pid': 123}}
        manifest = {'resources': [{'target': '/home/agent/.codex', 'source': '/fixture'}]}
        with patch.object(pairs.os, 'stat', side_effect=FileNotFoundError('gone')), \
                patch.object(pairs, '_inspect', return_value={'State': {'Running': False, 'ExitCode': 1}}):
            with self.assertRaises(pairs.LaunchDiagnostic) as caught:
                pairs._verify_live_codex_mounts(item, manifest)
        self.assertIn('exited or changed', caught.exception.summary)
        self.assertIn('Exit code: 1', str(caught.exception))

    def test_runtime_cleanup_refuses_redirected_generation(self):
        directory = pairs.pair_directory(name='project')
        pairs._safe_path(directory / 'runtime', create=True)
        generation = '11111111-1111-1111-1111-111111111111'
        victim = self.root / 'preserve'
        victim.mkdir(mode=0o700)
        (victim / 'keep').write_text('persistent')
        (directory / 'runtime' / generation).symlink_to(victim)
        with self.assertRaises(ValueError):
            pairs._remove_runtime(directory, generation)
        self.assertEqual((victim / 'keep').read_text(), 'persistent')

    def test_reused_action_never_owns_container_removal(self):
        from nosh.setup import actions
        record = {'name': 'project', 'pairId': '11111111-1111-1111-1111-111111111111',
                  'activationId': '22222222-2222-2222-2222-222222222222', 'workloadId': 'a' * 64}
        for result in (subprocess.CompletedProcess([], 0), subprocess.CompletedProcess([], 17), KeyboardInterrupt()):
            with self.subTest(result=result), patch.object(actions.codex_launch, 'review_launch'), \
                    patch.object(actions.runtime_pair, 'start_pair', return_value=record), \
                    patch.object(actions.runtime_pair, 'stop_pair') as stop, \
                    patch.object(actions, 'run_launch', side_effect=[result]):
                if isinstance(result, BaseException):
                    with self.assertRaises(KeyboardInterrupt):
                        actions.run_actions([self.argv], self.workspace, run=self.fake_run)
                else:
                    self.assertEqual(actions.run_actions([self.argv], self.workspace, run=self.fake_run), result.returncode)
                stop.assert_not_called()

    def test_stopped_pair_restarts_same_ids_and_preserves_layers_and_state(self):
        old = pairs.start_pair(self.argv, self.workspace, run=self.fake_run, monitor=False)
        directory = pairs.pair_directory(name='project')
        (directory / 'state/keep').write_text('persistent')
        self.containers[old['workloadId']]['layerSentinel'] = 'workload files'
        pairs.stop_pair(name='project', run=self.fake_run)
        broker = Path(old['serviceMounts']['/run/notty-workload']['source'])
        collab = Path(old['serviceMounts']['/run/notty-collab']['source'])
        ready = Path(old['serviceMounts']['/run/notty-client']['source']) / 'ready.json'
        for parent, name in ((broker, 'broker.sock'), (collab, 'mcp.sock')):
            previous = os.getcwd()
            try:
                os.chdir(parent)
                with socket.socket(socket.AF_UNIX) as stale:
                    stale.bind(name)
            finally:
                os.chdir(previous)
        ready.write_text(json.dumps({'pairId': old['pairId'], 'ready': True}))
        def run(argv, **kwargs):
            if argv[:2] == ['docker', 'start']:
                self.assertFalse((broker / 'broker.sock').exists())
                self.assertFalse((collab / 'mcp.sock').exists())
                self.assertFalse(ready.exists())
            return self.fake_run(argv, **kwargs)
        restarted = pairs.start_pair(self.argv, self.workspace, run=run, monitor=False)
        self.assertEqual(restarted['workloadId'], old['workloadId'])
        self.assertEqual(restarted['serviceId'], old['serviceId'])
        self.assertEqual(restarted['pairId'], old['pairId'])
        self.assertNotEqual(restarted['activationId'], old['activationId'])
        self.assertFalse(getattr(restarted, 'created', False))
        self.assertEqual(self.containers[old['workloadId']]['layerSentinel'], 'workload files')
        self.assertEqual((directory / 'state/keep').read_text(), 'persistent')
        self.assertEqual(sum(call[:2] == ['docker', 'create'] for call in self.calls), 2)
        self.assertEqual(sum(call[:2] == ['docker', 'start'] for call in self.calls), 4)
        # Old monitor and creator cleanup cannot stop this later activation.
        self.calls.clear()
        pairs.watch_pair('project', expected_pair_id=old['pairId'],
                         expected_activation_id=old['activationId'], run=run)
        pairs.stop_pair(name='project', remove=True, expected_pair_id=old['pairId'],
                        expected_activation_id=old['activationId'], run=run)
        self.assertFalse(self.calls)
        self.assertTrue(self.containers[old['workloadId']]['State']['Running'])

    def test_partial_running_pair_preserves_endpoints_and_requires_stop(self):
        record = pairs.start_pair(self.argv, self.workspace, run=self.fake_run, monitor=False)
        self.containers[record['serviceId']]['State']['Running'] = False
        ready = Path(record['serviceMounts']['/run/notty-client']['source']) / 'ready.json'
        before = ready.read_bytes()
        self.calls.clear()
        with self.assertRaisesRegex(pairs.LaunchDiagnostic, 'partially running'):
            pairs.start_pair(self.argv, self.workspace, run=self.fake_run, monitor=False)
        self.assertEqual(ready.read_bytes(), before)
        self.assertFalse(any(call[1] in ('stop', 'start', 'rm') for call in self.calls))

    def test_restart_failure_stops_but_never_removes_existing_containers(self):
        record = pairs.start_pair(self.argv, self.workspace, run=self.fake_run, monitor=False)
        pairs.stop_pair(name='project', run=self.fake_run)
        def run(argv, **kwargs):
            if argv[:2] == ['docker', 'start'] and argv[-1] == record['serviceId']:
                return subprocess.CompletedProcess(argv, 1, '', 'fixture restart failure')
            return self.fake_run(argv, **kwargs)
        self.calls.clear()
        with self.assertRaisesRegex(pairs.LaunchDiagnostic, 'fixture restart failure'):
            pairs.start_pair(self.argv, self.workspace, run=run, monitor=False)
        self.assertEqual(set(self.containers), {record['workloadId'], record['serviceId']})
        self.assertFalse(any(call[1] == 'rm' for call in self.calls))
        self.assertTrue(all(not item['State']['Running'] for item in self.containers.values()))
        self.assertEqual(pairs.load_pair(name='project')['status'], 'failed')

    def test_restart_refuses_symlink_endpoint_without_following_it(self):
        record = pairs.start_pair(self.argv, self.workspace, run=self.fake_run, monitor=False)
        pairs.stop_pair(name='project', run=self.fake_run)
        target = self.root / 'keep'
        target.write_text('persistent')
        ready = Path(record['serviceMounts']['/run/notty-client']['source']) / 'ready.json'
        ready.unlink()
        ready.symlink_to(target)
        self.calls.clear()
        with self.assertRaisesRegex(pairs.LaunchDiagnostic, 'Unsafe stale runtime endpoint'):
            pairs.start_pair(self.argv, self.workspace, run=self.fake_run, monitor=False)
        self.assertEqual(target.read_text(), 'persistent')
        self.assertTrue(ready.is_symlink())
        self.assertFalse(any(call[1] in ('start', 'rm') for call in self.calls))

    def test_dev_terminal_changes_reuse_but_mount_changes_require_recreation(self):
        argv = self.argv[:2] + ['--label', pairs.SESSION_LABEL, '-it', '--env', 'TERM=xterm-kitty'] + self.argv[2:]
        record = pairs.start_pair(argv, self.workspace, run=self.fake_run, monitor=False)
        changed = [value.replace('TERM=xterm-kitty', 'TERM=xterm-ghostty') for value in argv if value != '-it']
        reused = pairs.start_pair(changed, self.workspace, run=self.fake_run, monitor=False)
        self.assertEqual(reused['pairId'], record['pairId'])
        self.assertFalse(getattr(reused, 'created', False))
        pairs.check_launch(record, changed)
        changed = changed[:2] + ['--mount', 'type=bind,src=/fixture,dst=/fixture'] + changed[2:]
        with self.assertRaisesRegex(pairs.LaunchDiagnostic, 'configuration changed'):
            pairs.start_pair(changed, self.workspace, run=self.fake_run, monitor=False)

    def test_lost_create_response_reconciles_and_removes_orphan(self):
        def run(argv, **kwargs):
            result = self.fake_run(argv, **kwargs)
            if argv[:2] == ['docker', 'create'] and 'io.notty.pair.role=service' in argv:
                raise subprocess.TimeoutExpired(argv, 30)
            return result
        with self.assertRaisesRegex(pairs.LaunchDiagnostic, 'create timed out') as caught:
            pairs.start_pair(self.argv, self.workspace, run=run, monitor=False)
        self.assertFalse(self.containers)
        self.assertFalse((pairs.pair_directory(name='project') / 'pair.json').exists())
        self.assertIn('Created containers removed', str(caught.exception))
        self.assertTrue(any('--filter' in call for call in self.calls))

    def test_unknown_create_keeps_journal_and_runtime_until_explicit_cleanup(self):
        def run(argv, **kwargs):
            if argv[:2] == ['docker', 'create']:
                raise subprocess.TimeoutExpired(argv, 30)
            return self.fake_run(argv, **kwargs)
        with self.assertRaises(pairs.LaunchDiagnostic) as caught:
            pairs.start_pair(self.argv, self.workspace, run=run, monitor=False)
        record = pairs.load_pair(name='project')
        self.assertEqual(record['status'], 'cleanup-pending')
        self.assertEqual(record['pendingRole'], 'workload')
        self.assertIsNone(record['workloadId'])
        self.assertTrue((pairs.pair_directory(name='project') / 'runtime' / record['pairId']).is_dir())
        self.assertIn('outcome remains unknown', str(caught.exception))
        self.assertNotIn('Created containers removed', str(caught.exception))
        with self.assertRaisesRegex(pairs.LaunchDiagnostic, 'requires cleanup'):
            pairs.start_pair(self.argv, self.workspace, run=self.fake_run, monitor=False)
        pairs.stop_pair(name='project', remove=True, run=self.fake_run)
        self.assertFalse((pairs.pair_directory(name='project') / 'pair.json').exists())

    def test_unavailable_reconciliation_preserves_known_container_and_journal(self):
        def run(argv, **kwargs):
            if argv[:3] == ['docker', 'container', 'ls']:
                raise subprocess.TimeoutExpired(argv, 30)
            result = self.fake_run(argv, **kwargs)
            if argv[:2] == ['docker', 'create'] and 'io.notty.pair.role=service' in argv:
                raise subprocess.TimeoutExpired(argv, 30)
            return result
        with self.assertRaises(pairs.LaunchDiagnostic) as caught:
            pairs.start_pair(self.argv, self.workspace, run=run, monitor=False)
        self.assertEqual(len(self.containers), 2)
        self.assertEqual(pairs.load_pair(name='project')['status'], 'cleanup-pending')
        self.assertNotIn('Created containers removed', str(caught.exception))
        pairs.stop_pair(name='project', remove=True, run=self.fake_run)
        self.assertFalse(self.containers)

    def test_runtime_cleanup_error_keeps_original_error_record_and_closes_lease(self):
        with patch.object(pairs, '_profile_lease') as lease, \
                patch.object(pairs, 'validate_pair', side_effect=ValueError('original startup failure')), \
                patch.object(pairs, '_remove_runtime', side_effect=PermissionError('cleanup denied')):
            with self.assertRaises(pairs.LaunchDiagnostic) as caught:
                pairs.start_pair(self.argv, self.workspace, run=self.fake_run, monitor=False)
            lease.return_value.close.assert_called_once()
        output = str(caught.exception)
        self.assertIn('original startup failure', output)
        self.assertIn('cleanup denied', output)
        self.assertEqual(pairs.load_pair(name='project')['status'], 'cleanup-pending')
        pairs.stop_pair(name='project', remove=True, run=self.fake_run)

    def test_auth_init_status_stays_off_machine_readable_stdout(self):
        def run(argv, **kwargs):
            result = self.fake_run(argv, **kwargs)
            if argv[:2] == ['docker', 'exec'] and argv[-1] == 'init':
                self.assertTrue(kwargs.get('capture_output'))
                return subprocess.CompletedProcess(argv, 0, 'Service authentication initialized.\n', '')
            return result
        with contextlib.redirect_stdout(io.StringIO()) as stdout, contextlib.redirect_stderr(io.StringIO()) as stderr:
            record = pairs.start_pair(self.argv, self.workspace, run=run, monitor=False)
        self.assertEqual(stdout.getvalue(), '')
        self.assertIn('Service authentication initialized.', stderr.getvalue())
        with patch.object(cli.pairs, 'start_pair', return_value=record), contextlib.redirect_stdout(io.StringIO()) as stdout:
            cli.main(['start', '--launch-json', json.dumps(self.argv), '--workdir', str(self.workspace), '--json'])
        self.assertEqual(json.loads(stdout.getvalue())['workloadId'], record['workloadId'])

    def test_interrupted_activation_is_not_reused_as_ready(self):
        record = pairs.start_pair(self.argv, self.workspace, run=self.fake_run, monitor=False)
        record['status'] = 'starting'
        pairs._write_record(pairs.pair_directory(name='project'), record)
        with self.assertRaisesRegex(pairs.LaunchDiagnostic, 'activation is incomplete'):
            pairs.start_pair(self.argv, self.workspace, run=self.fake_run, monitor=False)
        self.assertTrue(all(item['State']['Running'] for item in self.containers.values()))

    def test_removed_pair_cleanup_failure_preserves_recovery_record(self):
        pairs.start_pair(self.argv, self.workspace, run=self.fake_run, monitor=False)
        self.containers.clear()
        with patch.object(pairs, '_remove_runtime', side_effect=PermissionError('cleanup denied')):
            with self.assertRaisesRegex(pairs.LaunchDiagnostic, 'cleanup denied'):
                pairs.start_pair(self.argv, self.workspace, run=self.fake_run, monitor=False)
        self.assertEqual(pairs.load_pair(name='project')['status'], 'cleanup-pending')
        pairs.stop_pair(name='project', remove=True, run=self.fake_run)

    def test_nonzero_create_transport_error_keeps_late_container_recoverable(self):
        delayed = []
        def run(argv, **kwargs):
            if argv[:2] == ['docker', 'create']:
                delayed.append(argv)
                self.assertIn('--pull=never', argv)
                return subprocess.CompletedProcess(argv, 1, '', 'error during connect: unexpected EOF')
            return self.fake_run(argv, **kwargs)
        with self.assertRaisesRegex(pairs.LaunchDiagnostic, 'unexpected EOF') as caught:
            pairs.start_pair(self.argv, self.workspace, run=run, monitor=False)
        record = pairs.load_pair(name='project')
        self.assertEqual(record['pendingRole'], 'workload')
        self.assertEqual(record['status'], 'cleanup-pending')
        runtime = pairs.pair_directory(name='project') / 'runtime' / record['pairId']
        self.assertTrue(runtime.is_dir())
        self.assertNotIn('Created containers removed', str(caught.exception))
        # Docker completes the request after the first label listing was empty.
        self.fake_run(delayed[0])
        pairs.stop_pair(name='project', remove=True, run=self.fake_run)
        self.assertFalse(self.containers)
        self.assertFalse(runtime.exists())

    def test_reconciliation_refuses_foreign_labels_before_removal(self):
        def run(argv, **kwargs):
            result = self.fake_run(argv, **kwargs)
            if argv[:2] == ['docker', 'create'] and 'io.notty.pair.role=workload' in argv:
                self.containers[result.stdout]['Config']['Labels'][pairs.LABEL + 'workspace'] = '/different'
            return result
        with self.assertRaises(pairs.LaunchDiagnostic):
            pairs.start_pair(self.argv, self.workspace, run=run, monitor=False)
        self.assertEqual(len(self.containers), 2)
        self.assertFalse(any(call[:2] == ['docker', 'rm'] for call in self.calls))
        self.assertEqual(pairs.load_pair(name='project')['status'], 'cleanup-pending')

    def test_fresh_state_stays_private_under_group_writable_umask(self):
        previous = os.umask(0o002)
        try:
            record = pairs.start_pair(self.argv, self.workspace, run=self.fake_run, monitor=False)
        finally:
            os.umask(previous)
        for relative in ('nosh', 'nosh/refresh', 'nosh/refresh/maintenance', 'nosh/pairs'):
            self.assertEqual((self.root / 'state' / relative).stat().st_mode & 0o777, 0o700)
        self.assertEqual(record['status'], 'running')

    def test_partial_purge_preserves_survivor(self):
        record = pairs.start_pair(self.argv, self.workspace, run=self.fake_run, monitor=False)
        del self.containers[record['workloadId']]
        with self.assertRaisesRegex(ValueError, 'incomplete'):
            pairs.start_pair(self.argv, self.workspace, run=self.fake_run, monitor=False)
        self.assertIn(record['serviceId'], self.containers)

    def test_foreign_identity_and_writable_service_mount_are_rejected(self):
        record = pairs.start_pair(self.argv, self.workspace, run=self.fake_run, monitor=False)
        service = self.containers[record['serviceId']]
        service['Mounts'].append({'Type': 'bind', 'Source': str(self.workspace), 'Destination': '/workspace', 'RW': True})
        with self.assertRaisesRegex(ValueError, 'mounts changed'):
            pairs.validate_pair(record, run=self.fake_run)
        service['Mounts'].pop()
        service['Config']['Labels'][pairs.LABEL + 'id'] = 'impostor'
        with self.assertRaisesRegex(ValueError, 'identity changed'):
            pairs.validate_pair(record, run=self.fake_run)

    def test_privileged_or_shared_namespace_options_fail_closed(self):
        for forbidden in (['--privileged'], ['--network', 'host'], ['--network=container:other'], ['--pid', 'host'],
                          ['--env-file', '/tmp/secrets'], ['--volumes-from', 'other'], ['--security-opt', 'unconfined'],
                          ['--device=/dev/kvm'], ['--publish-all']):
            with self.subTest(forbidden=forbidden), self.assertRaises(ValueError):
                self.plan(self.argv[:2] + forbidden + self.argv[2:])

    def test_system_socket_and_protected_destination_mounts_are_rejected(self):
        for mount in ('/proc:/hostproc', '/sys:/hostsys', '/dev:/hostdev',
                      f'{self.workspace}:/app', f'{self.workspace}:/proc',
                      f'{self.workspace}:/run/notty-client', f'{self.workspace}:/workspace:rshared'):
            with self.subTest(mount=mount), self.assertRaises(ValueError):
                self.plan(self.argv[:2] + ['-v', mount] + self.argv[2:])
        endpoint = self.workspace / 'renamed.sock'
        with socket.socket(socket.AF_UNIX) as server:
            server.bind(str(endpoint))
            with self.assertRaisesRegex(ValueError, 'directory or regular'):
                self.plan(self.argv[:2] + ['--mount', f'type=bind,src={endpoint},dst=/endpoint'] + self.argv[2:])
        link = self.workspace / 'hostproc'
        link.symlink_to('/proc')
        with self.assertRaisesRegex(ValueError, 'host process'):
            self.plan(self.argv[:2] + ['-v', f'{link}:/hostproc'] + self.argv[2:])

    def test_equals_env_is_sanitized_and_service_configuration_is_routed(self):
        plan = self.plan(self.argv[:2] + ['--env=NOTTY_BASIC_AUTH_PASSWORD=second-secret',
            '--env=NOTTY_PUBLIC_ORIGIN=https://service.example', '--env=NOTTY_MCP_ALLOWED_TOOLS=read_terminal',
            '--network=none'] + self.argv[2:])
        self.assertNotIn('second-secret', ' '.join(plan['workload'] + plan['service']))
        self.assertIn('NOTTY_PUBLIC_ORIGIN=https://service.example', plan['service'])
        self.assertNotIn('NOTTY_PUBLIC_ORIGIN=https://service.example', plan['workload'])
        self.assertIn('NOTTY_MCP_ALLOWED_TOOLS=read_terminal', plan['service'])
        self.assertEqual(plan['service'][plan['service'].index('--network') + 1], 'none')
        with self.assertRaisesRegex(ValueError, 'without credentials'):
            self.plan(self.argv[:2] + ['--env', 'OLLAMA_HOST=http://synthetic:secret@127.0.0.1:11434'] + self.argv[2:])

    def test_applied_tool_policy_gates_workload_and_preserves_directional_sockets(self):
        policy = pairs._helper('nosh-tool-policy')
        store = policy.Store(self.root / 'authority', os.getuid())
        environment = dict(kind='NoshEnvironmentPolicy', schemaVersion=1, snapshotDigest='sha256:' + 'a' * 64,
            proposalDigest='sha256:' + 'b' * 64, workspace=str(self.workspace), workload='dev', allowImplementation=True,
            defaultMode='read-only', policyReadOnly=True, toolSelectionsInformational=True,
            limitations=list(policy.LIMITATIONS), reviewer='Fixture', acknowledged=True, approvedAt='2026-10-04T00:00:00Z')
        data = policy.encoded(environment)
        store.activate(self.workspace, environment, data, policy.digest(data))
        plan = self.plan()
        for value in plan['paths'].values():
            pairs._safe_path(Path(value), create=True)
        with patch.object(policy, 'Store', return_value=store):
            self.assertIs(pairs._apply_workload_policy(plan, self.workspace, run=self.fake_run), policy)
        self.assertIn('--read-only', plan['workload'])
        self.assertIn('nosh-policy-gate', plan['workload'])
        self.assertFalse(plan['workloadMounts'][str(self.workspace)]['writable'])
        self.assertTrue(plan['workloadMounts']['/run/notty-workload']['writable'])
        self.assertFalse(plan['workloadMounts']['/run/notty-client']['writable'])
        self.assertFalse(plan['workloadMounts']['/run/notty-collab']['writable'])
        self.assertNotIn('/var/lib/notty', plan['workloadMounts'])
        self.assertEqual(set(plan['toolPolicy']['pairMounts']),
                         {'/run/notty-workload', '/run/notty-client', '/run/notty-collab'})

    def test_resource_policy_mounts_are_verified_before_profile_lease_or_creation(self):
        resource = pairs._helper('codex-state')
        home = self.root / 'user'
        home.mkdir()
        profile = home / 'custom-profile'
        profile.mkdir()
        (profile / 'auth.json').write_text('synthetic')
        modes = {'skills': 'ro', 'settings': 'rw', 'plugins': 'rw'}
        planned = resource.policy(home, profile, self.workspace, modes)
        expected = resource.policy(home, profile, self.workspace, modes)
        additional = []
        for key, value in {'version': '3', 'profile': str(profile), 'target-home': str(home),
                           'generation': expected['generation'], 'resources': 'ro,rw,rw'}.items():
            additional.extend(('--label', f'io.notty.codex.{key}={value}'))
        for item in expected['resources']:
            additional.extend(('-v', f'{item["source"]}:{item["target"]}:{item["mode"]}'))
        with patch.object(Path, 'home', return_value=home):
            argv = self.argv[:2] + additional + self.argv[2:]
            plan = self.plan(argv)
            pairs._apply_workload_policy(plan, self.workspace, run=self.fake_run)
            self.assertEqual(plan['resourceProfile'], str(profile))
            self.assertTrue(plan['workloadMounts'][str(home / '.codex')]['writable'])
            self.assertNotIn(str(home / '.codex/auth.json'), plan['workloadMounts'])
            self.assertIn('nosh-resource-gate', plan['workload'])
            self.assertIn('/run:rw,nosuid,nodev,noexec,size=67108864,mode=0755', plan['workload'])
            with patch.object(resource, 'ProfileLock') as lease, \
                    patch.object(pairs.subprocess, 'run', side_effect=self.fake_run) as run, \
                    patch.object(pairs.subprocess, 'Popen') as monitor, patch.object(pairs, '_verify_live_codex_mounts'):
                lease.return_value.fd = 1234
                pairs.start_pair(argv, self.workspace, run=run)
                self.assertEqual(monitor.call_args.kwargs['pass_fds'], (1234,))
                lease.return_value.close.assert_called_once()
            plan = self.plan(argv)
            plan['workload'] = [value.replace('dst=' + str(home / '.codex'),
                                              'dst=' + str(home / '.codex') + ',readonly') for value in plan['workload']]
            with self.assertRaisesRegex(ValueError, 'aliases the Codex profile|mounts are incomplete'):
                pairs._apply_workload_policy(plan, self.workspace, run=self.fake_run)

    def test_watchdog_contains_both_roles_on_docker_timeout(self):
        record = pairs.start_pair(self.argv, self.workspace, run=self.fake_run, monitor=False)
        with patch.object(pairs, 'validate_pair', side_effect=subprocess.TimeoutExpired('docker', 30)):
            pairs.watch_pair('project', run=self.fake_run)
        self.assertFalse(self.containers[record['serviceId']]['State']['Running'])
        self.assertFalse(self.containers[record['workloadId']]['State']['Running'])

    def test_mount_ancestor_cannot_expose_service_state(self):
        with self.assertRaisesRegex(ValueError, 'expose'):
            self.plan(self.argv[:2] + ['-v', f'{self.root}:/all'] + self.argv[2:])

    def test_symlink_registry_and_cross_workspace_reuse_fail(self):
        record = pairs.start_pair(self.argv, self.workspace, run=self.fake_run, monitor=False)
        with self.assertRaisesRegex(ValueError, 'different workspace'):
            pairs.load_pair(name='project', workdir=self.root / 'elsewhere')
        path = pairs.pair_directory(name='project') / 'pair.json'
        path.unlink()
        path.symlink_to(self.root / 'elsewhere')
        with self.assertRaises(OSError):
            pairs.load_pair(name='project')

    def test_operator_and_bridge_use_verified_ids_without_secret_arguments(self):
        record = {'workloadId': 'a' * 64, 'serviceId': 'b' * 64, 'services': ['collab']}
        principal = '11111111-1111-1111-1111-111111111111'
        with patch.object(cli.pairs, 'load_pair', return_value=record), \
                patch.object(cli.pairs, 'validate_pair', return_value=record), \
                patch.object(cli.subprocess, 'run', return_value=subprocess.CompletedProcess([], 0)) as run:
            self.assertEqual(cli.main(['auth', 'basic', 'rotate']), 0)
            self.assertEqual(run.call_args.args[0][2], record['serviceId'])
            self.assertEqual(cli.main(['auth', 'collab', 'revoke', '--principal', principal]), 0)
            self.assertEqual(run.call_args.args[0][-2:], ['--principal', principal])
            self.assertEqual(cli.main(['bridge', '--principal', principal]), 0)
            command = run.call_args.args[0]
            self.assertIn(record['workloadId'], command)
            self.assertNotIn(record['serviceId'], command)
            self.assertIn('/run/notty-client/agents/' + principal + '.json', command)

    def test_guard_operator_fallback_only_when_ordinary_registry_is_absent(self):
        principal = '11111111-1111-1111-1111-111111111111'
        with patch.object(cli.pairs, 'load_pair', side_effect=pairs.PairNotFoundError('absent')), \
                patch.object(cli.pairs, 'guard_cli', return_value=['/trusted/guard']) as guard, \
                patch.object(cli.subprocess, 'run', return_value=subprocess.CompletedProcess([], 0)) as run:
            self.assertEqual(cli.main(['auth', 'collab', 'issue', '--agent', 'fixture']), 0)
            self.assertEqual(run.call_args.args[0][:3], ['/trusted/guard', 'pair', 'collab-issue'])
            self.assertEqual(run.call_args.args[0][-2:], ['--agent', 'fixture'])
            self.assertEqual(cli.main(['bridge', '--principal', principal]), 0)
            self.assertEqual(run.call_args.args[0][:3], ['/trusted/guard', 'pair', 'bridge'])
            self.assertEqual(run.call_args.args[0][-2:], ['--principal', principal])
            with self.assertRaisesRegex(ValueError, 'gateway'):
                cli.main(['auth', 'otp'])
        with patch.object(cli.pairs, 'load_pair', side_effect=ValueError('tampered registry')), \
                patch.object(cli.pairs, 'guard_cli') as guard:
            with self.assertRaisesRegex(ValueError, 'tampered'):
                cli.main(['bridge'])
            guard.assert_not_called()

    def test_absent_and_malformed_registry_are_distinct(self):
        with self.assertRaises(pairs.PairNotFoundError):
            pairs.load_pair(name='project')
        record = pairs.start_pair(self.argv, self.workspace, run=self.fake_run, monitor=False)
        path = pairs.pair_directory(name='project') / 'pair.json'
        path.write_text('{broken')
        with self.assertRaises(ValueError) as failure:
            pairs.load_pair(name='project')
        self.assertNotIsInstance(failure.exception, pairs.PairNotFoundError)


if __name__ == '__main__':
    unittest.main()
