#!/usr/bin/env python3
"""Offline tests for the persistent-QEMU host audit capability."""

import hashlib
from contextlib import nullcontext
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts/qemu'))
import session


class FakeProcess:
    def __init__(self, returncode=None):
        self.returncode = returncode

    def poll(self):
        return self.returncode


class QemuAuditTransportTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='nosh-qemu-audit-test-')
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.workspace = self.root / 'workspace'
        self.codex = self.root / 'codex'
        self.state = self.root / 'qemu' / 'fixture'
        self.runtime = self.root / 'runtime'
        for directory in (self.workspace, self.codex, self.state, self.runtime):
            directory.mkdir(parents=True, mode=0o700)
        (self.codex / 'auth.json').write_text('{"fixture":true}\n')
        self.config = {
            'home': str(self.root.resolve()),
            'workspace': str(self.workspace.resolve()),
            'codex': str(self.codex.resolve()),
            'repository': str(ROOT),
            'uid': os.getuid(),
            'gid': os.getgid(),
            'modes': {'skills': 'ro', 'settings': 'rw', 'plugins': 'rw'},
        }
        planned = session.resource_policy(self.config)
        self.config['resourcePolicy'] = session.codex.policy(self.root, self.codex, self.workspace,
            self.config['modes'], target_home=str(session.GUEST_HOME))

    def test_host_profile_is_exported_readwrite_without_input_snapshots(self):
        exports, _ = session.exports_for(self.config)
        state = next(entry for entry in exports if entry['tag'] == 'codex-state')
        self.assertEqual(state['source'], str(self.codex))
        self.assertFalse(any(entry['tag'] == 'codex-inputs' for entry in exports))
        config = {**self.config, 'virtiofsd': '/fixture/virtiofsd'}
        self.assertNotIn('--readonly', session.virtiofs_command(config, state, self.runtime / 'state.sock'))
        profile = session.projected_profile(self.config, exports, '/home/notty')
        self.assertIn({'source': '/run/nosh-codex-state', 'target': '/home/notty/.codex',
                       'mode': 'rw', 'required': True}, profile['mounts'])
        self.assertEqual(profile['env']['CODEX_HOME'], '/home/notty/.codex')


    def test_changed_input_generation_refuses_attach_and_old_manifest_refuses_exports(self):
        self.assertEqual(session.assert_resource_generation(self.config)['generation'],
                         self.config['resourcePolicy']['generation'])
        changed = self.codex / 'auth.pending'
        changed.write_text('{"fixture":"refreshed"}\n')
        changed.replace(self.codex / 'auth.json')
        session.assert_resource_generation(self.config)
        self.codex.rename(self.root / 'old-codex')
        self.codex.mkdir()
        with self.assertRaisesRegex(ValueError, 'mount identity'):
            session.assert_resource_generation(self.config)
        legacy = {key: value for key, value in self.config.items() if key != 'resourcePolicy'}
        with self.assertRaisesRegex(ValueError, 'manifest'):
            session.exports_for(legacy)

    def test_qemu_attach_restores_caller_term_and_preserves_unset_term(self):
        from nosh.setup import host
        config = {**self.config, 'workspaceIdentity': host.workspace_identity(self.workspace)}
        session.write_json(self.state / 'session.json', config)
        current = dict(status='running', runtime=str(self.runtime), port=2222)
        args = ['attach', '--name', 'fixture', '--workdir', str(self.workspace),
                '--state-dir', str(self.state.parent)]
        for supplied, expected in (({'TERM': 'xterm-256color', 'NOSH_CALLER_TERM': 'xterm-kitty'}, 'xterm-kitty'),
                                   ({'TERM': 'xterm-ghostty'}, 'xterm-ghostty'), ({}, None)):
            environment = {key: value for key, value in os.environ.items()
                           if key not in ('TERM', 'NOSH_CALLER_TERM')}
            environment.update(supplied)
            with self.subTest(term=expected), mock.patch.dict(os.environ, environment, clear=True), \
                    mock.patch.object(session, 'live_status', return_value=current), \
                    mock.patch.object(session.subprocess, 'call', return_value=0) as attach, \
                    mock.patch('builtins.print'):
                self.assertEqual(session.main(args), 0)
            command = attach.call_args.args[0][-1]
            if expected is None:
                self.assertIn('env -u TERM -u NOSH_CALLER_TERM /bin/bash', command)
                self.assertNotIn('TERM', attach.call_args.kwargs['env'])
            else:
                self.assertIn('--env TERM=' + expected, command)
                self.assertEqual(attach.call_args.kwargs['env']['TERM'],
                                 'xterm-256color' if expected == 'xterm-kitty' else expected)

    def test_project_qemu_directories_and_explicit_overrides(self):
        settings = {'qemuStateDir': str(self.state.parent), 'qemuRuntimeDir': str(self.runtime)}
        with mock.patch.object(session.qemu_paths, 'project_settings', return_value=settings):
            args = session.parse_args(['status', '--workdir', str(self.workspace)])
            self.assertEqual(args.state_dir, self.state.parent)
            self.assertEqual(args.runtime_dir, self.runtime)
            args = session.parse_args(['status', '--workdir', str(self.workspace),
                '--state-dir', str(self.root / 'override-state'),
                '--runtime-dir', str(self.root / 'override-runtime')])
            self.assertEqual(args.state_dir, self.root / 'override-state')
            self.assertEqual(args.runtime_dir, self.root / 'override-runtime')
        with mock.patch.object(session.qemu_paths, 'project_settings', return_value={}), \
                mock.patch.dict(os.environ, {'XDG_STATE_HOME': str(self.root / 'xdg')}):
            args = session.parse_args(['status', '--workdir', str(self.workspace)])
            self.assertEqual(args.state_dir, self.root / 'xdg/nosh/qemu')
            self.assertEqual(args.runtime_dir, Path(tempfile.gettempdir()))

    def test_detached_supervisor_keeps_resolved_project_directories(self):
        settings = {'qemuStateDir': str(self.state.parent), 'qemuRuntimeDir': str(self.runtime)}
        with mock.patch.object(session.qemu_paths, 'project_settings', return_value=settings), \
                mock.patch.object(session.qemu_paths, 'guard_session_start', return_value=nullcontext()) as guard, \
                mock.patch.object(session, 'preflight', return_value='/fixture/virtiofsd'), \
                mock.patch.object(session.codex, 'policy', return_value=self.config['resourcePolicy']), \
                mock.patch.object(session, 'live_status', side_effect=[
                    {'status': 'stopped'}, {'status': 'running'}]), \
                mock.patch.object(session.subprocess, 'Popen') as launch, \
                mock.patch('builtins.print'):
            result = session.main(['start', '--detach', '--name', 'fixture',
                                   '--workdir', str(self.workspace)])
        self.assertEqual(result, 0)
        guard.assert_called_once_with(str(self.workspace), self.state.parent, explicit=False)
        command = launch.call_args.args[0]
        for option, expected in (('--state-dir', self.state.parent),
                                 ('--runtime-dir', self.runtime), ('--workdir', self.workspace)):
            self.assertEqual(command[command.index(option) + 1], str(expected))
        args = session.parse_args(['attach', '--workdir', str(self.workspace),
                                  '--state-dir', str(self.state.parent), '--runtime-dir', str(self.runtime)])
        guest = session.SessionGuest(args, {}, self.state, self.runtime, self.config)
        self.assertEqual(guest.paths['disk'], self.state / 'guest.qcow2')
        self.assertEqual(guest.paths['seed'], self.state / 'seed.img')

    def test_explicit_session_reset_does_not_load_unsupported_project_settings(self):
        session.write_json(self.state / 'session.json', self.config)
        (self.state / 'guest.qcow2').write_bytes(b'fixture VM disk')
        with mock.patch.object(session.qemu_paths, 'project_settings',
                               side_effect=ValueError('unsupported schema')) as settings, \
                mock.patch('builtins.print'):
            self.assertEqual(session.main(['reset', '--name', 'fixture',
                '--workdir', str(self.workspace), '--state-dir', str(self.state.parent)]), 0)
        settings.assert_not_called()
        self.assertEqual([path.name for path in self.state.iterdir()], ['session.lock'])

    def test_saved_persistent_root_change_during_preflight_prevents_stale_start(self):
        from nosh.setup import host
        with mock.patch.dict(os.environ, {'XDG_CONFIG_HOME': str(self.root / 'config'),
                                         'XDG_STATE_HOME': str(self.root / 'state')}):
            current = host.open_profile(self.workspace, create=True)[3]
            profile = json.loads(json.dumps(current['profile']))
            profile['host']['qemuStateDir'] = str(self.state.parent)
            profile['host']['qemuRuntimeDir'] = str(self.runtime)
            host.save_profile(self.workspace, profile, current)

            def save_new_root(args):
                selected = host.open_profile(self.workspace)[3]
                value = json.loads(json.dumps(selected['profile']))
                value['host']['qemuStateDir'] = str(self.root / 'new-state')
                host.save_profile(self.workspace, value, selected)
                return '/fixture/virtiofsd'

            with mock.patch.object(session, 'preflight', side_effect=save_new_root), \
                    mock.patch.object(session.codex, 'policy') as policy, \
                    mock.patch.object(session.subprocess, 'Popen') as launch:
                with self.assertRaisesRegex(ValueError, 'changed during startup'):
                    session.main(['start', '--detach', '--name', 'fixture',
                                  '--workdir', str(self.workspace)])
            policy.assert_not_called()
            launch.assert_not_called()
            self.assertFalse((self.state / 'session.json').exists())

    def test_explicit_persistent_root_wins_and_is_registered_for_reset(self):
        from nosh.setup import host
        with mock.patch.dict(os.environ, {'XDG_CONFIG_HOME': str(self.root / 'config'),
                                         'XDG_STATE_HOME': str(self.root / 'state')}):
            _, state, _, _ = host.open_profile(self.workspace, create=True)
            with session.qemu_paths.guard_session_start(self.workspace, self.state.parent, explicit=True):
                pass
            self.assertEqual(host.read_json(state / 'qemu-roots.json')['roots'], [str(self.state.parent)])

    def test_audit_uses_project_persistent_directory(self):
        binding = session.audit_workspace_binding(self.workspace)
        session.write_audit_registry(self.state, {
            **binding, 'runId': 'qemu-fixture',
            'hostSocket': str(self.runtime / 'audit-host.sock'), 'transport': session.AUDIT_TRANSPORT})
        with mock.patch.object(session.qemu_paths, 'project_settings', return_value={
                    'qemuStateDir': str(self.state.parent)}), \
                mock.patch.object(session, 'resolve_audit_node', return_value='/usr/bin/node'), \
                mock.patch.object(session, 'active_unix_socket', return_value=False), \
                mock.patch.object(session.subprocess, 'call', return_value=0) as invoke:
            self.assertEqual(session.run_audit_command([
                'audit', 'status', '--workdir', str(self.workspace)]), 0)
        command = invoke.call_args.args[0]
        self.assertEqual(command[command.index('--state-dir') + 1], str(self.state.parent / '.audit'))

    def create_guard_runtime(self):
        prefix = self.root / 'opt/notty'
        release_staging = prefix / 'lib/notty/nosh-guard/releases/pending'
        runtime = release_staging / 'payload/runtime/node'
        runtime.parent.mkdir(parents=True)
        runtime.write_bytes(b'fixture bundled node runtime\n')
        runtime.chmod(0o755)
        runtime_digest = hashlib.sha256(runtime.read_bytes()).hexdigest()
        manifest_source = (
            f'{runtime_digest}  ./payload/runtime/node\n').encode()
        manifest = release_staging / 'manifest.sha256'
        manifest.write_bytes(manifest_source)
        manifest.chmod(0o644)
        manifest_digest = hashlib.sha256(manifest_source).hexdigest()
        release = release_staging.with_name('fixture-' + manifest_digest)
        release_staging.rename(release)
        current = release.parent.parent / 'current'
        current.symlink_to(Path('releases') / release.name)
        receipt = self.root / 'nosh-guard-install-layout.conf'
        receipt.write_text(
            'SCHEMA_VERSION=1\n'
            f'NOSH_GUARD_PREFIX={prefix}\n'
            f'MANIFEST_SHA256={manifest_digest}\n')
        receipt.chmod(0o644)
        return receipt, release / 'payload/runtime/node'

    def test_audit_node_prefers_manifest_verified_bundled_runtime(self):
        receipt, runtime = self.create_guard_runtime()
        with mock.patch.object(session.shutil, 'which') as which:
            selected = session.resolve_audit_node(receipt, os.getuid())
        self.assertEqual(selected, str(runtime))
        which.assert_not_called()

    def test_audit_node_refuses_tampered_bundle_without_path_fallback(self):
        receipt, runtime = self.create_guard_runtime()
        runtime.write_bytes(b'tampered runtime\n')
        runtime.chmod(0o755)
        with mock.patch.object(session.shutil, 'which') as which, \
                self.assertRaisesRegex(ValueError, 'checksum'):
            session.resolve_audit_node(receipt, os.getuid())
        which.assert_not_called()

    def test_audit_node_uses_path_only_without_an_install_receipt(self):
        missing = self.root / 'missing-install-receipt'
        with mock.patch.object(session.shutil, 'which', return_value='/usr/bin/node'):
            self.assertEqual(
                session.resolve_audit_node(missing, os.getuid()), '/usr/bin/node')

    def test_workspace_binding_uses_host_canonical_identity(self):
        binding = session.audit_workspace_binding(self.workspace)
        metadata = self.workspace.stat()
        self.assertEqual(binding['workdir'], str(self.workspace.resolve()))
        self.assertEqual(
            binding['workspaceKey'],
            hashlib.sha256(str(self.workspace.resolve()).encode()).hexdigest())
        self.assertEqual(binding['workspaceIdentity'], {
            'dev': str(metadata.st_dev), 'ino': str(metadata.st_ino)})

    def test_host_broker_and_collector_stay_outside_guest_exports(self):
        processes = [FakeProcess(), FakeProcess()]
        args = SimpleNamespace(timeout=30)
        with mock.patch.object(session, 'resolve_audit_node', return_value='/usr/bin/node'), \
                mock.patch.object(session.uuid, 'uuid4', return_value=SimpleNamespace(hex='a' * 32)), \
                mock.patch.object(session.secrets, 'token_urlsafe', return_value='p' * 43), \
                mock.patch.object(session.vm, 'start_process', side_effect=processes) as start, \
                mock.patch.object(session.vm, 'run_command') as run, \
                mock.patch.object(session, 'wait_for_audit_socket'), \
                mock.patch.object(session, 'wait_for_collector_ready', return_value={
                    'schemaVersion': 1, 'kind': 'NoshCodexAuditCollectorReady',
                    'ready': True, 'cursorDurable': True,
                    'stats': {'files': 0, 'records': 0, 'emitted': 0,
                              'malformed': 0, 'gaps': 0},
                }), \
                mock.patch.object(session, 'audit_event') as event:
            audit = session.start_host_audit(args, self.state, self.runtime, self.config)
        self.assertEqual(audit['runId'], 'qemu-' + 'a' * 32)
        self.assertEqual(Path(audit['stateDir']), self.state.parent / '.audit')
        self.assertNotIn(Path(audit['stateDir']), [
            Path(entry['source']) for entry in session.exports_for(self.config)[0]])
        broker = start.call_args_list[0].args[0]
        self.assertIn(str(ROOT / 'scripts/nosh-audit-broker.mjs'), broker)
        self.assertIn(str(self.state.parent / '.audit'), broker)
        self.assertEqual(broker[broker.index('--parent-pid') + 1], str(os.getpid()))
        broker_environment = start.call_args_list[0].kwargs['env']
        self.assertEqual(broker_environment['NOSH_AUDIT_PRODUCER_TOKEN'], 'p' * 43)
        self.assertNotIn('p' * 43, broker)
        collector = run.call_args.args[0]
        self.assertIn(self.config['resourcePolicy']['codex'], collector)
        self.assertNotIn('p' * 43, collector)
        self.assertEqual(
            run.call_args.kwargs['env']['NOSH_AUDIT_PRODUCER_TOKEN'], 'p' * 43)
        follow = start.call_args_list[1].args[0]
        self.assertIn('--parent-pid', follow)
        self.assertEqual(follow[follow.index('--parent-pid') + 1], str(os.getpid()))
        self.assertNotIn('p' * 43, follow)
        self.assertEqual(
            start.call_args_list[1].kwargs['env']['NOSH_AUDIT_PRODUCER_TOKEN'],
            'p' * 43)
        event_types = [call.args[1] for call in event.call_args_list]
        self.assertIn('network.capture.incomplete', event_types)
        coverage = next(call.args[2] for call in event.call_args_list
                        if call.args[1] == 'network.capture.incomplete')
        self.assertEqual(coverage['observedLayers'], [])
        self.assertEqual(coverage['reason'], 'qemu-network-sensor-not-configured')
        self.assertTrue((self.state.parent / '.audit' / 'projects'
                         / audit['workspaceKey'] / 'latest.json').exists())
        registry = json.loads((self.state.parent / '.audit' / 'projects'
                               / audit['workspaceKey'] / 'latest.json').read_text())
        self.assertNotIn('producerToken', registry)

    def test_registry_and_query_are_bound_to_the_current_workspace(self):
        binding = session.audit_workspace_binding(self.workspace)
        audit = {
            **binding,
            'runId': 'qemu-current',
            'hostSocket': str(self.runtime / 'audit-host.sock'),
            'transport': session.AUDIT_TRANSPORT,
        }
        session.write_audit_registry(self.state, audit)
        audit_state, pointer, found = session.read_audit_registry(
            self.state.parent, self.workspace)
        self.assertEqual(audit_state, self.state.parent / '.audit')
        self.assertEqual(pointer['runId'], 'qemu-current')
        self.assertEqual(found, binding)

        other = self.root / 'other-workspace'
        other.mkdir(mode=0o700)
        with self.assertRaises(FileNotFoundError):
            session.read_audit_registry(self.state.parent, other)

        with mock.patch.object(session, 'resolve_audit_node', return_value='/usr/bin/node'), \
                mock.patch.object(session, 'active_unix_socket', return_value=True), \
                mock.patch.object(session.subprocess, 'call', return_value=0) as invoke:
            result = session.run_audit_command([
                'audit', 'status', '--workdir', str(self.workspace), '--json',
                '--state-dir', str(self.state.parent),
            ])
        self.assertEqual(result, 0)
        command = invoke.call_args.args[0]
        separator = command.index('--')
        self.assertIn(str(ROOT / 'scripts/nosh-qemu-audit.mjs'), command[:separator])
        self.assertIn('--socket', command[:separator])
        self.assertNotIn('--state-dir', command[separator + 1:])
        self.assertEqual(command[separator + 1:3 + separator], ['status', '--workdir'])

    def test_explicit_retained_run_never_uses_the_live_latest_socket(self):
        binding = session.audit_workspace_binding(self.workspace)
        session.write_audit_registry(self.state, {
            **binding,
            'runId': 'qemu-latest',
            'hostSocket': str(self.runtime / 'audit-host.sock'),
            'transport': session.AUDIT_TRANSPORT,
        })
        with mock.patch.object(session, 'resolve_audit_node', return_value='/usr/bin/node'), \
                mock.patch.object(session, 'active_unix_socket', return_value=True), \
                mock.patch.object(session.subprocess, 'call', return_value=0) as invoke:
            session.run_audit_command([
                'audit', 'verify', '--workdir', str(self.workspace),
                '--state-dir=' + str(self.state.parent), '--run', 'qemu-older', '--full',
            ])
        command = invoke.call_args.args[0]
        separator = command.index('--')
        self.assertNotIn('--socket', command[:separator])
        self.assertEqual(command[command.index('--run-id') + 1], 'qemu-older')

    def test_unqualified_audit_routes_qemu_only_project_before_guard(self):
        project = self.workspace / '.nosh'
        project.mkdir(mode=0o700)
        (project / 'project.json').write_text(json.dumps({
            'schemaVersion': 1,
            'kind': 'NoshProject',
            'environments': ['qemu'],
        }))
        result = subprocess.run([
            'bash', str(ROOT / 'scripts/nosh.sh'), 'audit', 'status',
            '--workdir', str(self.workspace), '--state-dir', str(self.state.parent),
        ], text=True, capture_output=True, timeout=30)
        self.assertEqual(result.returncode, 2)
        self.assertIn('no QEMU audit run exists for workspace', result.stderr)

    def test_audit_schema_mismatch_reports_version_and_preserves_project_file(self):
        project = self.workspace / '.nosh'
        project.mkdir(mode=0o700)
        target = project / 'project.json'
        for version in (None, True, 99):
            value = {'kind': 'NoshProject', 'environments': ['qemu']}
            if version is not None:
                value['schemaVersion'] = version
            before = json.dumps(value).encode()
            target.write_bytes(before)
            result = subprocess.run(['bash', str(ROOT / 'scripts/nosh.sh'), 'audit', 'status',
                '--workdir', str(self.workspace)], text=True, capture_output=True, timeout=30)
            self.assertEqual(result.returncode, 2)
            self.assertIn('saved schemaVersion=', result.stderr)
            self.assertIn('supported schemaVersion=1', result.stderr)
            self.assertIn(str(target), result.stderr)
            self.assertEqual(target.read_bytes(), before)

    def test_collector_readiness_is_exact_and_bounded(self):
        value = {
            'schemaVersion': 1,
            'kind': 'NoshCodexAuditCollectorReady',
            'ready': True,
            'cursorDurable': True,
            'stats': {'files': 1, 'records': 2, 'emitted': 3, 'malformed': 0, 'gaps': 0},
        }
        self.assertEqual(session.collector_readiness(value), value)
        for mutation in (
                {**value, 'extra': True},
                {**value, 'cursorDurable': False},
                {**value, 'stats': {**value['stats'], 'files': -1}},
                {**value, 'stats': {**value['stats'], 'files': 9007199254740992}}):
            with self.assertRaisesRegex(ValueError, 'invalid readiness'):
                session.collector_readiness(mutation)

    def test_ssh_uses_authenticated_streamlocal_reverse_forward(self):
        args = session.parse_args(['attach', '--workdir', str(self.workspace)])
        guest = session.SessionGuest(args, {}, self.state, self.runtime, self.config)
        guest.port = 22022
        audit = {
            'hostSocket': str(self.runtime / 'audit-host.sock'),
            'runId': 'qemu-fixture',
            'workspaceKey': 'a' * 64,
        }
        tunnel = FakeProcess()
        result = subprocess.CompletedProcess([], 0, b'', b'')
        with mock.patch.object(guest, 'ssh', return_value=result) as ssh, \
                mock.patch.object(session.vm, 'start_process', return_value=tunnel) as start:
            self.assertIs(guest.start_audit_tunnel(audit), tunnel)
        command = start.call_args.args[0]
        self.assertIn('ExitOnForwardFailure=yes', command)
        self.assertIn('StreamLocalBindUnlink=yes', command)
        self.assertIn('StreamLocalBindMask=0177', command)
        self.assertIn(
            f'{session.AUDIT_GUEST_SOCKET}:{audit["hostSocket"]}', command)
        remote_commands = [call.args[0] for call in ssh.call_args_list]
        self.assertTrue(any(command[0] == 'curl' and '--unix-socket' in command
                            for command in remote_commands))

    def test_nested_container_is_recreated_with_only_capability_metadata(self):
        args = session.parse_args(['attach', '--workdir', str(self.workspace)])
        guest = session.SessionGuest(args, {}, self.state, self.runtime, self.config)
        audit = {'runId': 'qemu-fixture', 'workspaceKey': 'b' * 64}
        calls = []

        def ssh(command, **kwargs):
            calls.append(command)
            if command[:3] == ['python3', '-I', '-S']:
                return subprocess.CompletedProcess(command, 0, b'/home/notty\n', b'')
            if command[:3] == ['bash', '-c', 'docker image inspect nosh-qemu-codex >/dev/null 2>&1 && echo yes || echo no']:
                return subprocess.CompletedProcess(command, 0, b'yes\n', b'')
            return subprocess.CompletedProcess(command, 0, b'', b'')

        with mock.patch.object(guest, 'ssh', side_effect=ssh):
            guest.start_nosh(audit)
        launch = calls[-1]
        self.assertEqual(launch[0], 'env')
        self.assertIn(f'NOSH_AUDIT_SOCKET={session.AUDIT_GUEST_SOCKET}', launch)
        self.assertIn('NOSH_AUDIT_RUN_ID=qemu-fixture', launch)
        self.assertIn('NOSH_AUDIT_WORKSPACE_KEY=' + 'b' * 64, launch)
        self.assertIn('NOSH_AUDIT_REQUIRED=true', launch)
        self.assertIn('NOSH_AUDIT_TRANSPORT=ssh-streamlocal-v1', launch)
        self.assertFalse(any('NOSH_AUDIT_PRODUCER_TOKEN' in value for value in launch))
        self.assertIn('recreate', launch)
        self.assertEqual(launch[launch.index('--agents') + 1], 'none')
        self.assertEqual(launch[launch.index('--profile') + 1], session.CODEX_PROFILE_NAME)
        self.assertNotIn('--codex-home', launch)
        self.assertNotIn('--agent-settings', launch)
        self.assertNotIn(str(self.state.parent / '.audit'), launch)
        self.assertTrue(any(command[:3] == ['docker', 'image', 'inspect'] for command in calls))
        self.assertFalse(any('build-nosh.sh' in ' '.join(command) for command in calls))
        projection_install = next(command for command in calls
                                  if command[:3] == ['sudo', '-n', 'python3'])
        self.assertIn('os.fchmod(fd,0o644)', projection_install[4])
        record = json.loads(projection_install[-1])
        self.assertEqual(record['version'], 1)
        self.assertEqual(record['generation'], self.config['resourcePolicy']['generation'])
        self.assertTrue(all(mount['source'].startswith('/run/nosh-codex-')
                            for mount in record['mounts']))

    def test_paired_guest_launch_requires_both_existing_images_without_acquisition(self):
        args = session.parse_args(['attach', '--workdir', str(self.workspace)])
        guest = session.SessionGuest(args, {}, self.state, self.runtime, {**self.config, 'collab': True})
        calls = []
        def missing(command, **kwargs):
            calls.append(command)
            if command[-1] == 'nosh-service:latest':
                raise session.vm.HarnessError('missing fixture image')
            return subprocess.CompletedProcess(command, 0, b'sha256:fixture\n', b'')
        with mock.patch.object(guest, 'ssh', side_effect=missing), \
                mock.patch.dict(os.environ, {'NOSH_SERVICE_IMAGE': 'nosh-service:latest'}):
            with self.assertRaisesRegex(ValueError, 'Provide the existing local guest image'):
                guest.start_nosh({'runId': 'qemu-fixture', 'workspaceKey': 'b' * 64})
        self.assertEqual(len(calls), 2)
        self.assertTrue(all(command[:3] == ['docker', 'image', 'inspect'] for command in calls))

    def test_guest_watchdog_powers_off_if_host_audit_capability_disappears(self):
        args = session.parse_args(['attach', '--workdir', str(self.workspace)])
        guest = session.SessionGuest(args, {}, self.state, self.runtime, self.config)
        audit = {'runId': 'qemu-fixture'}
        result = subprocess.CompletedProcess([], 0, b'', b'')
        with mock.patch.object(guest, 'ssh', return_value=result) as ssh:
            guest.start_audit_watchdog(audit)
        launch = ssh.call_args_list[0].args[0]
        self.assertIn('systemd-run', launch)
        script = launch[-1]
        self.assertIn(str(session.AUDIT_GUEST_SOCKET), script)
        self.assertIn('runId=qemu-fixture', script)
        self.assertIn('nosh.sh stop', script)
        self.assertIn('sudo -n -u noshqemu --', script)
        self.assertIn('XDG_STATE_HOME=/home/noshqemu/.local/state', script)
        self.assertIn('--name nosh-qemu-codex', script)
        self.assertIn('systemctl poweroff', script)
        self.assertEqual(ssh.call_args_list[1].args[0][-2:],
                         ['--quiet', 'nosh-audit-watchdog.service'])

    def test_legacy_launcher_mounts_only_valid_forwarded_socket(self):
        socket_directory = self.root / 'forward'
        socket_directory.mkdir(mode=0o700)
        socket_path = socket_directory / 'audit.sock'
        listener = socket.socket(socket.AF_UNIX)
        self.addCleanup(listener.close)
        listener.bind(str(socket_path))
        socket_path.chmod(0o600)
        binary = self.root / 'bin'
        binary.mkdir()
        docker = binary / 'docker'
        docker.write_text('#!' + sys.executable + '\n'
            'import json,sys\n'
            'if sys.argv[1:3] == ["image", "inspect"]:\n'
            ' print(json.dumps({"Env":["HOME=/home/notty"],"User":"notty"}))\n'
            'else: raise SystemExit("unexpected Docker operation in dry-run fixture")\n')
        docker.chmod(0o700)
        environment = {
            **os.environ,
            'PATH': str(binary) + os.pathsep + os.environ['PATH'],
            'HOME': str(self.root),
            'CODEX_HOME': str(self.codex),
            'NOSH_AUDIT_SOCKET': str(socket_path),
            'NOSH_AUDIT_RUN_ID': 'qemu-fixture',
            'NOSH_AUDIT_WORKSPACE_KEY': hashlib.sha256(
                str(self.workspace.resolve()).encode()).hexdigest(),
            'NOSH_AUDIT_REQUIRED': 'true',
            'NOSH_AUDIT_TRANSPORT': 'ssh-streamlocal-v1',
        }
        result = subprocess.run([
            'bash', str(ROOT / 'scripts/nosh.sh'), '--dry-run',
            '--security-mode', 'legacy', '--workdir', str(self.workspace),
            '--agents', 'none', '--no-start-app', '--no-collab', '--noauth', '--no-oauth',
        ], env=environment, text=True, capture_output=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        command = result.stdout + result.stderr
        self.assertIn(f'{socket_path}:/run/nosh-audit.sock:ro', command)
        self.assertIn('NOSH_AUDIT_SOCKET=/run/nosh-audit.sock', command)
        self.assertIn('NOSH_AUDIT_REQUIRED=true', command)
        self.assertIn('io.notty.audit.transport=ssh-streamlocal-v1', command)
        self.assertNotIn(str(self.state.parent / '.audit'), command)


if __name__ == '__main__':
    unittest.main()
