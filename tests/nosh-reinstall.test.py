#!/usr/bin/env python3
"""Fixture-only reinstall checks; no Docker, host service, or reset is invoked."""
import contextlib
import copy
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'lib'))
from nosh import reinstall


class ReinstallTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='nosh-reinstall-test-')
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.home = self.root / 'home'
        self.source = self.root / 'source'
        self.workspace = self.root / 'workspace'
        for directory in (self.home, self.source, self.workspace):
            directory.mkdir(mode=0o700)
        self.patches = contextlib.ExitStack()
        self.addCleanup(self.patches.close)
        self.patches.enter_context(patch.object(Path, 'home', return_value=self.home))
        self.patches.enter_context(patch.dict(os.environ, {
            'XDG_CONFIG_HOME': str(self.home / '.config'),
            'XDG_DATA_HOME': str(self.home / '.local/share'),
            'XDG_STATE_HOME': str(self.home / '.local/state'),
            'XDG_CACHE_HOME': str(self.home / '.cache'),
        }))
        self.calls = []
        self.containers = {}
        self.networks = {}
        self.root_captures = []
        self.images = {}
        self.command_failure = None
        self.events = []
        self.installation = {
            'packaged': False, 'sourceRoot': str(self.source),
            'guardPrefix': '/opt/notty', 'guardReady': False,
            'binDir': str(self.home / '.local/bin'),
        }
        self.preserved = {
            self.write(self.source / 'src/main.js', b'export const source = true;\n'): b'export const source = true;\n',
            self.write(self.source / '.git/config', b'[core]\n\trepositoryformatversion = 0\n'): b'[core]\n\trepositoryformatversion = 0\n',
            self.write(self.workspace / 'project.txt', b'keep project source'): b'keep project source',
            self.write(self.workspace / 'node_modules/fixture/index.js', b'keep installed dependency'): b'keep installed dependency',
            self.write(self.home / '.codex/auth.json', b'keep credentials'): b'keep credentials',
            self.write(self.home / '.codex/sessions/session.jsonl', b'keep conversation'): b'keep conversation',
            self.write(self.home / '.cache/nosh/build-cache', b'keep cache'): b'keep cache',
        }
        for relative in ('docker/Dockerfile.nosh', 'docker/Dockerfile.nosh-setup',
                         'scripts/build-nosh-guard-host-bundle.sh', 'scripts/install-nosh-launchers.sh'):
            self.write(self.source / relative, b'# isolated source fixture\n')

    def write(self, path, content):
        for directory in reversed((path.parent, *path.parent.parents)):
            if directory == self.root or directory.is_relative_to(self.root):
                directory.mkdir(exist_ok=True, mode=0o700)
        path.write_bytes(content)
        path.chmod(0o600)
        return path

    def assert_preserved(self):
        for path, content in self.preserved.items():
            with self.subTest(preserved=path):
                self.assertEqual(path.read_bytes(), content)

    def add_container(self, letter, *, labels=None, image=None, mounts=None,
                      user=None, command=None, name=None):
        identity = letter * 64
        item = {
            'Id': identity, 'Name': '/' + (name or 'fixture-' + letter),
            'Image': image or 'sha256:' + 'a' * 64,
            'Config': {'Labels': labels or {}, 'User': user or f'{os.getuid()}:{os.getgid()}',
                       'Cmd': command or ['node', 'server.js'], 'Entrypoint': []},
            'State': {'Running': True, 'Status': 'running'},
            'Mounts': mounts or [], 'HostConfig': {'NetworkMode': 'bridge'},
        }
        self.containers[identity] = item
        return identity

    def fake_run(self, argv, **options):
        argv = list(map(str, argv))
        self.calls.append(argv)
        if argv == ['sudo', '-n', '-v']:
            return subprocess.CompletedProcess(argv, 0, '', '')
        if argv[:3] == ['sudo', '-n', '--'] and argv[-1].endswith('/scripts/nosh-reinstall-burp-inventory.py'):
            return subprocess.CompletedProcess(argv, 0, json.dumps({'captures': self.root_captures}), '')
        if self.command_failure and self.command_failure(argv):
            return subprocess.CompletedProcess(argv, 17, '', 'simulated command failure')
        if argv[:3] == ['docker', 'network', 'ls']:
            return subprocess.CompletedProcess(argv, 0, '\n'.join(self.networks), '')
        if argv[:3] == ['docker', 'network', 'inspect']:
            return subprocess.CompletedProcess(argv, 0,
                json.dumps([copy.deepcopy(self.networks[identity]) for identity in argv[3:]]), '')
        if argv[:2] == ['docker', 'ps'] or argv[:3] == ['docker', 'container', 'ls']:
            return subprocess.CompletedProcess(argv, 0, '\n'.join(self.containers), '')
        if argv[:3] == ['docker', 'context', 'inspect']:
            return subprocess.CompletedProcess(argv, 0, 'unix:///fixture/docker.sock\n', '')
        if argv[:2] == ['docker', 'inspect'] or argv[:3] == ['docker', 'container', 'inspect']:
            selected = argv[2:] if argv[1] == 'inspect' else argv[3:]
            if any(identity not in self.containers for identity in selected):
                return subprocess.CompletedProcess(argv, 1, '', 'Error: No such object')
            return subprocess.CompletedProcess(argv, 0,
                json.dumps([copy.deepcopy(self.containers[identity]) for identity in selected]), '')
        if argv[:2] == ['docker', 'stop']:
            self.containers[argv[-1]]['State'].update(Running=False, Status='exited')
            return subprocess.CompletedProcess(argv, 0, argv[-1], '')
        if argv[:2] == ['docker', 'rm']:
            self.containers.pop(argv[-1], None)
            return subprocess.CompletedProcess(argv, 0, argv[-1], '')
        if '--check-json' in argv:
            return subprocess.CompletedProcess(argv, 0, json.dumps(self.installation), '')
        if argv[0] == 'dpkg-query':
            return subprocess.CompletedProcess(argv, 1, '', '')
        if argv == ['fixture-install']:
            self.events.append('install')
            return subprocess.CompletedProcess(argv, 0, '', '')
        self.fail('unexpected external operation: ' + repr(argv))

    def add_pair(self, name='fixture', workspace=None):
        workspace = workspace or self.workspace
        pair_id = '11111111-1111-4111-8111-111111111111'
        record = {'schemaVersion': 1, 'pairId': pair_id, 'workspace': str(workspace),
                  'name': name, 'serviceName': name + '-services', 'status': 'running',
                  'serviceMounts': {}}
        for role, letter in (('workload', 'a'), ('service', 'b')):
            image = 'sha256:' + letter * 64
            record[role + 'Id'] = self.add_container(letter, image=image, labels={
                'io.notty.pair.id': pair_id, 'io.notty.pair.workspace': str(workspace),
                'io.notty.pair.role': role}, name=name if role == 'workload' else name + '-services')
            record[role + 'ImageId'] = image
        directory = self.home / '.local/state/nosh/pairs' / hashlib.sha256(name.encode()).hexdigest()
        self.write(directory / 'pair.json', json.dumps(record).encode())
        return record

    def plan(self):
        with patch.object(reinstall.refresh_install, 'discover', return_value=copy.deepcopy(self.installation)):
            return reinstall.discover(self.workspace, self.source, run=self.fake_run)

    def transaction(self, plan=None):
        plan = plan or self.plan()
        run_id = '1' * 32
        directory = reinstall._private(reinstall.runs_root() / run_id)
        journal = {'schemaVersion': 1, 'operation': 'reinstall', 'runId': run_id,
                   'uid': os.getuid(), 'sourceRoot': str(self.source), 'plan': plan,
                   'completed': [], 'results': {}, 'stage': 'discovered'}
        reinstall._save(directory, journal)
        prepared = {'images': [], 'installation': {'reinstallCommands': [['fixture-install']]}}
        prepare = self.patches.enter_context(patch.object(reinstall, 'prepare', return_value=prepared))
        self.patches.enter_context(patch.object(reinstall, 'verify_prepared',
            side_effect=lambda *args, **kwargs: self.events.append('verify prepared')))
        uninstall = self.patches.enter_context(patch.object(reinstall.refresh_install, 'uninstall',
            side_effect=lambda *args, **kwargs: self.events.append('uninstall')))
        self.patches.enter_context(patch.object(reinstall, '_publication',
            side_effect=lambda *args, **kwargs: self.events.append('publish images')))
        self.patches.enter_context(patch.object(reinstall.refresh_install, 'discover',
            return_value={**self.installation, 'ready': True, 'launchersReady': True, 'guardReady': True}))
        return journal, directory, prepare, uninstall

    def inventory(self):
        return reinstall.inventory_containers(reinstall.roots(), self.installation,
                                               run=self.fake_run)

    def test_burp_receipt_controls_desktop_and_network_cleanup(self):
        capture = '22222222-2222-4222-8222-222222222222'
        attempt = '33333333-3333-4333-8333-333333333333'
        image = 'sha256:' + 'e' * 64
        cid = self.add_container('c', image=image, labels={'io.notty.burp.capture': capture, 'io.notty.burp.attempt': attempt})
        nid = 'd' * 64
        self.networks[nid] = {'Id': nid, 'Labels': {'io.notty.burp.capture': capture, 'io.notty.burp.attempt': attempt}}
        root = self.home / '.local/state/nosh/burp' / capture
        self.write(root / 'session.json', json.dumps({'schemaVersion': 1, 'provider':'burp', 'captureId':capture,
            'ownerUid':os.getuid(), 'root':str(root), 'containerId':cid, 'imageId':image,
            'attemptId':attempt, 'networkId':nid}).encode())
        plan = self.plan()
        self.assertEqual(plan['runtime']['containers'][0]['kind'], 'burp')
        self.assertEqual(plan['runtime']['networks'][0]['kind'], 'burp')
        payload = self.root / 'prepared'
        node = self.write(payload / 'bundle/replacement/payload/runtime/node', b'fixture')
        node.chmod(0o700)
        helper = self.write(payload / 'bundle/replacement/payload/scripts/nosh-reinstall-burp-stop.mjs', b'fixture')
        prepared = {'installation': {'payload': str(payload)}}
        with patch.object(reinstall.refresh_install, 'verify_prepared') as verify, patch.object(reinstall, 'call') as call:
            reinstall.stop_burp_sessions(plan, prepared)
        verify.assert_called_once_with(prepared['installation'])
        call.assert_called_once()
        self.assertEqual(call.call_args.args[0], [str(node), str(helper), capture, str(os.getuid()), str(root.parent)])

    def test_older_ready_guard_uses_readonly_root_inventory_without_capture_cli(self):
        self.installation['guardReady'] = True
        capture = '33333333-3333-4333-8333-333333333333'
        attempt = '44444444-4444-4444-8444-444444444444'
        image = 'sha256:' + 'e' * 64
        cid = self.add_container('c', image=image, labels={'io.notty.burp.capture': capture, 'io.notty.burp.attempt': attempt})
        self.root_captures = [{'schemaVersion':1, 'provider':'burp', 'captureId':capture,
            'ownerUid': 1001, 'root':'/var/lib/nosh-guard/burp/' + capture, 'containerId':cid,
            'imageId':image, 'attemptId':attempt}]
        inventory = self.inventory()
        selected = inventory['containers'][0]
        self.assertEqual(selected['cleanupOwner'], {'privileged':True, 'ownerUid':1001, 'root':'/var/lib/nosh-guard/burp'})
        self.assertFalse(any('capture' in command or '/opt/notty/bin/nosh-guard' in command for command in self.calls))
        self.assertTrue(any(command[-1].endswith('nosh-reinstall-burp-inventory.py') for command in self.calls))
        payload = self.root / 'prepared'
        node = self.write(payload / 'bundle/replacement/payload/runtime/node', b'fixture'); node.chmod(0o700)
        helper = self.write(payload / 'bundle/replacement/payload/scripts/nosh-reinstall-burp-stop.mjs', b'fixture')
        with patch.object(reinstall.refresh_install, 'verify_prepared'), patch.object(reinstall, 'call') as call:
            reinstall.stop_burp_sessions({'runtime':inventory}, {'installation':{'payload':str(payload)}})
        self.assertEqual(call.call_args.args[0], ['sudo', '--', str(node), str(helper), capture, '1001', '/var/lib/nosh-guard/burp'])

    def test_capture_cleanup_requires_unchanged_verified_staged_bundle(self):
        record = {'kind':'burp', 'captureId':'33333333-3333-4333-8333-333333333333'}
        plan = {'runtime': {'containers':[record], 'networks':[]}}
        with self.assertRaisesRegex(ValueError, 'verified replacement runtime'):
            reinstall.stop_burp_sessions(plan, run=self.fake_run)
        with patch.object(reinstall.refresh_install, 'verify_prepared', side_effect=ValueError('changed')):
            with self.assertRaisesRegex(ValueError, 'changed'):
                reinstall.stop_burp_sessions(plan, {'installation':{}}, run=self.fake_run)
        self.assertEqual(self.calls, [])

    def test_stopped_burp_archive_viewer_remains_owned_for_cleanup(self):
        capture = '22222222-2222-4222-8222-222222222222'
        attempt = '33333333-3333-4333-8333-333333333333'
        cid = self.add_container('c', labels={'io.notty.burp.viewer':capture, 'io.notty.burp.attempt':attempt})
        pin = 'sha256:' + 'a' * 64
        self.containers[cid]['Config']['Image'] = 'mitmproxy/mitmproxy@' + pin
        root = self.home / '.local/state/nosh/burp' / capture
        self.write(root / 'session.json', json.dumps({'schemaVersion':1, 'provider':'burp', 'captureId':capture,
            'ownerUid':os.getuid(), 'root':str(root), 'stopped':True,
            'recorder':{'collectorIdentity':{'collectorImageDigest':pin}},
            'viewer':{'containerId':cid, 'attemptId':attempt}}).encode())
        self.assertEqual(self.plan()['runtime']['containers'][0]['kind'], 'burp')

    def test_unowned_burp_network_blocks_before_receipt_deletion(self):
        nid = 'd' * 64
        self.networks[nid] = {'Id':nid, 'Labels': {'io.notty.burp.capture':'22222222-2222-4222-8222-222222222222',
                                                'io.notty.burp.attempt':'missing'}}
        with self.assertRaisesRegex(Exception, 'Burp network has no verified cleanup owner'):
            self.plan()
        self.assert_preserved()

    def test_generated_state_inventory_preserves_source_credentials_sessions_and_caches(self):
        setup = self.write(self.workspace / '.nosh/setup.json', b'{"old":true}')
        self.write(self.home / '.config/nosh/defaults.json', b'{"old":true}')
        selected = reinstall.generated_paths(self.workspace, self.source)
        targets = [Path(entry['path']) for entry in selected]
        self.assertTrue(any(setup == target or setup.is_relative_to(target) for target in targets))
        for retained in self.preserved:
            self.assertFalse(any(retained == target or retained.is_relative_to(target) for target in targets),
                             f'fresh-state cleanup selected preserved data: {retained}')
        self.assertEqual(setup.read_bytes(), b'{"old":true}', 'inventory must not change saved setup')
        self.assert_preserved()

    def test_same_device_bind_mount_blocks_recursive_cleanup(self):
        root = self.home / '.config/nosh'
        self.write(root / 'mounted/valuable.txt', b'keep mounted data')
        original = Path.read_text
        def mountinfo(path, *args, **kwargs):
            if str(path) == '/proc/self/mountinfo':
                return f'1 0 0:1 / {root / "mounted"} rw - tmpfs tmpfs rw\n'
            return original(path, *args, **kwargs)
        with patch.object(Path, 'read_text', mountinfo):
            with self.assertRaisesRegex(ValueError, 'mounted storage'):
                reinstall._path_record(root)
        self.assertEqual((root / 'mounted/valuable.txt').read_bytes(), b'keep mounted data')

    def test_foreground_containers_stop_before_exclusive_startup_reservation(self):
        self.add_pair()
        journal, directory, _, _ = self.transaction()
        original = reinstall.maintenance.reserve
        @contextlib.contextmanager
        def checked_reservation(*args, **kwargs):
            self.assertTrue(self.containers)
            self.assertTrue(all(not item['State']['Running'] for item in self.containers.values()))
            with original(*args, **kwargs):
                yield
        with patch.object(reinstall.maintenance, 'reserve', checked_reservation):
            reinstall.execute(journal, directory, run=self.fake_run)

    def test_collaborative_checkout_file_mode_is_allowed_without_relaxing_artifacts(self):
        path = self.source / 'docker/Dockerfile.nosh'
        path.chmod(0o664)
        self.assertEqual(reinstall.source_file(path), path)
        with self.assertRaises(ValueError):
            reinstall.refresh_install._file(path)
        path.chmod(0o666)
        with self.assertRaises(ValueError):
            reinstall.source_file(path)

    def test_cli_renders_diagnostics_without_secondary_exception(self):
        with patch.object(reinstall, 'main', side_effect=reinstall.blocked('fixture failure')):
            stream = io.StringIO()
            with contextlib.redirect_stderr(stream):
                self.assertEqual(reinstall.cli([]), 1)
            self.assertIn('fixture failure', stream.getvalue())
            self.assertNotIn('AttributeError', stream.getvalue())

    def test_qemu_session_blocks_discovery_and_preserves_disk(self):
        root = self.home / '.local/state/nosh/qemu/example'
        record = self.write(root / 'session.json', b'{}')
        disk = self.write(root / 'disk.qcow2', b'valuable disk')
        with self.assertRaisesRegex(ValueError, 'QEMU sessions'):
            self.plan()
        self.assertEqual(disk.read_bytes(), b'valuable disk')
        self.assertTrue(record.exists())
        self.assertFalse(any(argv[:2] == ['docker', 'stop'] for argv in self.calls))

    def test_qemu_scan_allows_owned_collaborative_index_without_changing_modes(self):
        index = self.home / '.local/state/nosh/repositories'
        index.mkdir(parents=True, mode=0o775)
        index.chmod(0o775)
        self.plan()
        self.assertEqual(index.stat().st_mode & 0o777, 0o775)

    def test_qemu_scan_reports_unsafe_matched_record_path(self):
        path = self.write(self.home / '.local/state/nosh/repositories/fixture/qemu-roots.json',
                          b'{"roots": []}')
        path.chmod(0o664)
        with self.assertRaisesRegex(ValueError, 'cannot inspect a private runtime record') as error:
            self.plan()
        self.assertIn(str(path), str(error.exception))
        self.assertIn('stat --', str(error.exception))

    def test_custom_qemu_registry_is_checked_before_cleanup(self):
        custom = self.root / 'external-vms'
        self.write(custom / 'example/session.json', b'{}')
        self.write(self.home / '.local/state/nosh/repositories/fixture/qemu-roots.json',
                   json.dumps({'roots': [str(custom)]}).encode())
        with self.assertRaisesRegex(ValueError, 'QEMU sessions'):
            self.plan()

    def test_dry_run_never_prepares_reserves_or_mutates_state(self):
        self.add_pair()
        self.write(self.workspace / '.nosh/setup.json', b'old setup')
        before = reinstall.install_reset.snapshot(self.root)
        with patch.object(reinstall, 'host_only'), \
                patch.object(reinstall.refresh_install, 'discover', return_value=self.installation), \
                patch.object(reinstall, 'prepare') as prepare, \
                patch.object(reinstall, 'execute') as execute, \
                contextlib.redirect_stdout(io.StringIO()):
            code = reinstall.main(['--workdir', str(self.workspace), '--dry-run'],
                                  source_root=self.source, run=self.fake_run)
        self.assertEqual(code, 0)
        prepare.assert_not_called()
        execute.assert_not_called()
        self.assertEqual(reinstall.install_reset.snapshot(self.root), before)

    def test_missing_host_tool_stops_before_inventory_or_journal_creation(self):
        original_exists = Path.exists
        def exists(path):
            if str(path) in ('/.dockerenv', '/run/.containerenv'):
                return False
            return original_exists(path)
        with patch.object(Path, 'exists', exists), patch.object(reinstall.os, 'geteuid', return_value=1000), \
                patch.dict(os.environ, {'SUDO_UID': '', 'SUDO_GID': '', 'SUDO_USER': '', 'container': ''}), \
                patch.object(reinstall.shutil, 'which', side_effect=lambda name: None if name == 'docker' else '/fixture/' + name), \
                patch.object(reinstall, 'execute') as execute:
            with self.assertRaisesRegex(ValueError, 'required host tools.*missing'):
                reinstall.main(['--workdir', str(self.workspace)], source_root=self.source, run=self.fake_run)
        execute.assert_not_called()
        self.assertEqual(self.calls, [])
        self.assertFalse(reinstall.runs_root().exists())
        self.assert_preserved()

    def test_generated_state_refuses_redirected_workspace_cleanup(self):
        target = self.root / 'outside-nosh'
        sentinel = self.write(target / 'setup.json', b'outside project')
        (self.workspace / '.nosh').symlink_to(target, target_is_directory=True)
        with self.assertRaises(ValueError):
            reinstall.generated_paths(self.workspace, self.source)
        self.assertEqual(sentinel.read_bytes(), b'outside project')
        self.assertTrue((self.workspace / '.nosh').is_symlink())
        self.assert_preserved()

    def test_orphan_capture_network_blocks_cleanup_and_preserves_receipts(self):
        identity = 'e' * 64
        self.networks[identity] = {'Id': identity, 'Name': 'capture-orphan', 'Labels': {
            'io.notty.guard.http-attempt': 'attempt-1', 'io.notty.guard.http-run': 'run-1'}}
        receipt = self.write(self.home / '.local/state/nosh/capture-receipt.json', b'ownership receipt')
        with self.assertRaisesRegex(ValueError, 'network has no verified selected cleanup owner') as error:
            self.plan()
        self.assertIn('docker network inspect ' + identity, str(error.exception))
        self.assertEqual(receipt.read_bytes(), b'ownership receipt')
        self.assertIn(identity, self.networks)
        self.assertFalse(any(argv[:2] in (['docker', 'stop'], ['docker', 'rm']) for argv in self.calls))

    def test_capture_network_requires_exact_session_receipt(self):
        self.installation['guardReady'] = True
        collector = self.add_container('c', labels={'io.notty.guard.http-attempt': 'attempt-1',
                                                   'io.notty.guard.http-run': 'run-1'})
        identity = 'e' * 64
        self.networks[identity] = {'Id': identity, 'Labels': {
            'io.notty.guard.http-attempt': 'attempt-1', 'io.notty.guard.http-run': 'run-1'}}
        records = [{'runId': 'run-1', 'httpCaptureSession': {
            'attemptId': 'attempt-1', 'containerId': collector, 'networkId': identity}}]
        with patch.object(reinstall, 'guard_records', return_value=records):
            self.assertEqual(self.inventory()['networks'], [
                {'id': identity, 'guardRun': 'run-1', 'attempt': 'attempt-1'}])
        records[0]['httpCaptureSession']['networkId'] = 'f' * 64
        with patch.object(reinstall, 'guard_records', return_value=records):
            with self.assertRaisesRegex(ValueError, 'network has no verified selected cleanup owner'):
                self.inventory()

    def test_capture_attempt_receipt_and_exact_viewer_contract_are_recognized(self):
        self.installation['guardReady'] = True
        capture = self.add_container('c', labels={'io.notty.guard.http-attempt': 'attempt-1',
                                                'io.notty.guard.http-run': 'run-1'})
        flow = self.home / '.nosh/captures/run-1/http-capture/flows.mitm'
        self.write(flow, b'flow')
        self.write(self.home / '.nosh/http-captures/run-1.json', json.dumps({
            'schemaVersion': 1, 'runId': 'run-1', 'flowPath': str(flow)}).encode())
        viewer = self.add_container('d', mounts=[{'Type': 'bind', 'Source': str(flow),
            'Destination': '/capture/flows.mitm', 'RW': False}], command=[
            '--no-server', '--rfile', '/capture/flows.mitm', '--web-host', '0.0.0.0',
            '--web-port', '8081', '--no-web-open-browser', '--set', 'confdir=/tmp/mitmproxy'])
        self.containers[viewer]['Config']['Entrypoint'] = ['mitmweb']
        records = [{'runId': 'run-1', 'httpCaptureSession': {'attemptId': 'attempt-1', 'containerId': capture}}]
        with patch.object(reinstall, 'guard_records', return_value=records):
            found = self.inventory()
        self.assertEqual({item['id']: item['kind'] for item in found['containers']},
                         {capture: 'capture', viewer: 'viewer'})
        self.assertEqual(found['unknown'], [])
        records[0]['httpCaptureSession']['containerId'] = 'e' * 64
        with patch.object(reinstall, 'guard_records', return_value=records):
            found = self.inventory()
        self.assertEqual([item['id'] for item in found['unknown']], [capture])

    def test_names_and_inherited_image_abis_do_not_authorize_container_removal(self):
        ordinary = self.add_container('a', name='nosh-personal-work', labels={
            'io.notty.guard.runner-abi': '1', 'io.notty.workload-broker-abi': '1'})
        self.add_container('b', name='nosh-setup-personal', labels={'io.notty.setup.ui-abi': '1'})
        self.add_container('c', image=self.containers[ordinary]['Image'])
        inventory = self.inventory()
        self.assertEqual(inventory['containers'], [])
        self.assertEqual(inventory['unknown'], [])
        self.assertFalse(any(argv[:2] in (['docker', 'stop'], ['docker', 'rm']) for argv in self.calls))
        self.assertEqual(len(self.containers), 3)

    def test_explicit_pair_claim_without_private_receipt_is_unknown_not_removable(self):
        identity = self.add_container('d', labels={
            'io.notty.pair.id': '11111111-1111-4111-8111-111111111111',
            'io.notty.pair.workspace': str(self.workspace), 'io.notty.pair.role': 'workload'})
        inventory = self.inventory()
        self.assertEqual(inventory['containers'], [])
        self.assertTrue(inventory['unknown'])
        self.assertIn(identity, json.dumps(inventory['unknown']))
        self.assertIn(identity, self.containers)

    def test_current_pair_receipts_cover_both_roles_across_workspaces(self):
        other = self.root / 'other-workspace'
        other.mkdir(mode=0o700)
        record = self.add_pair(workspace=other)
        unrelated = self.add_container('f', image=record['workloadImageId'], name='personal-work')
        inventory = self.inventory()
        self.assertEqual(inventory['unknown'], [])
        self.assertEqual({entry['id'] for entry in inventory['containers']},
                         {record['workloadId'], record['serviceId']})
        self.assertEqual({entry['kind'] for entry in inventory['containers']}, {'pair'})
        self.assertNotIn(unrelated, {entry['id'] for entry in inventory['containers']})

    def test_unknown_ownership_blocks_discovery_before_preparation_or_teardown(self):
        self.add_container('d', labels={'io.notty.pair.id': '11111111-1111-4111-8111-111111111111',
            'io.notty.pair.workspace': str(self.workspace), 'io.notty.pair.role': 'workload'})
        with self.assertRaisesRegex(ValueError, 'ownership'):
            self.plan()
        self.assertFalse(any(argv[:2] in (['docker', 'build'], ['docker', 'stop'], ['docker', 'rm'])
                             for argv in self.calls))
        self.assert_preserved()

    def test_missing_preparation_dependency_keeps_running_containers_and_existing_setup(self):
        record = self.add_pair()
        setup = self.write(self.workspace / '.nosh/setup.json', b'old configuration')
        journal, directory, prepare, uninstall = self.transaction()
        prepare.side_effect = ValueError('required replacement dependency missing; provide it')
        with self.assertRaisesRegex(ValueError, 'required replacement dependency missing'):
            reinstall.execute(journal, directory, run=self.fake_run)
        uninstall.assert_not_called()
        self.assertEqual(journal['completed'], [])
        self.assertEqual(setup.read_bytes(), b'old configuration')
        self.assertTrue(all(self.containers[record[role + 'Id']]['State']['Running']
                            for role in ('workload', 'service')))
        self.assertFalse(any(argv[:2] in (['docker', 'stop'], ['docker', 'rm']) for argv in self.calls))
        self.assert_preserved()

    def test_fresh_reinstall_removes_verified_runtime_and_settings_but_preserves_data(self):
        record = self.add_pair()
        unrelated = self.add_container('f', image=record['workloadImageId'], name='personal-work')
        generated = [self.write(self.workspace / '.nosh/setup.json', b'old setup'),
                     self.write(self.workspace / '.nosh/policy/approved.json', b'old policy'),
                     self.write(self.home / '.config/nosh/defaults.json', b'old settings')]
        other_setup = self.write(self.root / 'other/.nosh/setup.json', b'other workspace settings')
        journal, directory, _, _ = self.transaction()
        result = reinstall.execute(journal, directory, run=self.fake_run)
        self.assertTrue(result['complete'])
        self.assertEqual(result['stage'], 'complete')
        self.assertEqual(set(self.containers), {unrelated})
        self.assertTrue(self.containers[unrelated]['State']['Running'])
        self.assertTrue(all(not path.exists() for path in generated))
        self.assertEqual(other_setup.read_bytes(), b'other workspace settings')
        self.assertEqual(json.loads((directory / 'journal.json').read_text())['complete'], True)
        self.assert_preserved()

    def test_install_failure_resumes_without_repeating_completed_destructive_stages(self):
        self.add_pair()
        self.write(self.workspace / '.nosh/setup.json', b'old setup')
        journal, directory, prepare, uninstall = self.transaction()
        self.command_failure = lambda argv: argv == ['fixture-install']
        with self.assertRaises(ValueError):
            reinstall.execute(journal, directory, run=self.fake_run)
        saved = json.loads((directory / 'journal.json').read_text())
        self.assertEqual(saved['stage'], 'install')
        self.assertIn('purge-state', saved['completed'])
        self.assertNotIn('install', saved['completed'])
        removals = [argv for argv in self.calls if argv[:2] == ['docker', 'rm']]
        self.command_failure = None
        result = reinstall.execute(saved, directory, run=self.fake_run)
        self.assertTrue(result['complete'])
        self.assertEqual([argv for argv in self.calls if argv[:2] == ['docker', 'rm']], removals)
        prepare.assert_called_once()
        uninstall.assert_called_once()
        self.assert_preserved()

    def test_resumed_install_does_not_erase_configuration_created_after_purge(self):
        self.write(self.workspace / '.nosh/setup.json', b'old setup')
        journal, directory, _, _ = self.transaction()
        self.command_failure = lambda argv: argv == ['fixture-install']
        with self.assertRaises(ValueError):
            reinstall.execute(journal, directory, run=self.fake_run)
        replacement = self.write(self.workspace / '.nosh/setup.json', b'new concurrent configuration')
        self.command_failure = None
        saved = json.loads((directory / 'journal.json').read_text())
        with self.assertRaisesRegex(ValueError, 'configuration reappeared'):
            reinstall.execute(saved, directory, run=self.fake_run)
        self.assertEqual(replacement.read_bytes(), b'new concurrent configuration')
        self.assert_preserved()

    def test_container_name_reuse_cannot_redirect_removal_to_a_replacement(self):
        pair = self.add_pair()
        plan = self.plan()
        old = self.containers.pop(pair['workloadId'])
        replacement = self.add_container('e', image=old['Image'], name=old['Name'].lstrip('/'))
        reinstall.remove_containers(plan, run=self.fake_run)
        self.assertEqual(set(self.containers), {replacement})
        self.assertTrue(self.containers[replacement]['State']['Running'])
        destructive = [argv for argv in self.calls if argv[:2] in (['docker', 'stop'], ['docker', 'rm'])]
        self.assertTrue(all(argv[-1] == pair['serviceId'] for argv in destructive))

    def test_changed_container_ownership_is_rejected_before_stop_or_remove(self):
        pair = self.add_pair()
        plan = self.plan()
        self.containers[pair['workloadId']]['Config']['Labels']['io.notty.pair.id'] = 'unrelated'
        with self.assertRaisesRegex(ValueError, 'ownership changed'):
            reinstall.remove_containers(plan, run=self.fake_run)
        self.assertFalse(any(argv[:2] in (['docker', 'stop'], ['docker', 'rm']) for argv in self.calls))

    def test_replaced_cleanup_inode_is_retained(self):
        selected = self.write(self.workspace / '.nosh/setup.json', b'original selected configuration')
        plan = self.plan()
        selected.rename(selected.with_name('original.json'))
        replacement = self.write(selected, b'replacement must survive')
        with self.assertRaisesRegex(ValueError, 'changed'):
            reinstall.remove_paths(plan)
        self.assertEqual(replacement.read_bytes(), b'replacement must survive')
        self.assertEqual(selected.with_name('original.json').read_bytes(), b'original selected configuration')
        self.assert_preserved()

    def test_resume_rejects_a_replaced_workspace_before_preparation_or_teardown(self):
        self.add_pair()
        journal, directory, prepare, uninstall = self.transaction()
        saved_workspace = self.root / 'original-workspace'
        self.workspace.rename(saved_workspace)
        self.workspace.mkdir(mode=0o700)
        replacement = self.write(self.workspace / 'replacement.txt', b'new workspace')
        with self.assertRaisesRegex(ValueError, 'workspace identity changed'):
            reinstall.execute(journal, directory, run=self.fake_run)
        prepare.assert_not_called()
        uninstall.assert_not_called()
        self.assertEqual(replacement.read_bytes(), b'new workspace')
        self.assertEqual((saved_workspace / 'project.txt').read_bytes(), b'keep project source')
        self.assertFalse(any(argv[:2] in (['docker', 'stop'], ['docker', 'rm']) for argv in self.calls))

    def test_same_journal_cannot_be_executed_by_two_owners_concurrently(self):
        _, directory, _, _ = self.transaction()
        with reinstall.journal_lock(directory):
            with self.assertRaisesRegex(ValueError, 'already running'):
                with reinstall.journal_lock(directory):
                    self.fail('second transaction acquired the same journal lock')


if __name__ == '__main__':
    unittest.main()
