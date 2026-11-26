#!/usr/bin/env python3
"""Runtime refresh inventory and cleanup use fixtures, never a live daemon."""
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
sys.path.insert(0, str(ROOT / 'scripts/qemu'))
from nosh import refresh_runtime as runtime
from nosh.setup import host
import session


class RefreshRuntimeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.workspace = self.root / 'workspace'
        self.workspace.mkdir()
        environment = patch.dict(os.environ, {'HOME': str(self.root / 'home'),
            'XDG_CONFIG_HOME': str(self.root / 'config'), 'XDG_STATE_HOME': str(self.root / 'state')})
        environment.start()
        self.addCleanup(environment.stop)
        self.identity = 'a' * 64
        self.companion = 'b' * 64
        self.image = 'sha256:' + '1' * 64
        self.calls = []
        self.documents = {self.identity: self.container(self.identity)}
        self.image_document = {'Id': self.image, 'Config': {'Labels': {'io.notty.setup.workspace': str(self.workspace)}},
                               'RepoTags': ['fixture:local']}

    def container(self, identity, *, workspace=None, guard=None, pair=None):
        labels = {'io.notty.setup.workspace': workspace or str(self.workspace)}
        if guard:
            labels.update({'io.notty.guard.managed': 'true', 'io.notty.guard.run-id': guard})
        if pair:
            labels.update({'io.notty.pair.id': pair, 'io.notty.pair.workspace': workspace or str(self.workspace)})
        return {'Id': identity, 'Name': '/fixture-' + identity[0], 'Image': self.image,
                'Config': {'Labels': labels}, 'State': {'Running': False}, 'Mounts': []}

    def fake_run(self, argv, **kwargs):
        self.calls.append(argv)
        if argv[:2] == ['docker', 'ps']:
            output = '\n'.join(self.documents)
        elif argv[:2] == ['docker', 'inspect']:
            output = json.dumps([self.documents[identity] for identity in argv[2:]])
        elif argv[:3] == ['docker', 'image', 'inspect']:
            output = json.dumps([self.image_document])
        elif argv[:4] == ['fixture-guard', 'run', '--action', 'rm']:
            self.documents.clear()
            output = '{}'
        elif argv[:4] == ['fixture-guard', 'run', '--action', 'stop']:
            for item in self.documents.values():
                item['State']['Running'] = False
            output = '{}'
        else:
            self.fail(f'unexpected command: {argv}')
        return subprocess.CompletedProcess(argv, 0, output, '')

    def test_discovery_is_read_only_and_shared_image_is_retained(self):
        self.documents[self.companion] = self.container(self.companion, workspace='/other/workspace')
        before = sorted(self.root.rglob('*'))
        report = runtime.discover(self.workspace, run=self.fake_run)
        self.assertEqual(before, sorted(self.root.rglob('*')))
        self.assertEqual(len(report['containers']), 1)
        self.assertFalse(report['images'][0]['exclusive'])
        self.assertEqual(report['images'][0]['consumers'], [self.companion])
        self.assertTrue(all(argv[:2] in (['docker', 'ps'], ['docker', 'inspect'], ['docker', 'image']) for argv in self.calls))

    def test_discovery_refuses_substituted_container_identity(self):
        self.documents[self.identity]['Id'] = self.companion
        with self.assertRaisesRegex(ValueError, 'different or duplicate object identities'):
            runtime.discover(self.workspace, run=self.fake_run)

    def test_discovery_refuses_substituted_image_identity(self):
        self.image_document['Id'] = 'sha256:' + '2' * 64
        with self.assertRaisesRegex(ValueError, 'different or duplicate object identities'):
            runtime.discover(self.workspace, run=self.fake_run)

    def test_malformed_profile_preserves_default_and_registered_qemu_inventory(self):
        config, state = host.locations(host.workspace_identity(self.workspace))
        host.private_dir(config)
        host.private_dir(state)
        profile = config / 'profile.json'
        profile.write_bytes(b'not valid json')
        profile.chmod(0o600)
        custom = self.root / 'custom-qemu'
        directory = custom / 'fixture-session'
        host.private_dir(directory)
        host.write_json(directory / 'session.json', {'workspace': str(self.workspace)})
        host.write_json(state / 'qemu-roots.json', {'roots': [str(custom)]})
        report = runtime.discover(self.workspace, run=self.fake_run)
        self.assertEqual(report['qemu'][0]['name'], 'fixture-session')
        self.assertIn(str(custom), report['qemuRoots'])
        self.assertIn(str(self.root / 'state/nosh/qemu'), report['qemuRoots'])
        self.assertIn('only the default and registered QEMU roots were checked', report['warnings'][0])
        self.assertEqual(profile.read_bytes(), b'not valid json')
        profile.chmod(0o644)
        with self.assertRaisesRegex(ValueError, 'private and owned'):
            runtime.discover(self.workspace, run=self.fake_run)
        profile.chmod(0o600)
        profile.unlink()
        profile.symlink_to(self.root / 'missing-profile')
        with self.assertRaisesRegex(ValueError, 'symlinks'):
            runtime.discover(self.workspace, run=self.fake_run)

    def test_active_image_build_inventory_blocks_scoped_or_full_refresh_without_mutation(self):
        runs = self.root / 'state/nosh/image-build/runs'
        host.private_dir(runs.parent)
        host.private_dir(runs)
        for identity, workspace, backend, status, cleanup in (
                ('1' * 32, str(self.workspace), 'rootless-buildkit', 'running', 'pending'),
                ('2' * 32, '/other/workspace', 'qemu', 'preparing', 'pending'),
                ('3' * 32, str(self.workspace), 'qemu', 'succeeded', 'complete')):
            directory = runs / identity
            host.private_dir(directory)
            host.write_json(directory / 'manifest.json', dict(kind='NoshContainerImageBuild', schemaVersion=1,
                buildId=identity, workdir=workspace, backend=backend, status=status, cleanup=cleanup))
        before = sorted(self.root.rglob('*'))
        report = runtime.discover(self.workspace, run=self.fake_run)
        self.assertEqual(before, sorted(self.root.rglob('*')))
        self.assertEqual(len(report['activeImageBuilds']), 2)
        with self.assertRaisesRegex(ValueError, 'image builds must finish') as caught:
            runtime.assert_no_active_image_builds(report)
        self.assertIn('nosh image cancel ' + '1' * 32, str(caught.exception))
        self.assertNotIn('nosh image cancel ' + '2' * 32, str(caught.exception))
        report['activeImageBuilds'] = [item for item in report['activeImageBuilds'] if not item['selected']]
        runtime.assert_no_active_image_builds(report)
        with self.assertRaisesRegex(ValueError, 'image builds must finish'):
            runtime.assert_no_active_image_builds(report, all_workspaces=True)
        (runs / ('2' * 32) / 'manifest.json').chmod(0o644)
        with self.assertRaisesRegex(ValueError, 'private, bounded, and caller-owned'):
            runtime.active_image_builds(self.workspace)

    def test_guard_pair_is_removed_once_through_guard(self):
        self.documents[self.identity] = self.container(self.identity, guard='run-one', pair='fixture-pair')
        self.documents[self.companion] = self.container(self.companion, guard='run-two', pair='fixture-pair')
        report = runtime.discover(self.workspace, run=self.fake_run)
        self.calls.clear()
        runtime.remove_containers(report, [self.identity, self.companion], self.workspace,
                                  guard=['fixture-guard'], run=self.fake_run)
        self.assertEqual(sum(argv[:4] == ['fixture-guard', 'run', '--action', 'rm'] for argv in self.calls), 1)
        self.assertFalse(any(argv[:2] == ['docker', 'rm'] for argv in self.calls))

    def test_guard_stop_rechecks_running_state_and_uses_management_cli(self):
        self.documents[self.identity] = self.container(self.identity, guard='run-one')
        report = runtime.discover(self.workspace, run=self.fake_run)
        self.documents[self.identity]['State']['Running'] = True
        runtime.stop_selected(report, self.workspace, ROOT, ['fixture-guard'], run=self.fake_run)
        self.assertIn(['fixture-guard', 'run', '--action', 'stop', '--name', 'run-one'], self.calls)
        self.assertFalse(self.documents[self.identity]['State']['Running'])

    def test_partial_pair_removal_is_rejected_before_mutation(self):
        self.documents[self.identity] = self.container(self.identity, guard='run-one', pair='fixture-pair')
        self.documents[self.companion] = self.container(self.companion, guard='run-two', pair='fixture-pair')
        report = runtime.discover(self.workspace, run=self.fake_run)
        self.calls.clear()
        with self.assertRaisesRegex(ValueError, 'both reviewed members'):
            runtime.remove_containers(report, [self.identity], self.workspace, guard=['fixture-guard'], run=self.fake_run)
        self.assertEqual(self.calls, [])

    def test_changed_owner_blocks_removal(self):
        report = runtime.discover(self.workspace, run=self.fake_run)
        self.documents[self.identity]['Config']['Labels']['io.notty.guard.run-id'] = 'new-owner'
        with self.assertRaisesRegex(ValueError, 'lifecycle owner changed'):
            runtime.remove_containers(report, [self.identity], self.workspace, run=self.fake_run)
        self.assertFalse(any(argv[:2] == ['docker', 'rm'] for argv in self.calls))

    def test_explicit_qemu_control_works_with_unreadable_project_settings(self):
        for command in ('stop', 'status'):
            with self.subTest(command=command), patch.object(session.qemu_paths, 'project_settings',
                    side_effect=ValueError('unsupported saved profile')):
                args = session.parse_args([command, '--workdir', str(self.workspace),
                                           '--state-dir', str(self.root / 'qemu')])
                self.assertEqual(args.state_dir, self.root / 'qemu')
        with patch.object(session.qemu_paths, 'project_settings', side_effect=ValueError('unsupported saved profile')):
            with self.assertRaisesRegex(ValueError, 'unsupported saved profile'):
                session.parse_args(['start', '--workdir', str(self.workspace),
                                    '--state-dir', str(self.root / 'qemu')])


if __name__ == '__main__':
    unittest.main()
