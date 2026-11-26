#!/usr/bin/env python3
"""Image homes and the saved Codex launch contract, using synthetic inputs."""
import copy
import importlib.util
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
from nosh import codex_launch, codex_profile as codex_resources
from nosh.image_home import image_home
from nosh.diagnostics import LaunchDiagnostic
from nosh.setup import actions

container_spec = importlib.util.spec_from_file_location('codex_container', ROOT / 'scripts/nosh-codex-container.py')
codex_container = importlib.util.module_from_spec(container_spec)
container_spec.loader.exec_module(codex_container)


class QemuRestartTests(unittest.TestCase):
    def test_projected_restart_verifies_after_start_before_release(self):
        self.exercise_restart()

    def test_projected_restart_stops_on_verification_or_release_failure(self):
        for failure in ('verify', 'release'):
            with self.subTest(failure=failure):
                self.exercise_restart(failure)

    def exercise_restart(self, failure=None):
        calls = []
        record = {'Id': 'fixture-id', 'Config': {
            'Labels': {codex_launch.GATE_LABEL: '1'},
            'Env': ['NOSH_CODEX_QEMU_PROJECTION=/run/nosh-codex-projection.json']},
            'State': {'Running': False}}
        def run(argv, **kwargs):
            calls.append(argv)
            if argv[1] == 'start':
                record['State']['Running'] = True
            if failure == 'release' and argv[1] == 'exec':
                raise subprocess.CalledProcessError(1, argv)
            return subprocess.CompletedProcess(argv, 0, json.dumps([record]))
        def verify(inspected, *args, **kwargs):
            calls.append(['verify', inspected['State']['Running']])
            if failure == 'verify' and inspected['State']['Running']:
                raise ValueError('projection changed')
            return None
        with patch.object(codex_container.subprocess, 'run', run), patch.object(codex_container, 'verify_container', verify):
            if failure:
                with self.assertRaises((ValueError, subprocess.CalledProcessError)):
                    codex_container.main(['start', '--container', 'name', '--workdir', '/workspace'])
                self.assertEqual(calls[-1], ['docker', 'stop', 'fixture-id'])
                if failure == 'verify':
                    self.assertFalse(any(call[:2] == ['docker', 'exec'] for call in calls))
            else:
                self.assertEqual(codex_container.main(['start', '--container', 'name', '--workdir', '/workspace']), 0)
                self.assertEqual(calls[:5], [
                    ['docker', 'inspect', '--', 'name'], ['verify', False],
                    ['docker', 'start', 'fixture-id'], ['docker', 'inspect', '--', 'fixture-id'],
                    ['verify', True]])
                self.assertEqual(calls[-1][:5], ['docker', 'exec', '--user', '0:0', 'fixture-id'])


class LaunchContractTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.home = Path(self.temp.name) / 'home'
        self.profile = self.home / '.codex'
        self.workspace = Path(self.temp.name) / 'workspace'
        self.profile.mkdir(parents=True)
        self.workspace.mkdir()
        (self.profile / 'auth.json').write_text('synthetic-only')
        (self.profile / 'config.toml').write_text('model="fixture"\n')
        home = patch('pathlib.Path.home', return_value=self.home)
        home.start()
        self.addCleanup(home.stop)
        planned = codex_resources.policy(self.home, self.profile, self.workspace, {})
        self.policy = codex_resources.policy(self.home, self.profile, self.workspace, {},
                                             target_home='/home/notty')
        self.argv = ['docker', 'run', '--name', 'fixture']
        self.labels = {codex_launch.PREFIX + key: value for key, value in {
            'version': '3', 'profile': str(self.profile), 'target-home': '/home/notty',
            'generation': self.policy['generation'], 'resources': 'ro,rw,rw'}.items()}
        for key, value in self.labels.items():
            self.argv.extend(('--label', key + '=' + value))
        self.record = {'Id': 'a' * 64, 'State': {'Running': False},
                       'Config': {'Labels': self.labels}, 'Mounts': [
            {'Type': 'bind', 'Source': r['source'], 'Destination': r['target'], 'RW': r['mode'] == 'rw'}
            for r in self.policy['resources']]}

    def test_full_profile_is_writable_without_session_overlay(self):
        self.assertEqual(len(self.policy['resources']), 1)
        self.assertEqual(self.policy['resources'][0]['source'], str(self.profile))
        self.assertEqual(self.policy['resources'][0]['mode'], 'rw')
        codex_launch.verify_container(self.record, self.workspace)
        self.record['Config']['Labels']['io.notty.codex.version'] = '2'
        with self.assertRaisesRegex(ValueError, 'obsolete'):
            codex_launch.verify_container(self.record, self.workspace)

    def test_image_home_uses_image_not_host(self):
        calls = []
        def run(argv, **kwargs):
            calls.append(argv)
            return subprocess.CompletedProcess(argv, 0, json.dumps({'User': 'notty', 'Env': ['HOME=/home/notty']}))
        self.assertEqual(image_home('fixture', run=run), '/home/notty')
        self.assertEqual(calls[0][-2:], ['--', 'fixture'])

    def test_missing_or_unsafe_image_home_never_falls_back_to_host(self):
        for value in ('', '/', 'relative', '/home/user/../root', '/home/user,readonly'):
            with self.subTest(value=value), self.assertRaises(ValueError):
                image_home('fixture', run=lambda *a, **kw: subprocess.CompletedProcess(
                    a, 0, json.dumps({'Env': ['HOME=' + value]})))

    def test_launch_carries_profile_lease_and_generation(self):
        command = codex_launch.launch_command(self.argv + ['fixture', '/bin/bash'], self.workspace)
        self.assertIn('--generation', command)
        self.assertEqual(command[command.index('--codex-home') + 1], str(self.profile))
        self.assertEqual(command[command.index('--target-home') + 1], '/home/notty')

    def test_application_arguments_do_not_create_resource_labels(self):
        self.assertEqual(codex_launch.labels(['docker', 'run', 'fixture', '--label',
                                             'io.notty.codex.profile=/secret']), {})

    def test_saved_mounts_and_generation_are_verified(self):
        codex_launch.verify_container(self.record, self.workspace, expected_profile=self.profile)
        for change in ('writable-auth', 'missing-auth', 'old-generation', 'alias'):
            record = copy.deepcopy(self.record)
            if change == 'writable-auth':
                record['Mounts'][0]['RW'] = False
            elif change == 'missing-auth':
                del record['Mounts'][0]
            elif change == 'old-generation':
                record['Config']['Labels']['io.notty.codex.generation'] = 'old'
            else:
                record['Mounts'].append({'Type': 'bind', 'Source': str(self.profile),
                                         'Destination': '/alias', 'RW': True})
            with self.subTest(change=change), self.assertRaises(ValueError):
                codex_launch.verify_container(record, self.workspace)

    def test_atomic_host_refresh_remains_visible_without_recreation(self):
        replacement = self.profile / 'replacement'
        replacement.write_text('new-synthetic-only')
        replacement.replace(self.profile / 'auth.json')
        codex_launch.verify_container(self.record, self.workspace)
        self.assertFalse((self.home / '.local').exists())

    def test_identical_host_replacement_keeps_launch_and_saved_contract(self):
        config = self.profile / 'config.toml'
        replacement = self.profile / 'replacement'
        replacement.write_bytes(config.read_bytes())
        replacement.replace(config)
        codex_launch.review_launch(self.argv, self.workspace)
        codex_launch.verify_saved(self.argv, self.workspace, self.record)
        codex_launch.verify_container(self.record, self.workspace)
        command = codex_launch.launch_command(self.argv + ['fixture'], self.workspace)
        self.assertEqual(command[command.index('--generation') + 1], self.policy['generation'])

    def test_profile_directory_replacement_invalidates_launch(self):
        self.profile.rename(self.home / 'previous-profile')
        self.profile.mkdir()
        with self.assertRaisesRegex(ValueError, 'mount identity'):
            codex_launch.verify_container(self.record, self.workspace)

    def test_existing_container_review_precedes_stale_mount_verification(self):
        with patch.object(codex_container, 'docker', return_value=json.dumps([self.record])), \
                patch.object(codex_container, 'review_launch') as review, \
                patch.object(codex_container, 'verify_container') as verify:
            self.assertEqual(codex_container.main(['review', '--container', 'fixture',
                             '--workdir', str(self.workspace)]), 0)
        review.assert_called_once()
        self.assertEqual(codex_launch.labels(review.call_args.args[0])['profile'], str(self.profile))
        verify.assert_not_called()

    def test_legacy_profile_without_manifest_is_refused(self):
        self.record['Config']['Labels'] = {}
        with self.assertRaisesRegex(ValueError, 'mandatory Codex protection'):
            codex_launch.verify_container(self.record, self.workspace, expected_profile=self.profile)

    def test_reattach_uses_current_terminal(self):
        calls = []
        def run(argv, **kwargs):
            calls.append(argv)
            return subprocess.CompletedProcess(argv, 0)
        for term in ('xterm-kitty', 'xterm-ghostty', 'screen-256color'):
            with patch.dict(os.environ, {'TERM': term, 'NOSH_CALLER_TERM': term}):
                actions.execute_session('a' * 64, [], self.workspace, ['/bin/bash'], run=run)
            self.assertIn('TERM=' + term, calls[-1])
            self.assertIn('NOSH_CALLER_TERM=' + term, calls[-1])


if __name__ == '__main__':
    unittest.main()
