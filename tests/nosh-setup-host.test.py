"""Host settings retain authority locally while Setup owns workload settings."""
import copy
import fcntl
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'lib'))
from nosh.setup import host, model
from nosh import qemu_paths


class HostTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.workspace = self.root / 'project'
        self.workspace.mkdir()
        environment = patch.dict(os.environ, {'HOME': str(self.root / 'home'),
            'XDG_CONFIG_HOME': str(self.root / 'config'), 'XDG_STATE_HOME': str(self.root / 'state')})
        environment.start()
        self.addCleanup(environment.stop)

    def test_existing_current_host_policy_is_preserved_without_loading_old_workloads(self):
        config, state, binding, document = host.open_profile(self.workspace, create=True)
        previous = copy.deepcopy(document)
        previous['profile']['settings']['runtime'] = {'dev': {'image': 'obsolete'}}
        previous['profile']['settings']['build'] = {'dockerfile': 'obsolete'}
        previous['profile']['host']['containerBuildPolicy']['allowedBackends'] = ['qemu']
        host.write_json(config / 'profile.json', previous)
        before = (config / 'profile.json').read_bytes()
        loaded = host.open_profile(self.workspace)[3]
        self.assertEqual(loaded['revision'], previous['revision'])
        self.assertEqual(loaded['profile']['host'], previous['profile']['host'])
        self.assertNotIn('runtime', loaded['profile']['settings'])
        self.assertNotIn('build', loaded['profile']['settings'])
        self.assertEqual((config / 'profile.json').read_bytes(), before)
        self.assertFalse(model.document_path(self.workspace).exists())
        saved = host.save_profile(self.workspace, loaded['profile'], loaded)
        self.assertEqual(saved['revision'], loaded['revision'] + 1)
        self.assertNotIn('runtime', json.loads((config / 'profile.json').read_text())['profile']['settings'])

    def test_host_revision_conflicts_and_permissions(self):
        config, _, _, original = host.open_profile(self.workspace, create=True)
        changed = copy.deepcopy(original['profile'])
        changed['host']['toolingImage'] = 'sha256:' + 'a' * 64
        host.save_profile(self.workspace, changed, original)
        with self.assertRaisesRegex(ValueError, 'changed elsewhere'):
            host.save_profile(self.workspace, original['profile'], original)
        os.chmod(config / 'profile.json', 0o644)
        with self.assertRaisesRegex(ValueError, 'private'):
            host.open_profile(self.workspace)

    def test_retired_review_launch_settings_are_not_exposed_or_rewritten_on_read(self):
        config, _, _, original = host.open_profile(self.workspace, create=True)
        original['profile']['host'].update(reviewImage='sha256:' + 'b' * 64,
                                           reviewPool='172.29.0.0/26', excludedCidrs=[])
        host.write_json(config / 'profile.json', original)
        before = (config / 'profile.json').read_bytes()
        loaded = host.open_profile(self.workspace)[3]
        for key in ('reviewImage', 'reviewPool', 'excludedCidrs'):
            self.assertNotIn(key, loaded['profile']['host'])
        self.assertEqual((config / 'profile.json').read_bytes(), before)

    def test_old_versions_are_rejected_without_rewriting(self):
        config, _, _, original = host.open_profile(self.workspace, create=True)
        original['schemaVersion'] = 1
        host.write_json(config / 'profile.json', original)
        before = (config / 'profile.json').read_bytes()
        with self.assertRaisesRegex(ValueError, 'Unsupported host profile'):
            host.open_profile(self.workspace)
        self.assertEqual((config / 'profile.json').read_bytes(), before)

    def test_host_actions_and_audit_routing(self):
        _, _, binding, document = host.open_profile(self.workspace, create=True)
        actions = {a['key']: a for a in host.configuration_actions(document, binding)}
        self.assertEqual(actions['install']['argv'][1], 'install')
        self.assertEqual(actions['refresh']['argv'][1:3], ('setup', 'refresh'))
        self.assertEqual(actions['audit-verify']['argv'][0], 'sudo')
        self.assertTrue(actions['tools-apply']['blocked'])
        self.assertNotIn('runtime', {a['section'] for a in actions.values()})
        document['profile']['settings']['environments'] = ['qemu']
        actions = {a['key']: a for a in host.configuration_actions(document, binding)}
        self.assertEqual(actions['audit-export']['argv'][1:4], ('--qemu', 'audit', 'export'))
        self.assertIn('qemu-start', actions)
        self.assertTrue(actions['install']['blocked'])

    def test_image_build_reads_same_host_policy(self):
        from nosh.image_build import coordinator
        _, _, _, document = host.open_profile(self.workspace, create=True)
        changed = copy.deepcopy(document['profile'])
        changed['host']['containerBuildPolicy']['allowedBackends'] = ['qemu']
        changed['host']['qemuRuntimeDir'] = str(self.root / 'scratch')
        saved = host.save_profile(self.workspace, changed, document)
        policy, revision = coordinator.host_policy(self.workspace)
        self.assertEqual(policy, {**changed['host']['containerBuildPolicy'],
                                  'qemuRuntimeDir': changed['host']['qemuRuntimeDir']})
        self.assertEqual(revision, saved['revision'])

    def test_qemu_directory_defaults_do_not_rewrite_existing_profiles(self):
        config, _, _, original = host.open_profile(self.workspace, create=True)
        for key in ('qemuRuntimeDir', 'qemuStateDir'):
            original['profile']['host'].pop(key)
        host.write_json(config / 'profile.json', original)
        before = (config / 'profile.json').read_bytes()
        loaded = host.open_profile(self.workspace)[3]
        self.assertEqual(loaded['profile']['host']['qemuRuntimeDir'], '')
        self.assertEqual(loaded['profile']['host']['qemuStateDir'], '')
        self.assertEqual((config / 'profile.json').read_bytes(), before)

    def test_qemu_directory_settings_are_project_bound_and_normalized(self):
        _, _, _, original = host.open_profile(self.workspace, create=True)
        value = copy.deepcopy(original['profile'])
        value['host']['qemuRuntimeDir'] = str(self.root / 'scratch')
        value['host']['qemuStateDir'] = str(self.root / 'persistent')
        host.save_profile(self.workspace, value, original)
        self.assertEqual(qemu_paths.state_directory(self.workspace), self.root / 'persistent')
        self.assertEqual(qemu_paths.runtime_directory(self.workspace), self.root / 'scratch')
        other = self.root / 'other-project'
        other.mkdir()
        self.assertEqual(qemu_paths.state_directory(other), self.root / 'state/nosh/qemu')
        for key in ('qemuRuntimeDir', 'qemuStateDir'):
            for path in ('relative/path', '/tmp/../escape', '/tmp//duplicate', '/tmp/trailing/'):
                with self.subTest(key=key, path=path), self.assertRaises(ValueError):
                    invalid = copy.deepcopy(value)
                    invalid['host'][key] = path
                    host.validate_profile(invalid)

    def test_changing_persistent_directory_requires_stopped_sessions_and_retains_state(self):
        config, _, _, original = host.open_profile(self.workspace, create=True)
        value = copy.deepcopy(original['profile'])
        old_root = self.root / 'old-qemu'
        value['host']['qemuStateDir'] = str(old_root)
        original = host.save_profile(self.workspace, value, original)
        session = old_root / 'project-qemu'
        session.mkdir(parents=True, mode=0o700)
        host.write_json(session / 'session.json', {'workspace': str(self.workspace)})
        (session / 'guest.qcow2').write_bytes(b'persistent disk fixture')
        descriptor = os.open(session / 'session.lock', os.O_CREAT | os.O_RDWR, 0o600)
        self.addCleanup(os.close, descriptor)
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        value['host']['qemuStateDir'] = str(self.root / 'new-qemu')
        before = (config / 'profile.json').read_bytes()
        with self.assertRaisesRegex(ValueError, 'Stop this project'):
            host.save_profile(self.workspace, value, original)
        self.assertEqual((config / 'profile.json').read_bytes(), before)
        fcntl.flock(descriptor, fcntl.LOCK_UN)
        host.save_profile(self.workspace, value, original)
        self.assertEqual((session / 'guest.qcow2').read_bytes(), b'persistent disk fixture')
        self.assertFalse((self.root / 'new-qemu').exists())

    def test_refresh_reads_canonical_workload_images(self):
        config, state, binding, document = host.open_profile(self.workspace, create=True)
        setup = model.default_document(self.workspace)
        setup['workloads']['dev']['image']['reference'] = 'current:dev'
        model.save_document(self.workspace, setup, 0)
        from unittest.mock import Mock
        detector = Mock()
        detector.detect.return_value = ({}, 'setup')
        detector.inspect_image.return_value = None
        with patch.object(host, 'helper', return_value=detector), patch.object(host, 'qemu_status', return_value={}):
            snapshot = host.refresh(config, state, binding, document, quiet=True)
        self.assertEqual(detector.detect.call_args_list[0].args[2], 'current:dev')
        self.assertFalse(snapshot['authoritative'])
        self.assertIsNone(snapshot['audit']['available'])


if __name__ == '__main__':
    unittest.main()
