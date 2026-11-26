#!/usr/bin/env python3
"""Fixture-only schema discovery and explicit workspace settings flush."""

import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'lib'))
from nosh import refresh_project, schema_changes
from nosh.setup import host, model, state as source_state


class RefreshProjectTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.workspace = self.root / 'workspace'
        self.workspace.mkdir()
        self.home = self.root / 'home'
        self.home.mkdir()
        environment = patch.dict(os.environ, {'HOME': str(self.home),
            'XDG_CONFIG_HOME': str(self.root / 'config'), 'XDG_STATE_HOME': str(self.root / 'state'),
            'NOSH_SOURCE_KIND': 'development'})
        environment.start()
        self.addCleanup(environment.stop)
        self.config, self.state = host.locations(host.workspace_identity(self.workspace))
        self.backup = self.root / 'refresh-backup'

    def write(self, path, content):
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        path.write_bytes(content)
        path.chmod(0o600)

    def test_discovery_does_not_create_configuration_or_locks(self):
        before = sorted(self.root.rglob('*'))
        report = refresh_project.discover(self.workspace)
        self.assertEqual(before, sorted(self.root.rglob('*')))
        self.assertEqual(report['schemas']['setup']['status'], 'absent')
        self.assertEqual(report['schemas']['profile']['supportedVersion'], host.PROFILE_SCHEMA_VERSION)
        self.assertEqual(report['targets']['setup']['path'], str(self.workspace / '.nosh/setup.json'))

    def test_discovery_reports_unsupported_and_malformed_raw_files(self):
        self.write(self.workspace / '.nosh/setup.json', b'{"kind":"NoshSetupProject","schemaVersion":99}')
        self.write(self.config / 'profile.json', b'invalid json retained as backup')
        report = refresh_project.discover(self.workspace)
        self.assertEqual(report['schemas']['setup']['savedVersion'], 99)
        self.assertEqual(report['schemas']['setup']['status'], 'unsupported')
        self.assertTrue(report['targets']['profile']['invalidJson'])
        self.assertEqual(report['schemas']['profile']['status'], 'unsupported')

    def test_flush_backs_up_raw_settings_preserves_evidence_and_rebinds(self):
        old_setup = b'{"kind":"NoshSetupProject","schemaVersion":99,"old":"settings"}'
        old_profile = b'{"kind":"NoshRepositoryProfile","schemaVersion":1,"old":"profile"}'
        self.write(self.workspace / '.nosh/setup.json', old_setup)
        self.write(self.config / 'profile.json', old_profile)
        self.write(self.state / 'reset-pending.json', b'{"old":"pending reset"}')
        preserved = [self.workspace / 'source.js', self.workspace / '.nosh/policy/review.json',
                     self.state / 'evidence/result.json', self.home / '.codex/history.jsonl',
                     self.home / '.codex/auth.json']
        for path in preserved:
            self.write(path, b'preserve exact bytes')
        receipt = refresh_project.flush(self.workspace, self.backup, ROOT)
        self.assertTrue(receipt['evidencePreserved'])
        self.assertEqual((self.backup / 'setup.original').read_bytes(), old_setup)
        self.assertEqual((self.backup / 'profile.original').read_bytes(), old_profile)
        self.assertTrue((self.backup / 'pendingReset.original').exists())
        self.assertFalse((self.state / 'reset-pending.json').exists())
        self.assertEqual(model.load_document(self.workspace), model.default_document(self.workspace))
        self.assertEqual(host.load_profile(self.config)['schemaVersion'], host.PROFILE_SCHEMA_VERSION)
        self.assertEqual(source_state.source_binding_status(self.workspace, ROOT)['status'], 'bound')
        for path in preserved:
            self.assertEqual(path.read_bytes(), b'preserve exact bytes')
        second = refresh_project.flush(self.workspace, self.backup, ROOT)
        self.assertEqual(second, receipt)
        self.assertEqual((self.backup / 'setup.original').read_bytes(), old_setup)

    def test_flush_resume_uses_original_backup_after_partial_replacement(self):
        old = b'{"schemaVersion":99}'
        self.write(self.workspace / '.nosh/setup.json', old)
        write_json = host.write_json
        def interrupted(path, value):
            if Path(path) == self.config / 'profile.json':
                raise OSError('fixture interrupted after setup replacement')
            return write_json(path, value)
        with patch.object(host, 'write_json', side_effect=interrupted):
            with self.assertRaisesRegex((OSError, ValueError), 'fixture interrupted'):
                refresh_project.flush(self.workspace, self.backup, ROOT)
        self.assertEqual(model.load_document(self.workspace), model.default_document(self.workspace))
        refresh_project.flush(self.workspace, self.backup, ROOT)
        self.assertEqual((self.backup / 'setup.original').read_bytes(), old)

    def test_flush_refuses_settings_changed_after_review_before_backing_up(self):
        setup = self.workspace / '.nosh/setup.json'
        self.write(setup, b'{"schemaVersion":99,"choice":"reviewed"}')
        reviewed = refresh_project.discover(self.workspace)['targets']
        changed = b'{"schemaVersion":99,"choice":"new user edit"}'
        self.write(setup, changed)
        with self.assertRaisesRegex(ValueError, 'configuration changed since refresh review'):
            refresh_project.flush(self.workspace, self.backup, ROOT, expected_targets=reviewed)
        self.assertEqual(setup.read_bytes(), changed)
        self.assertFalse((self.backup / 'project-flush.json').exists())
        self.assertFalse((self.backup / 'setup.original').exists())

    def test_reviewed_targets_apply_only_before_initial_flush(self):
        self.write(self.workspace / '.nosh/setup.json', b'{"schemaVersion":99}')
        reviewed = refresh_project.discover(self.workspace)['targets']
        original = refresh_project.flush(self.workspace, self.backup, ROOT, expected_targets=reviewed)
        resumed = refresh_project.flush(self.workspace, self.backup, ROOT, expected_targets=reviewed)
        self.assertEqual(resumed, original)

    def test_resume_refuses_changed_backup_or_new_user_settings(self):
        self.write(self.workspace / '.nosh/setup.json', b'{"schemaVersion":99}')
        refresh_project.flush(self.workspace, self.backup, ROOT)
        document = model.load_document(self.workspace)
        document['workloads']['dev']['command'] = ['custom-new-command']
        model.save_document(self.workspace, document, expected_revision=1)
        with self.assertRaisesRegex(ValueError, 'configuration changed'):
            refresh_project.flush(self.workspace, self.backup, ROOT)
        self.assertEqual(model.load_document(self.workspace)['workloads']['dev']['command'], ['custom-new-command'])

    def test_symlink_settings_are_not_read_or_replaced(self):
        external = self.root / 'external'
        external.write_bytes(b'untouched')
        (self.workspace / '.nosh').mkdir()
        (self.workspace / '.nosh/setup.json').symlink_to(external)
        for operation in (lambda: refresh_project.discover(self.workspace),
                          lambda: refresh_project.flush(self.workspace, self.backup, ROOT)):
            with self.assertRaisesRegex(ValueError, 'noncanonical'):
                operation()
        self.assertEqual(external.read_bytes(), b'untouched')

    def test_schema_mismatch_explains_versions_and_preserves_configuration(self):
        document = model.default_document(self.workspace)
        document['schemaVersion'] = 99
        with self.assertRaises(model.DocumentValidationError) as caught:
            model.validate_document(document, self.workspace)
        self.assertIn('saved schemaVersion=99', str(caught.exception))
        self.assertIn('supported schemaVersion=1', str(caught.exception))
        self.assertIn('configuration remains unchanged', str(caught.exception))
        self.assertNotIn('nosh refresh', str(caught.exception))
        with self.assertRaisesRegex(model.DocumentValidationError, 'saved schemaVersion=99'):
            model.validate_document({'schemaVersion': 99, 'obsolete': True}, self.workspace)
        self.write(self.config / 'profile.json', b'{"schemaVersion":99}')
        with self.assertRaisesRegex(ValueError, 'Unsupported host profile') as caught:
            host.load_profile(self.config)
        self.assertIn('supported schemaVersion=3', str(caught.exception))

    def test_source_catalogue_versions_match_current_validators(self):
        docs = schema_changes.catalogue()['documents']
        self.assertEqual(docs[model.KIND]['supportedVersion'], model.SCHEMA_VERSION)
        self.assertEqual(docs['NoshRepositoryProfile']['supportedVersion'], host.PROFILE_SCHEMA_VERSION)
        for doc in docs.values():
            self.assertTrue(doc['changes'])
            self.assertTrue(all(change['compatibility'] in ('compatible', 'breaking') for change in doc['changes']))


if __name__ == '__main__':
    unittest.main()
