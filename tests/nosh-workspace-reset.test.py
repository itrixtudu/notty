"""Workspace identity changes require an explicit, evidence-preserving refresh."""
from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'lib'))
from nosh import refresh_project
from nosh.setup import host, model


class WorkspaceRefreshTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        environment = patch.dict(os.environ, {
            'HOME': str(self.root / 'home'), 'XDG_CONFIG_HOME': str(self.root / 'config'),
            'XDG_STATE_HOME': str(self.root / 'state'), 'XDG_DATA_HOME': str(self.root / 'data'),
            'XDG_CACHE_HOME': str(self.root / 'cache'), 'NOSH_SOURCE_KIND': 'development',
        })
        environment.start()
        self.addCleanup(environment.stop)
        self.workspace = self.root / 'workspace'
        self.workspace.mkdir(mode=0o700)
        self.config, self.state, self.binding, self.profile = host.open_profile(self.workspace, create=True)
        model.save_document(self.workspace, model.default_document(self.workspace), expected_revision=0)

    def put(self, path, content):
        path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        path.write_bytes(content)
        path.chmod(0o600)
        return path

    def snapshot(self):
        return {str(path.relative_to(self.root)): path.read_bytes()
                for path in self.root.rglob('*') if path.is_file() and not path.is_symlink()}

    def mismatch(self, field='dev'):
        self.binding['workspace'][field] = 'old'
        host.write_json(self.state / 'binding.json', self.binding)

    def test_identity_mismatch_only_explains_explicit_refresh(self):
        self.put(self.state / 'evidence/log.json', b'keep evidence')
        self.put(self.workspace / 'main.py', b'keep source')
        self.mismatch()
        before = self.snapshot()
        with self.assertRaisesRegex(ValueError, 'Workspace identity changed') as caught:
            host.open_profile(self.workspace)
        self.assertIn('nosh refresh --project-only', str(caught.exception))
        self.assertEqual(before, self.snapshot())

    def test_pending_old_reset_is_not_automatically_resumed(self):
        self.put(self.state / 'reset-pending.json', b'{"old":"pending destructive operation"}')
        self.put(self.state / 'evidence.json', b'retain')
        before = self.snapshot()
        with self.assertRaisesRegex(ValueError, 'previous workspace reset is unfinished'):
            host.open_profile(self.workspace)
        self.assertEqual(before, self.snapshot())

    def test_concurrent_openers_do_not_reset_or_delete(self):
        self.mismatch('ino')
        before = self.snapshot()
        def read():
            try:
                host.open_profile(self.workspace)
            except ValueError as error:
                return str(error)
            self.fail('mismatched profile unexpectedly opened')
        with ThreadPoolExecutor(max_workers=2) as workers:
            results = list(workers.map(lambda _: read(), range(2)))
        self.assertTrue(all('Workspace identity changed' in result for result in results))
        self.assertEqual(before, self.snapshot())

    def test_explicit_refresh_resets_choices_and_preserves_evidence_disks_and_source(self):
        preserved = [self.put(self.state / 'tools-report/requests.sqlite3', b'historical tool evidence'),
                     self.put(self.root / 'data/nosh/policy-library/policy.json', b'shared immutable policy'),
                     self.put(self.workspace / '.nosh/policy/review.json', b'workspace policy evidence'),
                     self.put(self.state / 'qemu/guest.qcow2', b'guest data'),
                     self.put(self.workspace / 'main.py', b'source')]
        self.profile['profile']['host']['toolPolicyDigest'] = 'sha256:' + 'a' * 64
        host.write_json(self.config / 'profile.json', self.profile)
        self.mismatch()
        original = {path: path.read_bytes() for path in preserved}
        refresh_project.flush(self.workspace, self.root / 'backup', ROOT)
        config, state, binding, profile = host.open_profile(self.workspace)
        self.assertEqual(binding['workspace'], host.workspace_identity(self.workspace))
        self.assertEqual(profile['profile']['host']['toolPolicyDigest'], '')
        self.assertEqual(profile['revision'], 2)
        document = model.load_document(self.workspace)
        self.assertEqual(document['revision'], 2)
        self.assertEqual(document['workloads'], model.default_document(self.workspace)['workloads'])
        for path, content in original.items():
            self.assertEqual(path.read_bytes(), content)
        with self.assertRaises(model.RevisionConflictError):
            model.save_document(self.workspace, model.default_document(self.workspace), expected_revision=1)

    def test_explicit_refresh_archives_pending_journal_without_replaying_it(self):
        journal = b'{"pending":[{"path":"/never-delete-from-journal"}]}'
        self.put(self.state / 'reset-pending.json', journal)
        refresh_project.flush(self.workspace, self.root / 'backup', ROOT)
        self.assertFalse((self.state / 'reset-pending.json').exists())
        self.assertEqual((self.root / 'backup/pendingReset.original').read_bytes(), journal)
        host.open_profile(self.workspace)


if __name__ == '__main__':
    unittest.main()
