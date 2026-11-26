"""Project transfers preserve review material without importing approvals."""
import copy
import hashlib
import io
import json
import os
from pathlib import Path
import sqlite3
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'lib'))
from nosh.setup import host, model, policy_library as library, tool_transfer, transfers


class TransferTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.workspace = self.root / 'project'
        self.workspace.mkdir()
        environment = patch.dict(os.environ, {'HOME': str(self.root / 'home'),
            'XDG_CONFIG_HOME': str(self.root / 'config'), 'XDG_STATE_HOME': str(self.root / 'state'),
            'XDG_DATA_HOME': str(self.root / 'data')})
        environment.start()
        self.addCleanup(environment.stop)
        self.host_document = host.open_profile(self.workspace, create=True)[3]
        model.save_document(self.workspace, model.default_document(self.workspace), 0)

    def report(self):
        directory = self.root / 'report'
        directory.mkdir(mode=0o700)
        (directory / 'review').mkdir(mode=0o700)
        identity = ['allow', 'exec_command', 'cat README.md', 'local-inspection']
        group = hashlib.sha256(json.dumps(identity, ensure_ascii=False, separators=(',', ':')).encode()).hexdigest()
        database = directory / 'requests.sqlite3'
        with sqlite3.connect(database) as connection:
            connection.executescript('PRAGMA user_version=1; CREATE TABLE requests '
                '(id TEXT, group_id TEXT, tool TEXT, cwd TEXT, input_json TEXT, '
                'source TEXT, line INTEGER, occurrences INTEGER);')
            connection.execute('INSERT INTO requests VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
                               ('a' * 64, group, 'exec_command', str(self.workspace),
                                '{"cmd":"cat README.md"}', 'session.jsonl', 1, 1))
        database.chmod(0o600)
        evidence = {'schemaVersion': 1, 'file': 'requests.sqlite3', 'originalInputs': True,
                    'digest': tool_transfer.sha256(database.read_bytes()), 'bytes': database.stat().st_size,
                    'uniqueRequests': 1, 'recordedRequests': 1}
        totals = {'raw_requests': 1, 'unique_requests': 1, 'duplicate_requests': 0,
                  'allow_requests': 1, 'not-yet_requests': 0}
        entry = {'tool': identity[1], 'form': identity[2], 'reason': identity[3], 'count': 1,
                 'examples': [{'source': 'session.jsonl', 'line': 1}]}
        for category in ('allow', 'not-yet'):
            host.write_json(directory / (category + '.json'), {
                'schema_version': 2, 'category': category, 'complete': True, 'totals': totals,
                'request_evidence': evidence, 'entries': [entry] if category == 'allow' else []})
        host.write_json(directory / 'rules-review.json', {'entries': [], 'errors': {}})
        for name in ('planning.config.toml', 'implementation.config.toml'):
            (directory / name).write_text('sandbox_mode = "read-only"\n')
            (directory / name).chmod(0o600)
        _, snapshot, _, _ = tool_transfer.audit(directory)
        host.write_json(directory / 'review/proposal.json', {
            'kind': 'NoshToolReviewProposal', 'schemaVersion': 2, 'enforcing': False,
            'snapshotDigest': snapshot, 'reviewer': 'Source reviewer', 'acknowledged': True,
            'completedAt': '2026-10-24T00:00:00Z', 'decisions': {group: {'choice': 'expected', 'note': 'keep'}}})
        host.write_json(directory / 'review/environment-policy.json', {'mustNotTransfer': True})
        host.write_json(directory / 'review/command-policy-draft.json', {
            'kind': 'NoshCommandPolicyDraft', 'schemaVersion': 1, 'enforcing': False,
            'snapshotDigest': snapshot, 'rules': []})
        profile = copy.deepcopy(self.host_document['profile'])
        profile['host']['toolReport'] = str(directory)
        profile['host']['toolPolicyDigest'] = 'sha256:' + 'a' * 64
        self.host_document = host.save_profile(self.workspace, profile, self.host_document)
        return directory, snapshot, group

    def test_settings_roundtrip_omits_local_review_fields_and_preserves_destination(self):
        changed = copy.deepcopy(self.host_document['profile'])
        changed['host']['codexHome'] = str(self.root / 'source-codex')
        changed['host']['toolReport'] = str(self.root / 'source-review')
        changed['host']['toolPolicyDigest'] = 'sha256:' + 'a' * 64
        saved = host.save_profile(self.workspace, changed, self.host_document)
        transfers.export('settings', self.workspace, ROOT, 'settings.json')
        value = json.loads((self.workspace / 'settings.json').read_text())
        self.assertTrue(transfers.LOCAL_HOST_FIELDS.isdisjoint(value['profile']['host']))
        changed['host']['codexHome'] = ''
        changed['host']['toolReport'] = str(self.root / 'destination-review')
        changed['host']['toolPolicyDigest'] = 'sha256:' + 'b' * 64
        current = host.save_profile(self.workspace, changed, saved)
        result = transfers.import_('settings', self.workspace, ROOT, 'settings.json', expected=current)
        imported = result['document']['profile']['host']
        self.assertEqual(imported['codexHome'], str(self.root / 'source-codex'))
        self.assertEqual(imported['toolReport'], str(self.root / 'destination-review'))
        self.assertEqual(imported['toolPolicyDigest'], 'sha256:' + 'b' * 64)

    def test_settings_import_rejects_local_approval_fields_and_stale_revision(self):
        output = self.root / 'settings.json'
        transfers.export('settings', self.workspace, ROOT, output)
        changed = copy.deepcopy(self.host_document['profile'])
        changed['host']['codexHome'] = str(self.root / 'changed')
        current = host.save_profile(self.workspace, changed, self.host_document)
        with self.assertRaisesRegex(ValueError, 'changed elsewhere'):
            transfers.import_('settings', self.workspace, ROOT, output, expected=self.host_document)
        value = json.loads(output.read_text())
        value['profile']['host']['toolPolicyDigest'] = 'sha256:' + 'a' * 64
        output.write_text(json.dumps(value))
        with self.assertRaisesRegex(ValueError, 'without local review'):
            transfers.import_('settings', self.workspace, ROOT, output)
        self.assertEqual(host.open_profile(self.workspace)[3], current)

    def test_net_transfer_installs_library_without_attaching_or_activating(self):
        reference = library.put({'type': 'net', 'name': 'example', 'revision': '1',
                                 'rules': [], 'includes': [], 'provenance': []})
        document = model.load_document(self.workspace)
        document['workloads']['dev']['policyInputs'] = [reference]
        model.save_document(self.workspace, document, document['revision'])
        output = self.root / 'net.json'
        transfers.export('net', self.workspace, ROOT, output)
        before = model.document_path(self.workspace).read_bytes()
        with patch.dict(os.environ, {'XDG_DATA_HOME': str(self.root / 'imported-data')}):
            result = transfers.import_('net', self.workspace, ROOT, output)
            self.assertEqual(result['references'], [reference])
            self.assertEqual(library.list_inputs(), [reference])
        self.assertEqual(model.document_path(self.workspace).read_bytes(), before)

    def test_tools_roundtrip_is_usable_review_with_original_evidence_and_no_approval(self):
        source, snapshot, group = self.report()
        archive = self.root / 'tools.tar'
        transfers.export('tools', self.workspace, ROOT, archive)
        with tarfile.open(archive) as saved:
            self.assertNotIn('review/environment-policy.json', saved.getnames())
            self.assertNotIn('review/proposal.json', saved.getnames())
        with patch('subprocess.run', side_effect=AssertionError('Imports must not run commands')):
            result = transfers.import_('tools', self.workspace, ROOT, archive, expected=self.host_document)
        imported = Path(result['reportPath'])
        self.assertEqual((imported / 'requests.sqlite3').read_bytes(), (source / 'requests.sqlite3').read_bytes())
        self.assertEqual(host.helper('review-codex-tools').snapshot_digest(imported), snapshot)
        draft = json.loads((imported / 'review/draft.json').read_text())
        self.assertEqual(draft['decisions'][group], {'choice': 'expected', 'note': 'keep'})
        self.assertEqual((draft['reviewer'], draft['acknowledged']), ('', False))
        self.assertNotIn('completedAt', draft)
        self.assertFalse((imported / 'review/environment-policy.json').exists())
        self.assertFalse((imported / 'review/proposal.json').exists())
        self.assertEqual(result['document']['profile']['host']['toolPolicyDigest'], '')
        self.assertEqual(result['document']['profile']['host']['toolReport'], str(imported))
        self.assertEqual(imported.stat().st_mode & 0o777, 0o700)

    def test_tools_import_rejects_path_traversal_links_and_modified_bytes(self):
        self.report()
        original = self.root / 'tools.tar'
        transfers.export('tools', self.workspace, ROOT, original)
        with tarfile.open(original) as archive:
            members = [(member.name, archive.extractfile(member).read()) for member in archive]
        for mutation in ('traversal', 'link', 'digest', 'missing'):
            output = self.root / (mutation + '.tar')
            with tarfile.open(output, 'w') as archive:
                for name, data in members:
                    if mutation == 'missing' and name == 'requests.sqlite3':
                        continue
                    info = tarfile.TarInfo(name)
                    info.size = len(data)
                    if mutation == 'link' and name == 'requests.sqlite3':
                        info.type, info.linkname, info.size = tarfile.SYMTYPE, '/etc/passwd', 0
                        archive.addfile(info)
                    else:
                        if mutation == 'digest' and name == 'requests.sqlite3':
                            data = b'X' + data[1:]
                        archive.addfile(info, io.BytesIO(data))
                if mutation == 'traversal':
                    info = tarfile.TarInfo('../escape')
                    info.size = 1
                    archive.addfile(info, io.BytesIO(b'x'))
            destination = self.root / ('destination-' + mutation)
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                tool_transfer.import_report(output, destination)
            self.assertFalse(destination.exists())
        self.assertEqual(host.open_profile(self.workspace)[3], self.host_document)

    def test_tools_import_rejects_stale_host_revision_before_creating_report(self):
        previous = self.host_document
        self.report()
        archive = self.root / 'tools.tar'
        transfers.export('tools', self.workspace, ROOT, archive)
        state = host.open_profile(self.workspace)[1]
        before = sorted(path.name for path in state.iterdir())
        with self.assertRaisesRegex(ValueError, 'changed'):
            transfers.import_('tools', self.workspace, ROOT, archive, expected=previous)
        self.assertEqual(sorted(path.name for path in state.iterdir()), before)


if __name__ == '__main__':
    unittest.main()
