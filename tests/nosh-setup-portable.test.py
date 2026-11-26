"""Portable settings never import host authority; CI uses the BUILD planner."""
import copy
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'lib'))
from nosh.setup import actions, host, model, policy_library as library, portable


class PortableTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.workspace = self.root / 'project'
        self.workspace.mkdir()
        environment = patch.dict(os.environ, {'HOME': str(self.root / 'home'),
            'XDG_CONFIG_HOME': str(self.root / 'config'), 'XDG_STATE_HOME': str(self.root / 'state'),
            'XDG_DATA_HOME': str(self.root / 'data')})
        environment.start()
        self.addCleanup(environment.stop)
        document = model.default_document(self.workspace)
        document['workloads']['build']['image']['reference'] = 'compiler:local'
        document['workloads']['build']['command'] = ['sh', '-c', 'printf done']
        document['workloads']['dev']['agentState'] = ['codex']
        document['workloads']['dev']['hostMounts'] = ['zig', 'notty-settings']
        document['workloads']['dev']['networkReview'] = {'revision': 'one', 'deploymentDigest': 'sha256:' + 'a' * 64}
        document['workloads']['dev']['x11'] = True
        document['workloads']['dev']['httpCapture'] = 'mitmproxy'
        document['workloads']['build']['httpCapture'] = 'mitmproxy'
        self.saved = model.save_document(self.workspace, document, 0)
        self.settings = self.root / 'settings.json'
        portable.export_settings(self.workspace, self.settings)

    def test_settings_roundtrip_excludes_local_authority_and_preserves_x11(self):
        exported = json.loads(self.settings.read_text())
        self.assertEqual(set(exported), {'kind', 'schemaVersion', 'project', 'policyLibrary'})
        self.assertEqual(exported['schemaVersion'], 2)
        dev = exported['project']['workloads']['dev']
        self.assertEqual(dev['agentState'], [])
        self.assertEqual(dev['hostMounts'], [])
        self.assertIsNone(dev['networkReview'])
        self.assertTrue(dev['x11'])
        self.assertEqual(dev['httpCapture'], 'mitmproxy')
        self.assertEqual(exported['project']['workloads']['build']['httpCapture'], 'mitmproxy')
        _, _, _, host_before = host.open_profile(self.workspace, create=True)
        imported = portable.import_settings(self.settings, self.workspace, ROOT)
        self.assertEqual(imported['revision'], self.saved['revision'] + 1)
        self.assertEqual(imported['workloads'], exported['project']['workloads'])
        self.assertEqual(host.open_profile(self.workspace)[3], host_before)
        with self.assertRaises(FileExistsError):
            portable.export_settings(self.workspace, self.settings)

    def test_import_clears_host_mount_grants_supplied_in_a_bundle(self):
        exported = json.loads(self.settings.read_text())
        exported['project']['workloads']['dev']['hostMounts'] = ['durdraw']
        self.settings.write_text(json.dumps(exported))
        imported = portable.import_settings(self.settings, self.workspace, ROOT)
        self.assertEqual(imported['workloads']['dev']['hostMounts'], [])

    def test_invalid_import_never_replaces_saved_settings(self):
        before = model.document_path(self.workspace).read_bytes()
        for invalid in ({'kind': 'NoshRepositoryConfiguration', 'schemaVersion': 3, 'settings': {}},
                        {'kind': portable.KIND, 'schemaVersion': True, 'project': self.saved}):
            self.settings.write_text(json.dumps(invalid))
            with self.assertRaises(ValueError):
                portable.import_settings(self.settings, self.workspace, ROOT)
            self.assertEqual(model.document_path(self.workspace).read_bytes(), before)

    def test_import_checks_revision_at_write(self):
        save = model.save_document
        def concurrent(workspace, value, expected):
            save(workspace, self.saved, expected)
            return save(workspace, value, expected)
        with patch.object(model, 'save_document', side_effect=concurrent):
            with self.assertRaises(model.RevisionConflictError):
                portable.import_settings(self.settings, self.workspace, ROOT)

    def test_ci_uses_exported_build_without_changing_saved_workloads(self):
        changed = copy.deepcopy(self.saved)
        changed['workloads']['build']['command'] = ['different']
        model.save_document(self.workspace, changed, self.saved['revision'])
        before = model.document_path(self.workspace).read_bytes()
        output = self.root / 'ci'
        with patch.object(actions, 'run_actions', return_value=0) as run:
            code = portable.ci_capture(self.settings, self.workspace, output, ROOT)
        self.assertEqual(code, 0)
        command = run.call_args.args[0][0]
        self.assertEqual(command[-3:], ('sh', '-c', 'printf done'))
        self.assertNotIn('--http-capture', command)
        self.assertEqual(model.document_path(self.workspace).read_bytes(), before)
        result = json.loads((output / 'result.json').read_text())
        self.assertEqual(result['status'], 'completed')
        self.assertFalse(result['approved'])
        with self.assertRaises(ValueError):
            portable.ci_capture(self.settings, self.workspace, output, ROOT)

    def test_ci_reports_failure_and_does_not_hash_missing_outputs(self):
        output = self.root / 'failed'
        with patch.object(actions, 'run_actions', return_value=17), patch.object(actions, 'artifact_manifest') as hashes:
            self.assertEqual(portable.ci_capture(self.settings, self.workspace, output, ROOT), 17)
            hashes.assert_not_called()
        result = json.loads((output / 'result.json').read_text())
        self.assertEqual((result['status'], result['exitCode']), ('failed', 17))

    def test_archive_plan_passes_profile_config_instead_of_reading_saved_project(self):
        workload = copy.deepcopy(self.saved['workloads']['build'])
        workload['containerImage'] = {'enabled': True, 'backend': 'qemu'}
        command = actions.plan_actions(ROOT, self.workspace, 'build', workload, 'build')[0]
        self.assertEqual(json.loads(command[command.index('--config-json') + 1]), workload['containerImage'])

    def test_ci_roundtrip_carries_all_workloads_and_complete_net_closure(self):
        base = library.put({'type': 'net', 'name': 'base', 'revision': '1', 'rules': [],
                            'includes': [], 'provenance': []})
        parent = library.put({'type': 'net', 'name': 'parent', 'revision': '1', 'rules': [],
                              'includes': [base], 'provenance': []})
        document = copy.deepcopy(self.saved)
        for phase in ('dev', 'build', 'run'):
            document['workloads'][phase]['policyInputs'] = [parent]
            document['workloads'][phase]['command'] = ['echo', phase]
        saved = model.save_document(self.workspace, document, self.saved['revision'])
        output = self.root / 'ci-full.json'
        portable.export_settings(self.workspace, output)
        destination = self.root / 'destination'
        destination.mkdir()
        with patch.dict(os.environ, {'XDG_DATA_HOME': str(self.root / 'destination-data')}):
            imported = portable.import_settings(output, destination, ROOT, expected_revision=0)
            self.assertEqual(len(library.list_inputs()), 2)
            self.assertEqual(library.get(parent)['includes'], [base])
            for phase in ('dev', 'build', 'run'):
                self.assertEqual(imported['workloads'][phase]['command'], ['echo', phase])
                self.assertEqual(imported['workloads'][phase]['policyInputs'], [parent])
        self.assertEqual(model.load_document(self.workspace), saved)

    def test_ci_import_missing_net_dependency_keeps_project_unchanged(self):
        reference = library.put({'type': 'net', 'name': 'base', 'revision': '1', 'rules': [],
                                 'includes': [], 'provenance': []})
        bundle = json.loads(self.settings.read_text())
        bundle['project']['workloads']['dev']['policyInputs'] = [reference]
        self.settings.write_text(json.dumps(bundle))
        before = model.document_path(self.workspace).read_bytes()
        with self.assertRaisesRegex(ValueError, 'missing'):
            portable.import_settings(self.settings, self.workspace, ROOT)
        self.assertEqual(model.document_path(self.workspace).read_bytes(), before)

    def test_import_rejects_stale_dialog_revision(self):
        with self.assertRaises(model.RevisionConflictError):
            portable.import_settings(self.settings, self.workspace, ROOT,
                                     expected_revision=self.saved['revision'] - 1)

    def test_ci_roundtrip_preserves_non_net_references_without_treating_them_as_library_records(self):
        document = copy.deepcopy(self.saved)
        references = [{'type': kind, 'name': kind + '-example', 'revision': '1',
                       'digest': 'sha256:' + 'a' * 64}
                      for kind in ('agent-tools', 'exec', 'filesystem')]
        document['workloads']['dev']['policyInputs'] = references
        model.save_document(self.workspace, document, self.saved['revision'])
        output = self.root / 'ci-other-inputs.json'
        portable.export_settings(self.workspace, output)
        self.assertEqual(json.loads(output.read_text())['policyLibrary']['inputs'], [])
        destination = self.root / 'destination'
        destination.mkdir()
        imported = portable.import_settings(output, destination, ROOT)
        self.assertEqual(imported['workloads']['dev']['policyInputs'], references)


if __name__ == '__main__':
    unittest.main()
