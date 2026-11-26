"""Dockerfile-owned feature selections; no image builds or package acquisition."""
import json
from pathlib import Path
import stat
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'lib'))
from nosh.setup import docker, image_metadata as metadata, model


class ImageMetadataTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.workspace = Path(temporary.name)
        self.path = self.workspace / 'Dockerfile.nosh-ghostty'
        self.original = b'# syntax=docker/dockerfile:1\r\n# escape=\\\r\n\r\nFROM nosh\r\nCMD ["bash"]\r\n'
        self.path.write_bytes(self.original)
        self.path.chmod(0o640)

    def document(self):
        document = model.default_document(self.workspace)
        for phase in ('dev', 'build'):
            document['workloads'][phase]['image'].update(
                source='dockerfile', reference='ghostty-dev', dockerfile=self.path.name, target='')
        return document

    def test_host_requirements_survive_feature_edits(self):
        content = b'# nosh-image: {"version":1,"features":[],"hostRequirements":["rootless-buildkit"]}\nFROM nosh\n'
        updated = metadata.render(content, ['node'])
        self.assertEqual(metadata.parse_record(updated)['hostRequirements'], ['rootless-buildkit'])
        self.assertEqual(metadata.parse(updated), ['node'])
        with self.assertRaises(ValueError):
            metadata.parse(content.replace(b'rootless-buildkit', b'run arbitrary command'))

    def test_shared_save_preserves_bytes_permissions_and_json_has_no_selections(self):
        snapshots = {}
        document = metadata.hydrate(self.workspace, self.document(), snapshots)
        for phase in ('dev', 'build'):
            document['workloads'][phase]['image']['features'] = ['zig', 'node']
        saved = model.save_document(self.workspace, document, 0, feature_snapshots=snapshots)
        result = self.path.read_bytes()
        comment = b'# nosh-image: {"version":1,"features":["zig","node"]}\r\n'
        self.assertEqual(result.replace(comment, b''), self.original)
        self.assertTrue(result.startswith(b'# syntax='))
        self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o640)
        stored = json.loads(model.document_path(self.workspace).read_text())
        loaded = model.load_document(self.workspace)
        for phase in ('dev', 'build'):
            self.assertEqual(stored['workloads'][phase]['image']['features'], [])
            self.assertEqual(loaded['workloads'][phase]['image']['features'], ['zig', 'node'])
        self.assertEqual(saved, loaded)
        # A second save is idempotent for the Dockerfile and uses refreshed snapshots.
        model.save_document(self.workspace, saved, saved['revision'], feature_snapshots=snapshots)
        self.assertEqual(self.path.read_bytes(), result)

    def test_missing_metadata_ignores_old_json_selections(self):
        document = self.document()
        document['workloads']['dev']['image']['features'] = ['zig']
        saved = model.save_document(self.workspace, document, 0)
        self.assertEqual(saved['workloads']['dev']['image']['features'], [])
        self.assertEqual(self.path.read_bytes(), self.original)

    def test_separate_files_and_empty_selections(self):
        other = self.workspace / 'Dockerfile.nosh-other'
        other.write_bytes(metadata.render(b'FROM nosh\n', ['node']))
        document = self.document()
        document['workloads']['build']['image']['dockerfile'] = other.name
        snapshots = {}
        metadata.hydrate(self.workspace, document, snapshots)
        saved = model.save_document(self.workspace, document, 0, feature_snapshots=snapshots)
        self.assertEqual(saved['workloads']['dev']['image']['features'], [])
        self.assertEqual(saved['workloads']['build']['image']['features'], ['node'])
        self.assertIn(b'"features":[]', self.path.read_bytes())

    def test_external_change_and_read_only_file_reject_save(self):
        snapshots = {}
        document = metadata.hydrate(self.workspace, self.document(), snapshots)
        self.path.write_bytes(self.original + b'# external edit\n')
        with self.assertRaisesRegex(ValueError, 'changed externally'):
            model.save_document(self.workspace, document, 0, feature_snapshots=snapshots)
        self.assertFalse(model.document_path(self.workspace).exists())
        self.path.write_bytes(self.original)
        self.path.chmod(0o440)
        with self.assertRaisesRegex(ValueError, 'not writable'):
            model.save_document(self.workspace, document, 0, feature_snapshots=snapshots)
        self.assertEqual(self.path.read_bytes(), self.original)

    def test_setup_failure_rolls_back_dockerfile(self):
        snapshots = {}
        document = metadata.hydrate(self.workspace, self.document(), snapshots)
        with patch.object(model, '_atomic_write', side_effect=OSError('disk full')):
            with self.assertRaisesRegex(OSError, 'disk full'):
                model.save_document(self.workspace, document, 0, feature_snapshots=snapshots)
        self.assertEqual(self.path.read_bytes(), self.original)
        self.assertEqual(snapshots[str(self.path)], self.original)

    def test_invalid_metadata_and_conflicts_fail(self):
        for value in ('no json', '{"version":2,"features":[]}',
                      '{"version":1,"features":["unknown"]}',
                      '{"version":1,"features":["zig","zig"]}',
                      '{"version":1,"features":["zig","zig-0-17"]}',
                      '{"version":1,"features":["collab"]}'):
            with self.subTest(value=value), self.assertRaises(ValueError):
                metadata.parse(('# nosh-image: ' + value + '\nFROM nosh\n').encode())
        valid = metadata.render(self.original, ['zig'])
        with self.assertRaisesRegex(ValueError, 'Duplicate'):
            metadata.parse(b'# nosh-image: {"version":1,"features":[]}\n' + valid)
        self.assertEqual(metadata.render(valid, []), metadata.render(self.original, []))

    def test_plain_and_observed_builds_resolve_current_file_not_json(self):
        workload = self.document()['workloads']['build']
        workload['image']['features'] = ['zig-0-17']
        for observed in (False, True):
            workload['mode'] = 'observe' if observed else 'unmanaged'
            self.path.write_bytes(metadata.render(self.original, ['node']))
            argv = docker.build_argv(ROOT, self.workspace, 'build', workload)
            selected = json.loads(argv[argv.index('--workload-json') + 1])
            self.assertEqual(selected['image']['features'], ['node'])
            self.assertEqual('--observed' in argv, observed)
            self.path.write_bytes(self.original)
            with patch.object(docker, '_derived_username_arguments', return_value=()):
                argv = docker.build_argv(ROOT, self.workspace, 'build', workload)
            self.assertNotIn('--workload-json', argv)


if __name__ == '__main__':
    unittest.main()
