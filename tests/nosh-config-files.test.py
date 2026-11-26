#!/usr/bin/env python3
"""Checked Dockerfile copy behavior, using temporary workspaces only."""
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).parents[1] / 'lib'))
from nosh.configuration.files import copy_dockerfile, discover_dockerfiles, prepare_copy


class DockerfileTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.source = self.root / 'Dockerfile'
        self.source.write_text('FROM scratch\n')

    def test_discovery_is_relative_skips_artifacts_and_preserves_current(self):
        for name in ('sub/Dockerfile.dev', 'sub/app.dockerfile', 'node_modules/Dockerfile', '.git/Dockerfile'):
            path = self.root / name
            path.parent.mkdir(exist_ok=True)
            path.write_text('FROM scratch\n')
        (self.root / 'Dockerfile.link').symlink_to(self.source)
        (self.root / 'linked').symlink_to(self.root / 'sub', target_is_directory=True)
        choices = discover_dockerfiles(self.root, 'custom.recipe')
        self.assertEqual([value for _, value in choices], ['custom.recipe', 'Dockerfile', 'sub/Dockerfile.dev', 'sub/app.dockerfile'])
        self.assertIn('missing', choices[0][0])
        (self.root / 'custom.recipe').write_text('FROM scratch\n')
        self.assertEqual(discover_dockerfiles(self.root, 'custom.recipe')[0], ('custom.recipe', 'custom.recipe'))

    def test_create_and_explicit_overwrite_copy_exact_contents(self):
        expected = prepare_copy(self.root, 'Dockerfile', 'Dockerfile.dev')
        self.assertIsNone(expected[1])
        copy_dockerfile(self.root, 'Dockerfile', 'Dockerfile.dev', expected)
        target = self.root / 'Dockerfile.dev'
        self.assertEqual(target.read_bytes(), self.source.read_bytes())
        target.write_text('original destination\n')
        expected = prepare_copy(self.root, 'Dockerfile', 'Dockerfile.dev')
        self.assertIsNotNone(expected[1])
        copy_dockerfile(self.root, 'Dockerfile', 'Dockerfile.dev', expected)
        self.assertEqual(target.read_bytes(), self.source.read_bytes())
        self.assertEqual(list(self.root.glob('.nosh-dockerfile-*')), [])

    def test_changed_destination_or_source_invalidates_confirmation(self):
        target = self.root / 'Dockerfile.dev'
        target.write_text('before\n')
        expected = prepare_copy(self.root, 'Dockerfile', 'Dockerfile.dev')
        target.write_text('after\n')
        with self.assertRaisesRegex(ValueError, 'changed'):
            copy_dockerfile(self.root, 'Dockerfile', 'Dockerfile.dev', expected)
        self.assertEqual(target.read_text(), 'after\n')
        expected = prepare_copy(self.root, 'Dockerfile', 'Dockerfile.dev')
        self.source.write_text('FROM busybox\n')
        with self.assertRaisesRegex(ValueError, 'changed'):
            copy_dockerfile(self.root, 'Dockerfile', 'Dockerfile.dev', expected)
        self.assertEqual(target.read_text(), 'after\n')

    def test_new_destination_cannot_overwrite_a_file_created_after_preparation(self):
        expected = prepare_copy(self.root, 'Dockerfile', 'Dockerfile.dev')
        target = self.root / 'Dockerfile.dev'
        target.write_text('created elsewhere\n')
        with self.assertRaisesRegex(ValueError, 'changed'):
            copy_dockerfile(self.root, 'Dockerfile', 'Dockerfile.dev', expected)
        self.assertEqual(target.read_text(), 'created elsewhere\n')

    def test_rejects_escape_symlink_directory_and_source_alias(self):
        (self.root / 'link').symlink_to(self.root, target_is_directory=True)
        (self.root / 'directory').mkdir()
        for target in ('../outside', '/tmp/outside', 'link/Dockerfile.copy', 'directory',
                       'absent/Dockerfile.copy', 'Dockerfile'):
            with self.subTest(target=target), self.assertRaises(ValueError):
                prepare_copy(self.root, 'Dockerfile', target)
        (self.root / 'Dockerfile.alias').hardlink_to(self.source)
        with self.assertRaises(ValueError):
            prepare_copy(self.root, 'Dockerfile', 'Dockerfile.alias')


if __name__ == '__main__':
    unittest.main()
