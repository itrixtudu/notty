#!/usr/bin/env python3
"""Advisory build discovery never evaluates or executes project configuration."""

from pathlib import Path
from contextlib import contextmanager
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'lib'))
import nosh.setup.container_image as image
class ContainerImageDiscoveryTest(unittest.TestCase):
    def test_discovery_is_advisory_and_bounded_to_safe_project_files(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'app').mkdir()
            for name, content in {
                'Dockerfile':'FROM scratch\n', '.dockerignore':'secret\n',
                'Dockerfile.dockerignore':'private\n',
                'app/Dockerfile.prod':'FROM scratch\n',
                'compose.yaml':'services:\n  web:\n    build: ./app\n',
                'docker-compose.yml':'services:\n  web:\n    image: example\n',
                'docker-bake.hcl':'target "app" { context = "." }\n',
            }.items():
                (root / name).write_text(content)
            (root / 'Dockerfile.link').symlink_to('/etc/passwd')
            (root / 'outside').symlink_to('/etc', target_is_directory=True)
            found = image.discover(root)
            self.assertEqual(found['dockerfiles'], ['Dockerfile', 'app/Dockerfile.prod'])
            self.assertEqual(found['dockerignore'], ['.dockerignore', 'Dockerfile.dockerignore'])
            self.assertEqual(found['compose'], ['compose.yaml'])
            self.assertEqual(found['bake'], ['docker-bake.hcl'])
            self.assertIn('never executed', image.suggestions_text(root))

    def test_discovery_counts_directories_and_stops_reading_at_the_entry_limit(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for index in range(10):
                child = root / f'app-{index}'
                child.mkdir()
                (child / 'Dockerfile').write_text('FROM scratch\n')
            original_scandir = image.os.scandir
            visited = []

            @contextmanager
            def bounded_scandir(path):
                with original_scandir(path) as entries:
                    def counted():
                        for entry in entries:
                            visited.append(entry.name)
                            self.assertLessEqual(len(visited), 5, 'discovery read past its total entry budget')
                            yield entry
                    yield counted()

            with patch.object(image, 'MAX_DISCOVERY_ENTRIES', 5), patch.object(image.os, 'scandir', bounded_scandir):
                found = image.discover(root)
            self.assertEqual(len(visited), 5)
            self.assertEqual(len(found['dockerfiles']), 2)

    def test_discovery_skips_hidden_vendor_and_overdeep_directories(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name in ('.git', 'node_modules', 'vendor', 'artifacts', 'a/b/c', 'a/b/c/d'):
                child = root / name
                child.mkdir(parents=True, exist_ok=True)
                (child / 'Dockerfile').write_text('FROM scratch\n')
            self.assertEqual(image.discover(root)['dockerfiles'], ['a/b/c/Dockerfile'])

    def test_backend_diagnostics_explain_missing_prerequisites(self):
        description = image.diagnostics_text({'backends':{
            'rootless-buildkit':{'available':False, 'reasons':['BuildKit is missing']},
            'qemu':{'available':True, 'reasons':[]}},
            'resources':{'available':False, 'reasons':['delegated cgroups missing']}})
        self.assertIn('rootless-buildkit: unavailable', description)
        self.assertIn('BuildKit is missing', description)
        self.assertIn('qemu: available', description)
        self.assertIn('delegated cgroups missing', description)


if __name__ == '__main__':
    unittest.main()
