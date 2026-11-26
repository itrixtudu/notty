#!/usr/bin/env python3
"""Bundled Python libraries stay isolated from workspaces and entrypoints."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]


class PythonModuleTests(unittest.TestCase):
    def test_isolated_entrypoints_ignore_workspace_packages(self):
        with tempfile.TemporaryDirectory() as directory:
            package = Path(directory) / 'nosh'
            package.mkdir()
            (package / '__init__.py').write_text('raise RuntimeError("workspace package loaded")\n')
            for script in ('nosh-network-preflight.py', 'nosh-review-network.py',
                           'nosh-setup.py', 'nosh-image.py', 'nosh-host-status.py',
                           'nosh-status.py', 'nosh_compose.py', 'nosh-install-reset.py'):
                with self.subTest(script=script):
                    result = subprocess.run(
                        [sys.executable, '-I', '-S', str(ROOT / 'scripts' / script), '--help'],
                        cwd=directory, env={**os.environ, 'PYTHONPATH': directory},
                        capture_output=True, text=True, timeout=10,
                    )
                    self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertEqual(sorted(item.name for item in package.iterdir()), ['__init__.py'])

    def test_preflight_does_not_load_review_or_command_entrypoints(self):
        source = '''
import sys
from pathlib import Path
sys.dont_write_bytecode = True
root = Path(sys.argv[1])
sys.path.insert(0, str(root / 'lib'))
from nosh import network_preflight, network_common
assert 'nosh.review_network' not in sys.modules
assert network_preflight.collect.__defaults__[0] is network_common
for module in (network_preflight, network_common):
    assert Path(module.__file__).parent == root / 'lib/nosh'
'''
        result = subprocess.run([sys.executable, '-I', '-S', '-c', source, str(ROOT)],
                                capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_moved_build_modules_keep_the_source_root(self):
        source = '''
import sys
from pathlib import Path
sys.dont_write_bytecode = True
root = Path(sys.argv[1])
sys.path.insert(0, str(root / 'lib'))
from nosh.image_build import coordinator, qemu
assert coordinator.ROOT == root
assert qemu.ROOT == root
assert Path(qemu.vm.__file__) == root / 'scripts/qemu/harness.py'
'''
        result = subprocess.run([sys.executable, '-I', '-S', '-c', source, str(ROOT)],
                                capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


if __name__ == '__main__':
    unittest.main()
