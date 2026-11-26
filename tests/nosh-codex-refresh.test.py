"""CLI refresh routing with recording helpers; never touches a real profile."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class RefreshTests(unittest.TestCase):
    def test_refresh_routes_defaults_overrides_and_installation(self):
        with tempfile.TemporaryDirectory(prefix='refresh space ') as directory:
            root = Path(directory)
            scripts = root / 'scripts'
            scripts.mkdir()
            for name in ('nosh.sh', 'nosh-codex-refresh.py'):
                shutil.copy2(ROOT / 'scripts' / name, scripts / name)
            recorder = 'import json, sys; print(json.dumps(sys.argv[1:]))\n'
            (scripts / 'codex-state.py').write_text(recorder)
            (scripts / 'nosh-refresh.py').write_text(recorder)
            env = {**os.environ, 'HOME': directory}
            env.pop('CODEX_HOME', None)
            def run(*args):
                return subprocess.run(['bash', str(scripts / 'nosh.sh'), 'refresh', *args],
                                      cwd=root, env=env, text=True, capture_output=True)
            result = run()
            self.assertEqual(result.returncode, 2)
            self.assertIn('reviewed automatically', result.stderr)
            self.assertEqual(json.loads(run('installation', '--dry-run').stdout), ['--dry-run'])
            self.assertNotEqual(run('--project-only').returncode, 0)
            self.assertIn('nosh refresh installation', run('--help').stderr)


if __name__ == '__main__':
    unittest.main()
