#!/usr/bin/env python3
"""Exercise shell launch refusals without contacting Docker."""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'lib'))
from nosh.diagnostics import report_context


class ShellDiagnosticsTests(unittest.TestCase):
    def test_invalid_selected_source_uses_current_launcher_for_diagnostic(self):
        with report_context() as report:
            result = subprocess.run(['bash', str(ROOT / 'scripts/nosh.sh'), '--help'],
                                    env={**os.environ, 'NOSH_HOME': '/nonexistent/nosh-fixture'},
                                    text=True, capture_output=True)
            self.assertEqual(result.returncode, 2)
            self.assertEqual(result.stdout, '')
            self.assertIn('/nonexistent/nosh-fixture', result.stderr)
            self.assertIn('Unset NOSH_HOME', result.stderr)
            self.assertEqual(report.read_text(), result.stderr)

    def test_shell_refusal_retains_report_and_keeps_stdout_empty(self):
        with report_context() as report:
            result = subprocess.run(['bash', str(ROOT / 'scripts/nosh.sh'), '--docker', '--qemu'],
                                    env={**os.environ, 'NOSH_HOME': str(ROOT)},
                                    text=True, capture_output=True)
            self.assertEqual(result.returncode, 2)
            self.assertEqual(result.stdout, '')
            self.assertIn('conflicting backend selectors', result.stderr)
            self.assertIn('Why:', result.stderr)
            self.assertIn('Next:', result.stderr)
            self.assertIn('Expected:', result.stderr)
            self.assertEqual(report.read_text(), result.stderr)

    def test_missing_python_still_explains_shell_refusal(self):
        with tempfile.TemporaryDirectory() as directory:
            # dirname is needed to locate the launcher; Python is deliberately absent.
            Path(directory, 'dirname').symlink_to(shutil.which('dirname'))
            result = subprocess.run(['/bin/bash', str(ROOT / 'scripts/nosh.sh'), '--docker', '--qemu'],
                                    env={**os.environ, 'PATH': directory, 'NOSH_HOME': str(ROOT)},
                                    text=True, capture_output=True)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, '')
        self.assertIn('conflicting backend selectors', result.stderr)
        self.assertIn('Next:', result.stderr)
        self.assertNotIn('command not found', result.stderr)


if __name__ == '__main__':
    unittest.main()
