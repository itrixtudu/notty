import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'lib'))
from nosh.diagnostics import LaunchDiagnostic, emit, render, report_context, REPORT_LIMIT


class DiagnosticTests(unittest.TestCase):
    def test_transport_and_render_redact_and_escape(self):
        error = LaunchDiagnostic('unsafe input\x1b[2J', found=['TOKEN=synthetic-secret',
            'Authorization: Bearer abc.def', 'https://operator:password@example.test',
            'line\nspoofed Next: unsafe'], why='Known check failed.',
            next_steps=['inspect fixture'], expected='Fixture is inspected.')
        for output in (render(error), json.dumps(error.to_dict())):
            self.assertNotIn('synthetic-secret', output)
            self.assertNotIn('abc.def', output)
            self.assertNotIn('operator:password', output)
            self.assertNotIn('\x1b', output)
        self.assertEqual(render(error), render(LaunchDiagnostic.from_dict(error.to_dict())))
        self.assertNotIn('\nspoofed', render(error))

    def test_timeout_does_not_dump_command_secrets(self):
        output = render(subprocess.TimeoutExpired(['docker', '-e', 'TOKEN=hidden-value'], 30),
                        operation='container start', next_steps=['docker ps -a'])
        self.assertNotIn('hidden-value', output)
        self.assertIn('30s', output)
        self.assertIn('docker ps -a', output)

    def test_report_retains_only_final_error_and_restores_environment(self):
        with mock.patch.dict(os.environ, {'NOSH_DIAGNOSTIC_FILE': 'previous'}):
            with report_context() as path, contextlib.redirect_stderr(io.StringIO()) as output:
                emit(LaunchDiagnostic('fixture', found=['missing'], next_steps=['inspect']))
                self.assertEqual(path.read_text(), output.getvalue())
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertEqual(os.environ['NOSH_DIAGNOSTIC_FILE'], 'previous')
            self.assertFalse(path.exists())

    def test_sink_refuses_symlink_and_never_creates_missing_file(self):
        with report_context() as path, contextlib.redirect_stderr(io.StringIO()):
            target = path.with_name('target')
            target.write_text('unchanged')
            path.unlink()
            path.symlink_to(target)
            emit(ValueError('failed'))
            self.assertEqual(target.read_text(), 'unchanged')
            path.unlink()
            emit(ValueError('failed again'))
            self.assertFalse(path.exists())

    def test_report_is_bounded_and_stdout_is_clean(self):
        with report_context() as path, contextlib.redirect_stderr(io.StringIO()), \
                contextlib.redirect_stdout(io.StringIO()) as stdout:
            for _ in range(12):
                emit(LaunchDiagnostic('fixture', found=['x' * 8192]))
            self.assertLessEqual(path.stat().st_size, REPORT_LIMIT)
            self.assertEqual(stdout.getvalue(), '')

    def test_boundary_supplies_missing_context_but_not_overrides(self):
        self.assertIn('image doctor', render(LaunchDiagnostic('backend unavailable'), next_steps=['image doctor']))
        self.assertNotIn('image doctor', render(LaunchDiagnostic('backend unavailable', next_steps=['inspect specific']),
                                               next_steps=['image doctor']))


if __name__ == '__main__':
    unittest.main()
