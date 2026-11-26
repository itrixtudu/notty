"""Offline startup explanations; run in the Docker test container."""
from contextlib import redirect_stderr
import io
import json
from pathlib import Path
import shlex
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts/qemu'))
import session
from nosh.diagnostics import LaunchDiagnostic
from nosh.image_build import contract, coordinator, rootless


class StartupDiagnosticTests(unittest.TestCase):
    def setUp(self):
        self.args = SimpleNamespace(name='project-qemu', workdir='/tmp/project with spaces',
                                    state_dir=Path('/tmp/private state'), boot_timeout=600, timeout=7200)
        self.state = self.args.state_dir / self.args.name

    def test_qemu_failure_uses_recorded_stage_and_scoped_commands(self):
        error = LaunchDiagnostic('Export failed', found=['virtiofsd exited with status 1'],
                                 why='The export was unavailable.', next_steps=['Inspect virtiofs.log.'],
                                 expected='Resolve the export failure.')
        current = dict(status='failed', stage='exports', diagnostic=error.to_dict())
        child = Mock(returncode=1)
        child.poll.return_value = 1
        with patch.object(session, 'live_status', return_value=current), redirect_stderr(io.StringIO()):
            with self.assertRaises(LaunchDiagnostic) as caught:
                session.wait_for_session(self.args, self.state, child)
        diagnostic = caught.exception
        self.assertEqual(diagnostic.stage, 'exports')
        self.assertIn('virtiofsd exited with status 1', diagnostic.found)
        command = next(step for step in diagnostic.next_steps if step.startswith('nosh '))
        self.assertEqual(shlex.split(command), ['nosh', '--qemu', 'status', '--name', self.args.name,
                                               '--workdir', self.args.workdir, '--state-dir', str(self.args.state_dir)])
        self.assertNotIn('user namespaces', str(diagnostic))

    def test_qemu_progress_repeats_recorded_stage_and_preserves_stdout(self):
        states = [dict(status='starting', stage='boot'), dict(status='starting', stage='boot'),
                  dict(status='starting', stage='container'), dict(status='running', stage='ready')]
        clock = [0]
        def sleep(seconds):
            clock[0] += 11
        stderr = io.StringIO()
        child = Mock()
        child.poll.return_value = None
        with patch.object(session, 'live_status', side_effect=states), \
                patch.object(session.time, 'monotonic', side_effect=lambda: clock[0]), \
                patch.object(session.time, 'sleep', side_effect=sleep), redirect_stderr(stderr):
            result = session.wait_for_session(self.args, self.state, child)
        self.assertEqual(result['status'], 'running')
        self.assertEqual(stderr.getvalue().count(': boot ('), 2)
        self.assertIn(': container (22s elapsed;', stderr.getvalue())

    def test_qemu_timeout_gives_inspection_and_optional_scoped_stop(self):
        clock = [0]
        def sleep(seconds):
            clock[0] = 9000
        child = Mock()
        child.poll.return_value = None
        with patch.object(session, 'live_status', return_value=dict(status='starting', stage='boot')), \
                patch.object(session.time, 'monotonic', side_effect=lambda: clock[0]), \
                patch.object(session.time, 'sleep', side_effect=sleep), redirect_stderr(io.StringIO()):
            with self.assertRaises(LaunchDiagnostic) as caught:
                session.wait_for_session(self.args, self.state, child)
        self.assertIn('deadline exceeded', caught.exception.summary)
        self.assertTrue(any('stop --name project-qemu' in step for step in caught.exception.next_steps))
        self.assertNotIn('increase', str(caught.exception).lower())

    def test_build_resource_failure_reports_requested_and_allowed_values(self):
        config = contract.default_config()
        config.update(enabled=True, maxSeconds=1801)
        with self.assertRaises(contract.BuildError) as caught:
            contract.resolve_request(config, contract.DEFAULT_POLICY, {})
        self.assertIn('Requested: 1801 seconds', caught.exception.found)
        self.assertIn('Host ceiling: 1800 seconds', caught.exception.found)
        self.assertTrue(caught.exception.next_steps)
        self.assertTrue(caught.exception.expected)

    def test_build_failure_survives_json_roundtrip_with_recovery_context(self):
        directory = Path('/tmp') / ('a' * 32)
        diagnostic = coordinator.failure_diagnostic(ValueError('worker failed'), directory,
                                                    dict(backend='qemu', cleanup='failed'))
        restored = LaunchDiagnostic.from_dict(json.loads(json.dumps(diagnostic.to_dict())))
        self.assertIn('Cleanup: failed', str(restored))
        self.assertIn('nosh image logs ' + directory.name, restored.next_steps)
        self.assertIn('nosh image status ' + directory.name, restored.next_steps)

    def test_persisted_diagnostic_redacts_credentials(self):
        directory = Path('/tmp') / ('a' * 32)
        diagnostic = coordinator.failure_diagnostic(ValueError('API_KEY=private-fixture-value'), directory,
                                                    dict(backend='qemu', cleanup='complete'))
        encoded = json.dumps(diagnostic.to_dict())
        self.assertNotIn('private-fixture-value', encoded)
        self.assertIn('redacted', encoded)

    def test_rootless_readiness_failure_reports_exit_without_guessing_cause(self):
        process = Mock(returncode=12)
        process.poll.return_value = 12
        runner = SimpleNamespace(run_dir=Path('/tmp') / ('b' * 32))
        diagnostic = rootless._readiness_error('BuildKit', process, runner, 15)
        self.assertEqual(diagnostic.found, ['Process exited with status 12'])
        self.assertIn('nosh image logs ' + runner.run_dir.name, diagnostic.next_steps)
        self.assertNotIn('install', str(diagnostic))


if __name__ == '__main__':
    unittest.main()
