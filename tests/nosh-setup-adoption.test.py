#!/usr/bin/env python3
"""Interactive source adoption resumes setup without changing project settings."""

import importlib.util
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch


ROOT = Path(__file__).parents[1]
SPEC = importlib.util.spec_from_file_location('nosh_setup_cli', ROOT / 'scripts/nosh-setup.py')
CLI = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CLI)


class SetupAdoptionTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.workspace = self.root / 'project with spaces'
        self.previous = self.root / 'previous-source'
        self.workspace.mkdir()
        self.previous.mkdir()
        self.enterContext(patch.dict(os.environ, {
            'XDG_STATE_HOME': str(self.root / 'state'), 'NOSH_SOURCE_KIND': 'development',
        }))
        initial = CLI.state.check_source_binding(self.workspace, self.previous)
        self.binding = Path(initial['bindingPath'])
        self.before = self.binding.read_bytes()
        document = CLI.model.default_document(self.workspace)
        document['workloads']['run']['image']['reference'] = 'fixture-run'
        CLI.model.save_document(self.workspace, document, expected_revision=0)
        self.config = CLI.model.document_path(self.workspace)
        self.config_before = self.config.read_bytes()
        self.stdin = io.StringIO('yes\n')
        self.stderr = io.StringIO()
        self.stdout = io.StringIO()
        self.enterContext(patch.object(CLI.sys, 'stdin', self.stdin))
        self.enterContext(patch.object(CLI.sys, 'stderr', self.stderr))
        self.enterContext(patch.object(CLI.sys, 'stdout', self.stdout))
        self.enterContext(patch.object(self.stdin, 'isatty', return_value=True))
        self.enterContext(patch.object(self.stderr, 'isatty', return_value=True))
        self.run_actions = self.enterContext(patch.object(CLI.actions, 'run_actions', return_value=19))

    def start(self):
        return CLI.main(['start', 'run', '--workdir', str(self.workspace)])

    def test_accept_adopts_and_resumes_original_command_with_its_exit_status(self):
        self.assertEqual(self.start(), 19)
        self.run_actions.assert_called_once()
        commands, workspace = self.run_actions.call_args.args
        self.assertEqual(workspace, self.workspace)
        self.assertEqual(commands[0][-1], 'fixture-run')
        self.assertEqual(CLI.state.source_binding_status(self.workspace, CLI.REPO)['status'], 'bound')
        self.assertEqual(self.config.read_bytes(), self.config_before)
        self.assertIn(str(self.previous), self.stderr.getvalue())
        self.assertIn(str(CLI.REPO), self.stderr.getvalue())
        self.assertIn('[y/N]', self.stderr.getvalue())
        self.assertEqual(self.stdout.getvalue(), '')

    def test_open_preserves_binding_until_explicit_browser_adoption(self):
        with patch.object(CLI.os, 'execv') as launch:
            self.assertEqual(CLI.main(['open', '--workdir', str(self.workspace)]), 0)
        launch.assert_called_once_with(CLI.sys.executable, [
            CLI.sys.executable, '-I', '-S', str(CLI.WEB_LAUNCHER), '--workdir', str(self.workspace),
        ])
        self.assertEqual(CLI.state.source_binding_status(self.workspace, CLI.REPO)['status'], 'mismatch')
        self.assertEqual(self.config.read_bytes(), self.config_before)

    def test_default_setup_restarts_only_the_selected_workspace_without_adopting_it(self):
        with patch.object(CLI.os, 'execv') as launch:
            self.assertEqual(CLI.main(['--workdir', str(self.workspace)]), 0)
        launch.assert_called_once_with(CLI.sys.executable, [
            CLI.sys.executable, '-I', '-S', str(CLI.WEB_LAUNCHER),
            '--workdir', str(self.workspace), '--restart',
        ])
        self.assertEqual(self.binding.read_bytes(), self.before)
        self.assertEqual(self.config.read_bytes(), self.config_before)

    def test_status_and_stop_do_not_request_a_restart(self):
        for command, flag in [('web-status', '--status'), ('web-stop', '--stop')]:
            with self.subTest(command=command), patch.object(CLI.os, 'execv') as launch:
                self.assertEqual(CLI.main([command, '--workdir', str(self.workspace)]), 0)
                self.assertEqual(launch.call_args.args[1][-1], flag)
                self.assertNotIn('--restart', launch.call_args.args[1])

    def test_decline_empty_eof_and_invalid_answers_preserve_binding(self):
        for answer in ('n\n', '\n', '', 'maybe\n'):
            with self.subTest(answer=answer), patch.object(self.stdin, 'readline', return_value=answer):
                with self.assertRaisesRegex(CLI.SetupCliError, 'cancelled.*adopt-source'):
                    self.start()
                self.assertEqual(self.binding.read_bytes(), self.before)
                self.run_actions.assert_not_called()

    def test_interrupted_confirmation_cancels_without_execution(self):
        for error in (EOFError, KeyboardInterrupt):
            with self.subTest(error=error), patch.object(self.stdin, 'readline', side_effect=error):
                with self.assertRaisesRegex(CLI.SetupCliError, 'cancelled'):
                    self.start()
                self.assertEqual(self.binding.read_bytes(), self.before)
                self.run_actions.assert_not_called()

    def test_noninteractive_streams_do_not_prompt_or_consume_input(self):
        for stream in (self.stdin, self.stderr):
            with self.subTest(stream=stream), patch.object(stream, 'isatty', return_value=False):
                with self.assertRaisesRegex(CLI.state.SourceBindingMismatch, 'adopt-source'):
                    self.start()
                self.assertEqual(self.stdin.tell(), 0)
                self.assertEqual(self.stderr.getvalue(), '')
                self.assertEqual(self.binding.read_bytes(), self.before)
                self.run_actions.assert_not_called()

    def test_status_stays_read_only_in_a_terminal(self):
        self.assertEqual(CLI.main(['status', '--json', '--workdir', str(self.workspace)]), 0)
        self.assertEqual(json.loads(self.stdout.getvalue())['sourceBinding']['status'], 'mismatch')
        self.assertEqual(self.stderr.getvalue(), '')
        self.assertEqual(self.binding.read_bytes(), self.before)

    def test_corrupt_binding_is_not_offered_for_adoption(self):
        self.binding.write_text('invalid json')
        with self.assertRaisesRegex(CLI.state.SourceBindingError, 'Invalid'):
            self.start()
        self.assertEqual(self.binding.read_text(), 'invalid json')
        self.assertEqual(self.stderr.getvalue(), '')
        self.run_actions.assert_not_called()

    def test_replaced_workspace_is_offered_for_adoption(self):
        CLI.state.check_source_binding(self.workspace, CLI.REPO, adopt=True)
        self.workspace.rename(self.root / 'original-project')
        self.workspace.mkdir()
        with patch.object(self.stdin, 'readline', return_value='Y\n'):
            CLI.ensure_source_binding(self.workspace)
        self.assertIn('Workspace:', self.stderr.getvalue())
        self.assertIn('Directory identity', self.stderr.getvalue())
        self.assertEqual(CLI.state.source_binding_status(self.workspace, CLI.REPO)['status'], 'bound')

    def test_binding_changed_during_confirmation_is_not_overwritten(self):
        def changed_binding():
            record = json.loads(self.before)
            record['source']['inode'] += 1
            self.binding.write_text(json.dumps(record))
            return 'yes\n'

        with patch.object(self.stdin, 'readline', side_effect=changed_binding):
            with self.assertRaisesRegex(CLI.state.SourceBindingError, 'changed during confirmation'):
                self.start()
        self.assertEqual(json.loads(self.binding.read_text())['source']['path'], str(self.previous))
        self.run_actions.assert_not_called()


if __name__ == '__main__':
    unittest.main()
