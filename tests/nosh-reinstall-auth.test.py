#!/usr/bin/env python3
"""Authentication fixtures only: no real sudo, Docker or reinstall operations."""
import argparse
import os
from pathlib import Path
import shlex
import subprocess
import sys
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'lib'))
from nosh import reinstall
from nosh.diagnostics import LaunchDiagnostic


class ReinstallAuthenticationTests(unittest.TestCase):
    def args(self, **overrides):
        return argparse.Namespace(**dict(dry_run=False, workdir=None, resume=None) | overrides)

    def authenticate(self, args, *, stdin=True, stderr=True, status=0):
        calls = []

        def run(argv, **options):
            calls.append((argv, options))
            return subprocess.CompletedProcess(argv, status, '', 'authentication required')

        with patch.object(sys.stdin, 'isatty', return_value=stdin), \
                patch.object(sys.stderr, 'isatty', return_value=stderr):
            reinstall.authenticate(args, run=run)
        return calls

    def test_interactive_execution_allows_sudo_terminal_prompt(self):
        self.assertEqual(self.authenticate(self.args()), [
            (['sudo', '-v'], dict(check=False, text=True, capture_output=False)),
        ])

    def test_dry_run_and_noninteractive_execution_never_prompt(self):
        for dry_run, stdin, stderr in [(True, True, True), (False, False, True),
                                       (False, True, False), (False, False, False)]:
            with self.subTest(dry_run=dry_run, stdin=stdin, stderr=stderr):
                self.assertEqual(self.authenticate(self.args(dry_run=dry_run),
                                                   stdin=stdin, stderr=stderr), [
                    (['sudo', '-n', '-v'], dict(check=False, text=True, capture_output=True)),
                ])

    def test_failure_reports_exact_authentication_and_scoped_retry(self):
        args = self.args(workdir='/workspace/project with spaces',
                         resume='a' * 32, dry_run=True)
        with self.assertRaises(LaunchDiagnostic) as caught:
            self.authenticate(args, status=1)
        diagnostic = caught.exception
        self.assertEqual(diagnostic.next_steps[0], 'In your normal host terminal run: sudo -v')
        self.assertEqual(shlex.split(diagnostic.next_steps[1].removeprefix('Then run: ')),
                         ['nosh', 'reinstall', '--workdir', args.workdir,
                          '--resume', args.resume, '--dry-run'])
        self.assertIn('No changes began', diagnostic.expected)
        self.assertIn('recovery journal is retained', diagnostic.expected)

    def test_authentication_failure_prevents_discovery_and_mutation(self):
        calls = []

        def reject_sudo(argv, **options):
            calls.append(argv)
            return subprocess.CompletedProcess(argv, 1, '', 'authentication required')

        with patch.object(reinstall, 'host_only'), \
                patch.dict(os.environ, {'DOCKER_HOST': 'unix:///var/run/docker.sock'}), \
                patch.object(reinstall, 'discover') as discover, \
                patch.object(reinstall, 'runs_root') as runs_root, \
                patch.object(sys.stdin, 'isatty', return_value=False), \
                self.assertRaises(LaunchDiagnostic):
            reinstall.main(['--workdir', '/workspace'], run=reject_sudo)
        self.assertEqual(calls, [['sudo', '-n', '-v']])
        discover.assert_not_called()
        runs_root.assert_not_called()

    def test_root_and_sudo_invocations_explain_normal_user_recovery(self):
        for uid, environment in [(0, {}), (1000, {'SUDO_UID': '1000'}),
                                  (1000, {'SUDO_GID': '1000'}), (1000, {'SUDO_USER': 'operator'})]:
            with self.subTest(uid=uid, environment=environment), \
                    patch.object(os, 'geteuid', return_value=uid), \
                    patch.dict(os.environ, environment, clear=True), \
                    self.assertRaises(LaunchDiagnostic) as caught:
                reinstall.host_only()
            self.assertIn('normal host user, without sudo', caught.exception.summary)
            self.assertEqual(caught.exception.next_steps,
                             ['Return to your normal host shell and run: nosh reinstall'])
            self.assertIn('No reinstall changes have begun', caught.exception.expected)


if __name__ == '__main__':
    unittest.main()
