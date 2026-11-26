#!/usr/bin/env python3
"""Install orchestration must never touch the real host in these tests."""
import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import sys
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'lib'))
from nosh import install as installer


class InstallTests(unittest.TestCase):
    def setUp(self):
        self.report = {
            'guardReady': False, 'guardRemediation': 'install',
            'binDir': '/home/example/custom bin', 'guardPrefix': '/opt/nosh-guard',
        }

    def invoke(self, *args, packaged=False, failure=None, completion_change=None, completion_error=None):
        calls = []

        def run(argv, **kwargs):
            calls.append(argv)
            if '--check-json' in argv:
                return subprocess.CompletedProcess(argv, 1, json.dumps(self.report), '')
            status = 19 if failure and any(failure in value for value in argv) else 0
            return subprocess.CompletedProcess(argv, status)

        with patch.dict(os.environ, {}, clear=True), \
                patch.object(installer.shutil, 'which', return_value='/usr/bin/present'), \
                patch.object(installer, 'package_manages_guard', return_value=packaged), \
                patch.object(installer, 'require_install_host'), \
                patch.object(installer, 'prepare_images') as images, \
                patch('nosh.install_requirements.review'), \
                patch.object(installer.bash_path, 'plan', return_value=[]), \
                patch.object(installer.bash_completion, 'choose', return_value=completion_change,
                             side_effect=completion_error) as choose, \
                patch.object(installer.bash_completion, 'apply') as apply, \
                patch.object(installer.subprocess, 'run', side_effect=run), \
                contextlib.redirect_stdout(io.StringIO()):
            try:
                result = installer.main(list(args), source_root=ROOT)
            finally:
                self.completion_choose, self.completion_apply, self.images = choose, apply, images
        return result, calls

    def test_completion_flags_and_dry_run_are_forwarded(self):
        for args, enabled, dry in [([], None, False), (['--bash-completion'], True, False),
                                   (['--no-bash-completion'], False, False),
                                   (['--bash-completion', '--dry-run'], True, True)]:
            with self.subTest(args=args):
                change = {'before': None, 'after': 'fixture'} if enabled else None
                self.assertEqual(self.invoke(*args, completion_change=change)[0], 0)
                self.completion_choose.assert_called_once_with(ROOT, enabled=enabled, dry_run=dry)
                if change:
                    self.completion_apply.assert_called_once_with(change, ROOT, dry_run=dry)
                else:
                    self.completion_apply.assert_not_called()

    def test_completion_preflight_failure_precedes_builds_and_mutations(self):
        with self.assertRaisesRegex(ValueError, 'collision'):
            self.invoke('--bash-completion', completion_error=ValueError('collision'))
        self.images.assert_not_called()
        self.completion_apply.assert_not_called()

    def test_guard_only_excludes_completion_and_flags_conflict(self):
        self.invoke('--guard-only')
        self.completion_choose.assert_not_called()
        self.completion_apply.assert_not_called()
        for args in [('--guard-only', '--bash-completion'), ('--bash-completion', '--no-bash-completion')]:
            with self.subTest(args=args), contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                self.invoke(*args)

    def test_image_preparation_builds_missing_defaults_and_verifies(self):
        calls = []
        built = set()
        def run(argv, **kwargs):
            calls.append(argv)
            if argv[:3] == ['docker', 'image', 'inspect']:
                ref = argv[-1]
                if ref not in built:
                    return subprocess.CompletedProcess(argv, 1, '', 'No such image')
                labels = {key: '1' for key in ('io.notty.guard.runner-abi', 'io.notty.service-abi', 'io.notty.setup.ui-abi')}
                return subprocess.CompletedProcess(argv, 0, json.dumps([{'Id': 'sha256:' + 'a'*64, 'Config': {'Labels': labels}}]), '')
            built.add(kwargs['env']['IMAGE_NAME'])
            return subprocess.CompletedProcess(argv, 0)
        with patch.dict(os.environ, {}, clear=True), patch.object(installer.subprocess, 'run', side_effect=run):
            installer.prepare_images(ROOT)
            self.assertEqual(built, {'nosh-dev', 'nosh-service:latest', 'nosh-setup:latest'})
            calls.clear()
            installer.prepare_images(ROOT)
            self.assertTrue(all(call[:3] == ['docker', 'image', 'inspect'] for call in calls))
            calls.clear()
            installer.prepare_images(ROOT, dry_run=True)
            self.assertEqual(calls, [])

    def test_missing_guard_builds_before_installing_launchers(self):
        code, calls = self.invoke()
        self.assertEqual(code, 0)
        self.assertIn('--preflight', calls[1])
        self.assertEqual(calls[2], ['bash', str(ROOT / 'scripts/reset-nosh-guard.sh'),
                                    '--prefix', '/opt/nosh-guard'])
        self.assertEqual(calls[3], ['bash', str(ROOT / 'scripts/install-nosh-launchers.sh'),
                                    '--bin-dir', '/home/example/custom bin',
                                    '--guard-prefix', '/opt/nosh-guard', '--require-guard'])

    def test_ready_guard_is_reused(self):
        self.report['guardReady'] = True
        code, calls = self.invoke(packaged=True)
        self.assertEqual(code, 0)
        self.assertEqual(len(calls), 3)
        self.assertIn('--require-guard', calls[-1])

    def test_guard_only_operation_is_shared_without_launcher_mutations(self):
        code, calls = self.invoke('--guard-only', '--rebuild-guard')
        self.assertEqual(code, 0)
        self.assertEqual(len(calls), 2)
        self.assertEqual(calls[-1], ['bash', str(ROOT / 'scripts/reset-nosh-guard.sh'),
                                    '--prefix', '/opt/nosh-guard'])
        self.assertFalse(any('--preflight' in call or '--require-guard' in call for call in calls))
        code, calls = self.invoke('--guard-only', '--rebuild-guard', '--dry-run')
        self.assertEqual(code, 0)
        self.assertEqual(len(calls), 1)
        with self.assertRaisesRegex(ValueError, 'managed by the notty-nosh package'):
            self.invoke('--guard-only', '--rebuild-guard', '--dry-run', packaged=True)

    def test_explicit_config_replacement_rebuilds_and_forwards_only_to_guard(self):
        for ready, remediation in ((False, 'install'), (True, ''), (False, 'daemon')):
            with self.subTest(ready=ready, remediation=remediation):
                self.report.update(guardReady=ready, guardRemediation=remediation)
                code, calls = self.invoke('--replace-config')
                self.assertEqual(code, 0)
                self.assertEqual(calls[2], ['bash', str(ROOT / 'scripts/reset-nosh-guard.sh'),
                                          '--prefix', '/opt/nosh-guard', '--replace-config'])
                self.assertNotIn('--replace-config', calls[-1])
        with self.assertRaisesRegex(ValueError, 'rebuild/reinstall that package'):
            self.invoke('--replace-config', packaged=True)
        code, calls = self.invoke('--replace-config', '--dry-run')
        self.assertEqual(code, 0)
        self.assertEqual(len(calls), 2)

    def test_drift_error_prints_actionable_commands_without_replacing_files(self):
        source = (ROOT / 'scripts/install-nosh-guard-host-bundle.sh').read_text()
        function = source[source.index('check_config_preflight() {'):source.index('check_operator_config() {')]
        with tempfile.TemporaryDirectory() as temporary:
            old, new = Path(temporary) / 'installed.json', Path(temporary) / 'bundle.json'
            old.write_text('old configuration')
            new.write_text('new configuration')
            result = subprocess.run(['bash', '-c', function + '\n'
                'PREFIX=/usr/local; REPLACE_CONFIG=0; ENABLE_NOW=1; DEEP_VERIFY=1\n'
                'check_config_preflight "$1" "$2"', 'drift-check', str(new), str(old)],
                capture_output=True, text=True, check=False)
            self.assertEqual(result.returncode, 1)
            self.assertIn('./scripts/nosh.sh install --guard-prefix /usr/local --replace-config', result.stderr)
            self.assertIn('sudo ./install.sh install --prefix /usr/local --replace-config --enable-now --deep-verify', result.stderr)
            self.assertEqual(old.read_text(), 'old configuration')

    def test_missing_daemon_starts_service_without_rebuilding(self):
        self.report['guardRemediation'] = 'daemon'
        code, calls = self.invoke(packaged=True)
        self.assertEqual(code, 0)
        self.assertEqual(calls[2], ['sudo', 'systemctl', 'enable', '--now', 'nosh-guardd.service'])

    def test_package_owned_files_are_never_replaced_by_source_bundle(self):
        with self.assertRaisesRegex(ValueError, 'repair/reinstall that package'):
            self.invoke(packaged=True)
        self.report['guardReady'] = True
        with self.assertRaisesRegex(ValueError, 'rebuild/reinstall that package'):
            self.invoke('--rebuild-guard', packaged=True)

    def test_unfinished_package_installations_still_own_guard(self):
        for state in ('installed', 'unpacked', 'half-installed', 'half-configured'):
            with self.subTest(state=state), \
                    patch.object(installer.shutil, 'which', return_value='/usr/bin/dpkg-query'), \
                    patch.object(installer.subprocess, 'run', return_value=subprocess.CompletedProcess(
                        [], 0, 'install ok ' + state, '')):
                self.assertTrue(installer.package_manages_guard())

    def test_broken_package_query_does_not_authorize_source_install(self):
        with patch.object(installer.shutil, 'which', return_value='/usr/bin/dpkg-query'), \
                patch.object(installer.subprocess, 'run', return_value=subprocess.CompletedProcess(
                    [], 2, '', 'database error')):
            with self.assertRaisesRegex(ValueError, 'cannot determine'):
                installer.package_manages_guard()

    def test_preflight_conflict_blocks_all_installation_actions(self):
        code, calls = self.invoke(failure='--preflight')
        self.assertEqual(code, 19)
        self.assertEqual(len(calls), 2)

    def test_failed_guard_install_stops_before_launcher_mutations(self):
        code, calls = self.invoke(failure='reset-nosh-guard.sh')
        self.assertEqual(code, 19)
        self.assertEqual(len(calls), 3)
        self.assertFalse(any('--require-guard' in call for call in calls))

    def test_dry_run_checks_only_and_preserves_literal_parameters(self):
        destination = '/home/example/bin $(do-not-run)'
        code, calls = self.invoke('--dry-run', '--replace-links', '--bin-dir', destination)
        self.assertEqual(code, 0)
        self.assertEqual(len(calls), 2)
        self.assertEqual(calls[0][-2:], ['--bin-dir', destination])
        self.assertIn('--replace-links', calls[1])


class OptionalRequirementTests(unittest.TestCase):
    def test_optional_checks_run_before_installation(self):
        for args in ([], ['--dry-run']):
            with patch.dict(os.environ, {}, clear=True), \
                    patch('nosh.install_requirements.review') as review, \
                    patch.object(installer.subprocess, 'run', side_effect=OSError('core blocked')):
                self.assertEqual(installer.cli(args, source_root=ROOT), 2)
                review.assert_called_once()
                self.assertEqual(review.call_args.kwargs['dry_run'], bool(args))

    def test_guard_only_maintenance_does_not_require_qemu(self):
        report = {'guardReady': True, 'binDir': '/home/example/bin', 'guardPrefix': '/opt/notty'}
        with patch.dict(os.environ, {}, clear=True), \
                patch.object(installer.shutil, 'which', return_value=None), \
                patch.object(installer, 'package_manages_guard', return_value=False), \
                patch.object(installer.subprocess, 'run', return_value=subprocess.CompletedProcess(
                    [], 0, json.dumps(report), '')) as run, \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(installer.main(['--guard-only', '--dry-run'], source_root=ROOT), 0)
            run.assert_called_once()
            self.assertIn('--check-json', run.call_args.args[0])


class HostPrerequisiteTests(unittest.TestCase):
    def test_missing_host_tools_are_reported_without_subprocesses(self):
        with patch.object(installer.shutil, 'which', return_value=None), \
                patch.object(installer.subprocess, 'run') as run:
            with self.assertRaisesRegex(ValueError, 'docker, sudo, systemctl'):
                installer.require_install_host([['bash', '/source/scripts/reset-nosh-guard.sh']])
            run.assert_not_called()

    def test_docker_access_failure_stops_before_build_or_install(self):
        with patch.object(installer.shutil, 'which', return_value='/usr/bin/tool'), \
                patch.object(installer.subprocess, 'run', return_value=subprocess.CompletedProcess(
                    [], 1, '', 'permission denied')) as run:
            with self.assertRaisesRegex(ValueError, 'Docker Engine and Buildx'):
                installer.require_install_host([['bash', '/source/scripts/reset-nosh-guard.sh']])
            self.assertEqual(run.call_args.args[0], ['docker', 'info'])

    def test_dry_run_checks_tools_without_starting_docker_or_sudo(self):
        with patch.object(installer.shutil, 'which', return_value='/usr/bin/tool'), \
                patch.object(installer.subprocess, 'run') as run:
            installer.require_install_host([['bash', '/source/scripts/reset-nosh-guard.sh']], dry_run=True)
            run.assert_not_called()


if __name__ == '__main__':
    unittest.main()
