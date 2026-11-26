#!/usr/bin/env python3
"""Run privileged incomplete cleanup against disposable container-only layouts."""

import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class IncompleteUninstall(unittest.TestCase):
    def setUp(self):
        # The repository runs tests in a container. Never exercise /etc or /var
        # on the host; every installer path below is redirected into this tree.
        self.temporary = tempfile.TemporaryDirectory(dir=Path.home(), prefix='nosh-uninstall-')
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.prefix = self.root / 'prefix'
        self.etc = self.root / 'etc'
        self.state = self.root / 'var/lib/nosh-guard'
        self.config = self.etc / 'nosh-guard'
        self.release = self.prefix / 'lib/notty/nosh-guard/releases/old'
        self.binary = self.prefix / 'bin/nosh-guard'
        self.unit = self.etc / 'systemd/system/nosh-guardd.service'
        self.receipt = self.etc / 'nosh-guard-install-layout.conf'
        self.generic_doc = self.prefix / 'share/doc/notty/LICENSE'
        self.mountinfo = self.root / 'mountinfo'
        self.mountinfo.write_text('1 0 0:1 / / rw - overlay overlay rw\n')
        for directory in (self.config, self.state, self.release, self.binary.parent,
                          self.unit.parent, self.generic_doc.parent, self.root / 'run/systemd/system'):
            directory.mkdir(parents=True, exist_ok=True)
        self.binary.write_text('old binary')
        self.unit.write_text(f'[Service]\nExecStart={self.prefix}/bin/nosh-guardd\n')
        (self.config / 'adapters.json').write_text('drifted configuration')
        (self.config / 'operator-note').write_text('keep')
        (self.state / 'evidence').write_text('keep')
        self.generic_doc.write_text('shared documentation')
        (self.release / 'old-file').write_text('old release')
        (self.release.parent.parent / 'current').symlink_to(self.release)
        source = (ROOT / 'scripts/install-nosh-guard-host-bundle.sh').read_text()
        for system_path in ('/etc', '/var', '/run'):
            source = source.replace(system_path, str(self.root) + system_path)
        source = source.replace('/proc/self/mountinfo', str(self.mountinfo))
        # Model root ownership for the unprivileged audit-container user. File
        # types, modes, symlinks, and actual removals are still exercised.
        source = source.replace('${EUID:-$(id -u)}', '0')
        self.script = self.root / 'install.sh'
        self.script.write_text(source)
        self.tools = self.root / 'tools'
        self.tools.mkdir()
        self.log = self.root / 'commands'
        (self.tools / 'dpkg-query').write_text('#!/bin/sh\nexit 1\n')
        (self.tools / 'systemctl').write_text(
            '#!/bin/sh\nprintf "%s\\n" "$*" >> "$COMMAND_LOG"\n')
        (self.tools / 'stat').write_text(
            '#!/bin/bash\nformat=${2//%u/0}\n'
            'if [[ ${UNTRUSTED_CONFIG_TARGET:-} == "${!#}" ]]; then format=${2//%u/1000}; fi\n'
            'exec /usr/bin/stat "$1" "$format" "${@:3}"\n')
        for name in ('docker', 'make', 'node'):
            (self.tools / name).write_text('#!/bin/sh\necho unexpected-build >> "$COMMAND_LOG"\nexit 99\n')
        for tool in self.tools.iterdir():
            tool.chmod(0o755)

    def run_cleanup(self, *args, extra_env=None):
        return subprocess.run(['bash', str(self.script), 'uninstall', '--prefix', str(self.prefix),
                               '--incomplete', *args], capture_output=True, text=True,
                              env={**os.environ, 'PATH': str(self.tools) + ':' + os.environ['PATH'],
                                   'COMMAND_LOG': str(self.log), **(extra_env or {})}, timeout=10)

    def assert_unchanged(self, result):
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertTrue(self.binary.exists())
        self.assertTrue(self.unit.exists())
        self.assertTrue((self.config / 'adapters.json').exists())
        self.assertTrue((self.state / 'evidence').exists())
        self.assertFalse(self.log.exists(), result.stdout + result.stderr)

    def test_cleanup_preserves_drifted_config_and_state_without_building(self):
        result = self.run_cleanup()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertFalse(self.binary.exists())
        self.assertFalse(self.release.parent.parent.exists())
        self.assertFalse(self.unit.exists())
        self.assertEqual((self.config / 'adapters.json').read_text(), 'drifted configuration')
        self.assertEqual((self.state / 'evidence').read_text(), 'keep')
        self.assertTrue(self.generic_doc.exists())
        self.assertFalse(self.receipt.exists())
        self.assertEqual(self.log.read_text().splitlines(), [
            'disable --now nosh-guardd.service', 'disable --now nosh-guard-bpffs.service', 'daemon-reload'])
        # Repeated cleanup remains a no-op for retained data.
        result = self.run_cleanup()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_purge_removes_selected_data_only(self):
        for flags in (('--purge-config',), ('--purge-state',), ('--purge-config', '--purge-state')):
            with self.subTest(flags=flags):
                self.config.mkdir(exist_ok=True)
                self.state.mkdir(exist_ok=True)
                (self.config / 'adapters.json').write_text('drift')
                (self.state / 'evidence').write_text('evidence')
                result = self.run_cleanup(*flags)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual((self.config / 'adapters.json').exists(), '--purge-config' not in flags)
                self.assertEqual(self.state.exists(), '--purge-state' not in flags)
                self.assertTrue((self.config / 'operator-note').exists())

    def test_wrong_prefix_service_prevents_all_changes(self):
        self.unit.write_text('[Service]\nExecStart=/other/bin/nosh-guardd\n')
        self.assert_unchanged(self.run_cleanup('--purge-config', '--purge-state'))

    def test_complete_config_purge_preserves_separate_session_protection(self):
        private = self.config / 'operator' / '.private'
        private.mkdir(parents=True)
        (private / 'signing-key').write_text('old key')
        session_root = self.root / 'user/.codex/sessions'
        session_root.mkdir(parents=True)
        session = session_root / 'session.jsonl'
        session.write_text('history\n')
        protection = self.etc / 'nosh-guard-sessions.conf'
        protection.write_text(f'{session_root}\ntrue\n')
        protection.chmod(0o600)
        dropin = self.etc / 'systemd/system/nosh-guardd.service.d/50-nosh-sessions.conf'
        dropin.parent.mkdir()
        dropin.write_text('session protection remains configured\n')
        result = self.run_cleanup('--purge-all-config', '--preserve-session-protection')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertFalse(self.config.exists())
        self.assertTrue((self.state / 'evidence').exists())
        self.assertEqual(protection.read_text(), f'{session_root}\ntrue\n')
        self.assertEqual(dropin.read_text(), 'session protection remains configured\n')
        self.assertEqual(session.read_text(), 'history\n')
        result = self.run_cleanup('--purge-all-config', '--preserve-session-protection')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_complete_config_purge_rejects_links_and_writable_nested_paths_before_changes(self):
        nested = self.config / 'operator'
        nested.mkdir()
        candidate = nested / 'custom'
        outside = self.root / 'outside'
        outside.write_text('preserve')
        for kind in ('symlink', 'directory-link', 'hardlink', 'fifo', 'writable-file', 'writable-directory'):
            with self.subTest(kind=kind):
                if kind == 'symlink':
                    candidate.symlink_to(outside)
                elif kind == 'directory-link':
                    candidate.symlink_to(self.root)
                elif kind == 'hardlink':
                    candidate.hardlink_to(outside)
                elif kind == 'fifo':
                    os.mkfifo(candidate)
                elif kind == 'writable-directory':
                    candidate.mkdir()
                    candidate.chmod(0o777)
                else:
                    candidate.write_text('unsafe')
                    candidate.chmod(0o666)
                self.assert_unchanged(self.run_cleanup('--purge-all-config'))
                self.assertEqual(outside.read_text(), 'preserve')
                if kind == 'writable-directory':
                    candidate.rmdir()
                else:
                    candidate.unlink()

    def test_complete_config_purge_rejects_nonroot_nested_file_before_changes(self):
        candidate = self.config / 'operator-key'
        candidate.write_text('preserve')
        result = self.run_cleanup('--purge-all-config',
                                  extra_env={'UNTRUSTED_CONFIG_TARGET': str(candidate)})
        self.assert_unchanged(result)
        self.assertIn('not root-owned', result.stderr)

    def test_complete_config_purge_checks_hidden_entries_despite_caller_glob_settings(self):
        hidden = self.config / '.hidden'
        hidden.mkdir()
        (hidden / 'unsafe').symlink_to(self.root)
        self.assert_unchanged(self.run_cleanup('--purge-all-config',
            extra_env={'GLOBIGNORE': '*', 'SHELLOPTS': 'braceexpand:hashall:interactive-comments:noglob'}))

    def test_complete_config_purge_rejects_mounts_before_changes(self):
        nested = self.config / 'mounted child'
        nested.mkdir()
        for target in (self.config, nested):
            with self.subTest(target=target):
                encoded = str(target).replace(' ', r'\040')
                self.mountinfo.write_text(f'1 0 0:1 / {encoded} rw - ext4 fixture rw\n')
                result = self.run_cleanup('--purge-all-config')
                self.assert_unchanged(result)
                self.assertIn('mounted configuration', result.stderr)
        self.mountinfo.unlink()
        self.assert_unchanged(self.run_cleanup('--purge-all-config'))

    def test_complete_config_purge_does_not_include_sibling_namespaces(self):
        sibling = self.etc / 'nosh-guard-other'
        sibling.mkdir()
        record = sibling / 'keep'
        record.write_text('unrelated')
        self.mountinfo.write_text(f'1 0 0:1 / {sibling} rw - ext4 fixture rw\n')
        result = self.run_cleanup('--purge-all-config')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertFalse(self.config.exists())
        self.assertEqual(record.read_text(), 'unrelated')

    def test_complete_config_purge_option_is_uninstall_only(self):
        for action in ('install', 'preflight', 'verify'):
            with self.subTest(action=action):
                result = subprocess.run(['bash', str(self.script), action, '--purge-all-config'],
                                        capture_output=True, text=True, timeout=10)
                self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                self.assertIn('--purge-all-config is valid only with uninstall', result.stderr)
                self.assertFalse(self.log.exists())

    def test_receipt_or_package_ownership_prevents_incomplete_cleanup(self):
        self.receipt.write_text('malformed receipt')
        self.assert_unchanged(self.run_cleanup())
        self.receipt.unlink()
        (self.tools / 'dpkg-query').write_text('#!/bin/sh\necho "install ok unpacked"\n')
        self.assert_unchanged(self.run_cleanup())

    def test_unsafe_path_or_escaping_release_prevents_all_changes(self):
        self.binary.chmod(0o666)
        self.assert_unchanged(self.run_cleanup())
        self.binary.chmod(0o644)
        current = self.release.parent.parent / 'current'
        current.unlink()
        current.symlink_to(self.root)
        self.assert_unchanged(self.run_cleanup())

    def test_symlinked_parent_prevents_all_changes(self):
        other = self.root / 'other-bin'
        self.binary.parent.rename(other)
        self.binary.parent.symlink_to(other)
        self.assert_unchanged(self.run_cleanup())


if __name__ == '__main__':
    unittest.main()
