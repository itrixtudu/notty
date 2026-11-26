#!/usr/bin/env python3
"""Exercise uninstall prompts with a real terminal and inert privileged commands."""

import errno
import json
import os
from pathlib import Path
import pty
import select
import shlex
import subprocess
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]


class UninstallPrompts(unittest.TestCase):
    def run_uninstall(self, replies, *args, recovery=None, expected_code=0, package_state='installed', terminal=True, redirected=False, privileged_failure=False, orphan_launchers=False):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            commands = root / 'bin'
            commands.mkdir()
            log = root / 'calls.jsonl'
            purge_roots = [root / base / app for base in
                           ('.config', '.local', '.local/share', '.local/state', '.cache',
                            'config', 'data', 'state', 'cache') for app in ('nosh', 'notty')]
            for directory in purge_roots:
                directory.mkdir(parents=True, exist_ok=True)
                (directory / 'old-state').write_text('discard')
            retained = [root / '.codex/auth.json', root / 'project/.nosh/setup.json',
                        root / '.config/unrelated/keep', root / '.local/share/unrelated/keep']
            for path in retained:
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text('retain')
            if redirected:
                (root / 'external').mkdir()
                (root / 'cache').rename(root / 'external/cache')
                (root / 'cache').symlink_to(root / 'external/cache')
            def verify_files():
                if orphan_launchers:
                    for name in ('nosh', 'nosh-guard'):
                        self.assertFalse((root / '.local/bin' / name).is_symlink())
                for path in retained:
                    self.assertEqual(path.read_text(), 'retain')
                for directory in purge_roots:
                    removed = '--force-full' in args and '--dry-run' not in args and expected_code == 0
                    self.assertEqual(directory.exists(), not removed, str(directory))

            # Exercise the package removal path without accessing the host package
            # database, sudo, or the real Guard installation.
            (commands / 'dpkg-query').write_text(
                '#!/bin/sh\ncase "$1" in\n'
                f'  -W) echo "install ok {package_state}" ;;\n'
                '  -S) echo "notty-nosh: /opt/notty/bin/nosh-guard" ;;\nesac\n')
            (commands / 'sudo').write_text(
                '#!/usr/bin/env python3\nimport json, os, sys\n'
                'with open(os.environ["UNINSTALL_LOG"], "a") as stream:\n'
                '    stream.write(json.dumps(sys.argv[1:]) + "\\n")\n'
                'sys.exit(int(os.environ.get("UNINSTALL_PRIVILEGED_EXIT", "0")))\n')
            for command in commands.iterdir():
                command.chmod(0o755)
            env = {**os.environ, 'HOME': str(root),
                   'XDG_CONFIG_HOME': str(root / 'config'),
                   'XDG_DATA_HOME': str(root / 'data'),
                   'XDG_STATE_HOME': str(root / 'state'),
                   'XDG_CACHE_HOME': str(root / 'cache'),
                   'UNINSTALL_PRIVILEGED_EXIT': '17' if privileged_failure else '0',
                   'PATH': str(commands) + ':' + os.environ['PATH'],
                   'UNINSTALL_LOG': str(log)}
            if orphan_launchers:
                launchers = root / '.local/bin'
                launchers.mkdir(parents=True)
                (launchers / 'nosh').symlink_to(ROOT / 'scripts/nosh.sh')
                (launchers / 'nosh-guard').symlink_to(ROOT / 'bin/nosh-guard')
            uninstaller = ROOT / 'scripts/uninstall-nosh.sh'
            if recovery is not None:
                scripts = root / 'source/scripts'
                scripts.mkdir(parents=True)
                receipt = root / 'receipt.conf'
                prefix = root / 'guard'
                installer = prefix / 'lib/notty/nosh-guard/current/install.sh'
                source = uninstaller.read_text()
                marker = 'receipt=/etc/nosh-guard-install-layout.conf'
                self.assertIn(marker, source)
                uninstaller = scripts / 'uninstall-nosh.sh'
                uninstaller.write_text(source.replace(marker, 'receipt=' + shlex.quote(str(receipt))))
                (commands / 'dpkg-query').write_text('#!/bin/sh\nexit 1\n')
                env.update(NOSH_GUARD_PREFIX=str(prefix),
                           RECOVERY_RECEIPT=str(receipt), RECOVERY_INSTALLER=str(installer))
                (scripts / 'reset-nosh-guard.sh').write_text('#!/bin/sh\nexit 99\n')
                # Model root-owned installed files while keeping fixtures usable
                # under an unprivileged container test user too.
                (commands / 'stat').write_text(
                    '#!/bin/bash\n'
                    'if [[ "${@: -1}" == "$RECOVERY_RECEIPT" ]]; then echo "0 644 1"; '
                    'elif [[ "${@: -1}" == "$RECOVERY_INSTALLER" ]]; then echo "0 755 1"; '
                    'else exec /usr/bin/stat "$@"; fi\n')
                (commands / 'stat').chmod(0o755)
                if recovery == 'existing':
                    receipt.write_text(f'SCHEMA_VERSION=1\nNOSH_GUARD_PREFIX={prefix}\n'
                                       f'MANIFEST_SHA256={"a" * 64}\n')
                    receipt.chmod(0o644)
                    installer.parent.mkdir(parents=True)
                    installer.write_text('#!/bin/sh\nexit 99\n')
                    installer.chmod(0o755)
                elif recovery == 'existing-malformed':
                    receipt.write_text('invalid receipt\n')
                    receipt.chmod(0o644)
                elif recovery == 'existing-symlink':
                    receipt.symlink_to(root / 'absent')
            for key in ('SUDO_UID', 'SUDO_GID', 'SUDO_USER'):
                env.pop(key, None)
            if not terminal:
                process = subprocess.run(['bash', str(uninstaller), *args],
                                         input='', capture_output=True, text=True, env=env, timeout=10)
                output = process.stdout + process.stderr
                self.assertEqual(process.returncode, expected_code, output)
                calls = [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []
                verify_files()
                return output, calls
            master, slave = pty.openpty()
            process = subprocess.Popen(['bash', str(uninstaller), *args],
                                       stdin=slave, stdout=slave, stderr=slave, env=env)
            os.close(slave)
            output = b''
            cursor = 0
            next_reply = 0
            deadline = time.monotonic() + 10
            try:
                while time.monotonic() < deadline:
                    readable, _, _ = select.select([master], [], [], 0.05)
                    if readable:
                        try:
                            chunk = os.read(master, 65536)
                        except OSError as error:
                            if error.errno == errno.EIO:
                                break
                            raise
                        if not chunk:
                            break
                        output += chunk
                        if next_reply < len(replies):
                            prompt, answer = replies[next_reply]
                            offset = output.find(prompt.encode(), cursor)
                            if offset >= 0:
                                os.write(master, answer.encode())
                                cursor = offset + len(prompt)
                                next_reply += 1
                    elif process.poll() is not None:
                        break
                process.wait(timeout=1)
                self.assertEqual(next_reply, len(replies), output.decode())
                self.assertEqual(process.returncode, expected_code, output.decode())
                calls = [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []
                if recovery is not None:
                    calls = [[value.replace(str(root), '<fixture>') for value in call] for call in calls]
                verify_files()
                return output.decode(), calls
            finally:
                if process.poll() is None:
                    process.kill()
                process.wait()
                os.close(master)

    def test_each_scope_reaches_only_the_selected_removal_actions(self):
        for choice in ('', '0', '1', '2', '3'):
            with self.subTest(choice=choice):
                replies = [('Remove the verified user setup?', 'y\n'),
                           ('Continue with privileged Nosh Guard removal?', 'y\n'),
                           ('Purge [0]:', choice + '\n')]
                if choice in ('1', '2', '3'):
                    replies.append(('Type PURGE to continue:', 'PURGE\n'))
                replies.append(('Run the privileged Guard removal command?', 'y\n'))
                output, calls = self.run_uninstall(replies)
                expected = [['apt-get', 'purge' if choice in ('1', '3') else 'remove', 'notty-nosh']]
                if choice in ('2', '3'):
                    expected.append(['rm', '-rf', '--', '/var/lib/nosh-guard'])
                self.assertEqual(calls, expected, output)

    def test_invalid_scope_reprompts_and_declined_purge_runs_nothing(self):
        output, calls = self.run_uninstall([
            ('Remove the verified user setup?', 'y\n'),
            ('Purge [0]:', 'invalid\n'), ('Purge [0]:', '3\n'),
            ('Type PURGE to continue:', 'no\n'),
        ], '--guard')
        self.assertIn('Choose 0, 1, 2, or 3.', output)
        self.assertIn('Guard purge cancelled.', output)
        self.assertEqual(calls, [])

    def test_eof_at_selection_cancels_guard_removal(self):
        output, calls = self.run_uninstall([
            ('Remove the verified user setup?', 'y\n'), ('Purge [0]:', '\x04'),
        ], '--guard')
        self.assertIn('Guard removal cancelled.', output)
        self.assertEqual(calls, [])

    def test_explicit_scope_skips_selection_but_requires_confirmation(self):
        output, calls = self.run_uninstall([
            ('Remove the verified user setup?', 'y\n'),
            ('Type PURGE to continue:', 'PURGE\n'),
            ('Run the privileged Guard removal command?', 'y\n'),
        ], '--purge-config')
        self.assertNotIn('Purge [0]:', output)
        self.assertEqual(calls, [['apt-get', 'purge', 'notty-nosh']])

    def test_yes_does_not_select_extra_purge_or_guard_removal(self):
        for args, expected in (
            (('--yes',), []),
            (('--guard', '--yes'), [['apt-get', 'remove', 'notty-nosh', '--yes']]),
            (('--purge-state', '--yes'), [['apt-get', 'remove', 'notty-nosh', '--yes'],
                                        ['rm', '-rf', '--', '/var/lib/nosh-guard']]),
        ):
            with self.subTest(args=args):
                output, calls = self.run_uninstall([], *args)
                self.assertNotIn('Purge [0]:', output)
                self.assertEqual(calls, expected)

    def test_force_full_accepts_all_package_purges_without_input(self):
        for terminal in (True, False):
            with self.subTest(terminal=terminal):
                output, calls = self.run_uninstall([], '--force-full', terminal=terminal)
                self.assertIn('Removed the verified user setup.', output)
                self.assertNotIn('Purge [0]:', output)
                self.assertNotIn('Type PURGE', output)
                self.assertNotIn('[y/N]', output)
                self.assertEqual(calls, [['apt-get', 'purge', 'notty-nosh', '--yes'],
                                         ['rm', '-rf', '--', '/var/lib/nosh-guard'],
                                         ['rm', '-rf', '--one-file-system', '--', '/opt/notty',
                                          '/etc/nosh-guard', '/var/lib/nosh-guard']])

    def test_force_full_purges_standalone_guard_with_or_without_receipt(self):
        for recovery in ('existing', 'missing'):
            with self.subTest(recovery=recovery):
                output, calls = self.run_uninstall([], '--force-full', recovery=recovery)
                if recovery == 'existing':
                    expected = ['<fixture>/guard/lib/notty/nosh-guard/current/install.sh',
                                'uninstall', '--prefix', '<fixture>/guard']
                else:
                    expected = ['bash', '<fixture>/source/scripts/install-nosh-guard-host-bundle.sh',
                                'uninstall', '--prefix', '<fixture>/guard', '--incomplete']
                self.assertEqual(calls, [[*expected, '--purge-config', '--purge-state', '--yes'],
                                         ['rm', '-rf', '--one-file-system', '--', '/opt/notty',
                                          '/etc/nosh-guard', '/var/lib/nosh-guard']], output)
                self.assertNotIn('Type PURGE', output)
                self.assertNotIn('[y/N]', output)

    def test_full_purge_removes_default_launchers_without_paths_config(self):
        self.run_uninstall([], '--force-full', orphan_launchers=True, terminal=False)

    def test_full_purge_removes_package_config_files_after_prior_removal(self):
        _, calls = self.run_uninstall([], '--force-full', package_state='config-files', terminal=False)
        self.assertEqual(calls[0], ['apt-get', 'purge', 'notty-nosh', '--yes'])

    def test_full_purge_rejects_redirected_parent_before_mutating(self):
        output, calls = self.run_uninstall([], '--force-full', redirected=True,
                                           expected_code=1, terminal=False)
        self.assertIn('refusing redirected purge path', output)
        self.assertEqual(calls, [])

    def test_guard_failure_does_not_purge_user_state_or_claim_success(self):
        output, calls = self.run_uninstall([], '--force-full', privileged_failure=True,
                                           expected_code=17, terminal=False)
        self.assertEqual(len(calls), 1)
        self.assertNotIn('Full purge complete', output)

    def test_full_purge_cannot_preserve_source_bindings(self):
        output, calls = self.run_uninstall([], '--force-full', '--preserve-source-bindings',
                                           expected_code=1, terminal=False)
        self.assertIn('conflicts', output)
        self.assertEqual(calls, [])

    def test_force_full_dry_run_never_runs_privileged_commands(self):
        for recovery in (None, 'existing', 'missing'):
            with self.subTest(recovery=recovery):
                output, calls = self.run_uninstall([], '--force-full', '--dry-run', recovery=recovery)
                self.assertNotIn('Removed the verified user setup.', output)
                self.assertNotIn('Type PURGE', output)
                self.assertEqual(calls, [])

    def test_dry_run_and_user_only_never_offer_purge(self):
        for args in (('--dry-run',), ('--guard', '--dry-run'),
                     ('--purge-config', '--purge-state', '--dry-run'),
                     ('--user-only', '--yes')):
            with self.subTest(args=args):
                output, calls = self.run_uninstall([], *args)
                self.assertNotIn('Purge [0]:', output)
                self.assertNotIn('Type PURGE', output)
                self.assertEqual(calls, [])

    def test_missing_receipt_cleanup_preserves_each_selected_scope_without_building(self):
        for choice, scope in (('0', []), ('1', ['--purge-config']),
                              ('2', ['--purge-state']), ('3', ['--purge-config', '--purge-state'])):
            with self.subTest(choice=choice):
                replies = [('Remove the verified user setup?', 'y\n'),
                           ('Continue with privileged Nosh Guard removal?', 'y\n'),
                           ('Purge [0]:', choice + '\n')]
                if scope:
                    replies.append(('Type PURGE to continue:', 'PURGE\n'))
                replies.append(('Run the privileged Guard cleanup command?', 'y\n'))
                output, calls = self.run_uninstall(replies, recovery='missing')
                self.assertEqual(calls, [[
                    'bash', '<fixture>/source/scripts/install-nosh-guard-host-bundle.sh',
                    'uninstall', '--prefix', '<fixture>/guard', '--incomplete', *scope,
                ]], output)
                self.assertNotIn('Recovery command:', output)

    def test_cleanup_decline_and_dry_run_do_not_remove_guard(self):
        output, calls = self.run_uninstall([
            ('Remove the verified user setup?', 'y\n'), ('Purge [0]:', '\n'),
            ('Run the privileged Guard cleanup command?', 'n\n'),
        ], '--guard', recovery='missing')
        self.assertIn('Guard cleanup cancelled', output)
        self.assertEqual(calls, [])
        output, calls = self.run_uninstall([], '--guard', '--purge-config', '--purge-state',
                                           '--dry-run', recovery='missing')
        self.assertIn('Incomplete Guard cleanup command:', output)
        self.assertIn('--incomplete', output)
        self.assertIn('--purge-state', output)
        self.assertNotIn('reset-nosh-guard', output)
        self.assertEqual(calls, [])

    def test_existing_unsafe_receipt_never_triggers_recovery(self):
        for mode in ('existing-malformed', 'existing-symlink'):
            with self.subTest(mode=mode):
                output, calls = self.run_uninstall([], '--guard', '--yes',
                                                   recovery=mode, expected_code=1)
                self.assertNotIn('Recovery command:', output)
                self.assertEqual(calls, [])

    def test_partial_package_installation_uses_package_removal(self):
        output, calls = self.run_uninstall([], '--purge-config', '--yes', package_state='unpacked')
        self.assertNotIn('Recovery command:', output)
        self.assertEqual(calls, [['apt-get', 'purge', 'notty-nosh', '--yes']])


if __name__ == '__main__':
    unittest.main()
