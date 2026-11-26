"""Completion installation uses isolated filesystem fixtures, never host /etc."""
import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'lib'))
from nosh import bash_completion as completion


class CompletionTests(unittest.TestCase):
    def setUp(self):
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.root = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        self.source = self.root / 'source with spaces'
        (self.source / 'completions').mkdir(parents=True)
        (self.source / 'config').mkdir()
        (self.source / 'package.json').write_text('{"version":"1.0.0"}')
        self.body = (ROOT / 'completions/nosh.bash').read_bytes()
        (self.source / 'completions/nosh.bash').write_bytes(self.body)
        self.record = dict(schemaVersion=1, version='1.0.0', commit='a' * 40,
                           dirty=False, completionSha256=completion.digest(self.body))
        self.write_record()
        self.system = self.root / 'etc'
        self.system.mkdir()
        self.owner = (os.getuid(), os.getgid())
        if os.geteuid() != 0:
            # Release checks run unprivileged. Model host root ownership only
            # for fixture files; root-container runs exercise real ownership.
            real_fstat, real_lstat, real_fchown = os.fstat, Path.lstat, os.fchown
            def as_root(info):
                values = list(info)
                if tuple(values[4:6]) == self.owner:
                    values[4:6] = [0, 0]
                return os.stat_result(values)
            def chown(descriptor, uid, gid):
                self.assertEqual((uid, gid), (0, 0))
                real_fchown(descriptor, *self.owner)
            self.stack.enter_context(patch.object(completion.os, 'geteuid', return_value=0))
            self.stack.enter_context(patch.object(completion.os, 'fstat', side_effect=lambda fd: as_root(real_fstat(fd))))
            self.stack.enter_context(patch.object(completion.os, 'fchown', side_effect=chown))
            self.stack.enter_context(patch.object(Path, 'lstat', lambda path:
                as_root(real_lstat(path)) if path == self.system or self.system in path.parents else real_lstat(path)))
        self.stack.enter_context(patch.object(completion, 'SYSTEM_ROOT', self.system))
        self.stack.enter_context(patch.object(completion, '_package_owner'))
        self.stack.enter_context(patch.object(completion, 'framework_available', return_value=True))
        self.output = self.stack.enter_context(contextlib.redirect_stdout(io.StringIO()))

    def write_record(self):
        (self.source / completion.SOURCE_RECORD).write_text(json.dumps(self.record))

    def change(self):
        return completion.choose(self.source, enabled=True, interactive=False)

    def install(self):
        request = self.change()
        completion.install_reviewed(request)
        return request

    def test_package_retains_full_commit_without_git(self):
        with patch.object(completion.subprocess, 'run', side_effect=AssertionError('must not run Git')):
            content = completion.render(self.source)
        metadata = completion.parse(content)
        self.assertEqual(metadata['commit'], 'a' * 40)
        self.assertEqual(metadata['version'], '1.0.0')
        self.assertEqual(metadata['source'], str(self.source))
        self.assertFalse(metadata['dirty'])
        self.assertEqual(metadata['sha256'], completion.digest(self.body))
        self.assertTrue(content.endswith(self.body))

    def test_checkout_identity_uses_selected_source_and_tracked_changes(self):
        (self.source / '.git').mkdir()
        responses = [str(self.source), 'b' * 40, ' M completions/nosh.bash']
        with patch.dict(os.environ, {'GIT_DIR': '/another/repository/.git', 'GIT_WORK_TREE': '/another/repository'}), \
                patch.object(completion.shutil, 'which', return_value='/usr/bin/git'), \
                patch.object(completion.subprocess, 'run', side_effect=[
                    subprocess.CompletedProcess([], 0, text + '\n', '') for text in responses]) as run:
            record = completion.source_record(self.source)
        self.assertEqual(record['commit'], 'b' * 40)
        self.assertTrue(record['dirty'])
        self.assertTrue(all(call.args[0][:3] == ['git', '-C', str(self.source)] for call in run.call_args_list))
        for call in run.call_args_list:
            self.assertNotIn('GIT_DIR', call.kwargs['env'])
            self.assertNotIn('GIT_WORK_TREE', call.kwargs['env'])
            self.assertEqual(call.kwargs['env']['GIT_OPTIONAL_LOCKS'], '0')

    def test_missing_git_or_metadata_never_fabricates_a_hash(self):
        (self.source / completion.SOURCE_RECORD).unlink()
        with self.assertRaisesRegex(ValueError, 'Git commit metadata is missing'):
            completion.render(self.source)
        (self.source / '.git').mkdir()
        with patch.object(completion.shutil, 'which', return_value=None), \
                patch.object(completion.subprocess, 'run') as run:
            with self.assertRaisesRegex(ValueError, 'Git is missing'):
                completion.render(self.source)
            run.assert_not_called()

    def test_packaged_local_edits_change_checksum_and_mark_dirty(self):
        changed = self.body + b'\n# Local completion change\n'
        (self.source / 'completions/nosh.bash').write_bytes(changed)
        metadata = completion.parse(completion.render(self.source))
        self.assertEqual(metadata['commit'], 'a' * 40)
        self.assertTrue(metadata['dirty'])
        self.assertEqual(metadata['sha256'], completion.digest(changed))

    def test_invalid_package_metadata_is_rejected(self):
        for field, value in [('commit', 'unavailable'), ('dirty', 'false'), ('version', '2.0.0'),
                             ('completionSha256', 'invalid')]:
            with self.subTest(field=field):
                record = dict(self.record, **{field: value})
                (self.source / completion.SOURCE_RECORD).write_text(json.dumps(record))
                with self.assertRaises(ValueError):
                    completion.render(self.source)

    def test_stamp_preserves_version_commit_and_completion_checksum(self):
        self.assertEqual(completion.cli(['stamp', '--source-root', str(self.source)]), 0)
        self.assertEqual(json.loads(self.output.getvalue()), self.record)

    def test_interactive_accept_decline_and_eof(self):
        for answer in ('y', 'yes', 'n', '', EOFError()):
            with self.subTest(answer=answer), patch('builtins.input', side_effect=[answer]) as prompt:
                request = completion.choose(self.source, interactive=True)
                self.assertEqual(request is not None, answer in ('y', 'yes'))
                self.assertIn(str(completion.destination()), prompt.call_args.args[0])
        self.assertFalse(completion.destination().exists())

    def test_unattended_skip_does_not_probe_or_prompt(self):
        with patch('builtins.input', side_effect=AssertionError('unexpected prompt')), \
                patch.object(completion, 'render', side_effect=AssertionError('unexpected read')):
            self.assertIsNone(completion.choose(self.source, interactive=False))
            self.assertIsNone(completion.choose(self.source, enabled=False, interactive=True))

    def test_dry_run_previews_tag_and_never_invokes_sudo(self):
        with patch('builtins.input', side_effect=AssertionError('unexpected prompt')), \
                patch.object(completion.subprocess, 'run') as run:
            self.assertIsNone(completion.choose(self.source, interactive=True, dry_run=True))
            request = completion.choose(self.source, enabled=True, dry_run=True)
            completion.apply(request, self.source, dry_run=True)
            run.assert_not_called()
        self.assertIn('a' * 40, self.output.getvalue())
        self.assertIn('Would install', self.output.getvalue())
        self.assertFalse(completion.destination().exists())

    def test_missing_framework_is_optional_unless_explicitly_requested(self):
        with patch.object(completion, 'framework_available', return_value=False):
            self.assertIsNone(completion.choose(self.source, interactive=True))
            with self.assertRaisesRegex(ValueError, 'bash-completion is missing'):
                self.change()
        self.assertFalse(completion.destination().exists())

    def test_root_owned_copy_is_sourceable_and_reinstall_is_noop(self):
        self.install()
        path = completion.destination()
        info = path.stat()
        self.assertEqual((info.st_uid, info.st_gid, info.st_mode & 0o777), (*self.owner, 0o644))
        self.assertFalse(path.is_symlink())
        result = subprocess.run(['bash', '-c', 'source "$1"; complete -p nosh nosh.sh', 'test', str(path)],
                                capture_output=True, text=True, check=True)
        self.assertIn('complete -F _nosh_completion nosh', result.stdout)
        with patch('builtins.input', side_effect=AssertionError('identical file must not prompt')):
            self.assertIsNone(completion.choose(self.source, interactive=True))
        self.assertEqual(path.stat().st_ino, info.st_ino)

    def test_upgrade_shows_both_hashes_and_decline_preserves_old_copy(self):
        old = self.install()['after'].encode()
        self.record['commit'] = 'b' * 40
        self.write_record()
        with patch('builtins.input', return_value='n'):
            self.assertIsNone(completion.choose(self.source, interactive=True))
        self.assertEqual(completion.destination().read_bytes(), old)
        self.assertIn('a' * 40, self.output.getvalue())
        self.assertIn('b' * 40, self.output.getvalue())
        completion.install_reviewed(self.change())
        self.assertEqual(completion.parse(completion.destination().read_bytes())['commit'], 'b' * 40)

    def test_foreign_modified_linked_and_unsafe_files_are_preserved(self):
        path = completion.destination()
        path.parent.mkdir()
        cases = ('foreign', 'modified', 'symlink', 'hardlink', 'writable')
        for case in cases:
            with self.subTest(case=case):
                good = completion.render(self.source)
                if case == 'symlink':
                    path.symlink_to(self.source / 'completions/nosh.bash')
                else:
                    path.write_bytes(b'# custom completion\n' if case == 'foreign' else
                                     good + b'# edited\n' if case == 'modified' else good)
                    path.chmod(0o666 if case == 'writable' else 0o644)
                    if case == 'hardlink':
                        os.link(path, self.root / 'linked')
                before = path.read_bytes()
                with self.assertRaises(ValueError):
                    self.change()
                self.assertEqual(path.read_bytes(), before)
                completion.remove(self.source)
                self.assertTrue(path.exists())
                path.unlink()

    def test_redirected_or_writable_directory_is_rejected(self):
        outside = self.root / 'outside'
        outside.mkdir()
        completion.destination().parent.symlink_to(outside)
        with self.assertRaisesRegex(ValueError, 'symlinks'):
            self.change()
        completion.destination().parent.unlink()
        completion.destination().parent.mkdir(mode=0o777)
        completion.destination().parent.chmod(0o777)
        with self.assertRaisesRegex(ValueError, 'not writable'):
            self.change()

    def test_package_owned_destination_and_broken_database_are_preserved(self):
        # Test the real ownership query with an inert local package database.
        for status in (0, 2):
            with self.subTest(status=status), \
                    patch.object(completion.shutil, 'which', return_value='/usr/bin/dpkg-query'), \
                    patch.object(completion.subprocess, 'run', return_value=subprocess.CompletedProcess([], status, '', '')):
                with self.assertRaises(ValueError):
                    PACKAGE_OWNER()

    def test_failure_before_atomic_replace_retains_old_file(self):
        old = self.install()['after'].encode()
        self.record['commit'] = 'b' * 40
        self.write_record()
        with patch.object(completion.os, 'replace', side_effect=OSError('write failed')):
            with self.assertRaisesRegex(OSError, 'write failed'):
                completion.install_reviewed(self.change())
        self.assertEqual(completion.destination().read_bytes(), old)
        self.assertEqual(list(completion.destination().parent.iterdir()), [completion.destination()])

    def test_concurrent_upgrade_invalidates_review(self):
        request = self.change()
        self.record['commit'] = 'b' * 40
        self.write_record()
        self.install()
        with self.assertRaisesRegex(ValueError, 'changed since review'):
            completion.install_reviewed(request)
        self.assertEqual(completion.parse(completion.destination().read_bytes())['commit'], 'b' * 40)

    def test_shell_syntax_failure_does_not_replace_existing_completion(self):
        old = self.install()['after'].encode()
        (self.source / 'completions/nosh.bash').write_text('if then\n')
        with self.assertRaises(subprocess.CalledProcessError):
            completion.install_reviewed(self.change())
        self.assertEqual(completion.destination().read_bytes(), old)

    def test_removal_requires_matching_source_and_unchanged_contents(self):
        self.install()
        current = completion.destination().read_bytes()
        request = dict(before=completion.digest(current), source=str(self.source))
        with self.assertRaisesRegex(ValueError, 'another installation'):
            completion.remove_reviewed(dict(request, source='/another/source'))
        with patch.object(completion.subprocess, 'run') as run:
            completion.remove('/another/source')
            completion.remove(self.source, dry_run=True)
            run.assert_not_called()
        completion.remove_reviewed(request)
        self.assertFalse(completion.destination().exists())

    def test_apply_sends_reviewed_bytes_to_fixed_helper(self):
        request = self.change()
        with patch.object(completion.subprocess, 'run') as run:
            completion.apply(request, self.source)
        self.assertEqual(json.loads(run.call_args.kwargs['input']), request)
        self.assertEqual(run.call_args.args[0][-2:], [str(self.source / 'scripts/nosh-bash-completion.py'), '_install'])


PACKAGE_OWNER = completion._package_owner


class UninstallIntegrationTests(unittest.TestCase):
    def test_full_user_only_dry_run_and_prepared_reinstall(self):
        for args, expected in [(['--user-only', '--yes'], None),
                               (['--guard', '--yes'], False),
                               (['--guard', '--dry-run'], True),
                               (['--guard', '--yes', '--preserve-source-bindings'], None)]:
            with self.subTest(args=args), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                scripts = root / 'source/scripts'
                scripts.mkdir(parents=True)
                home = root / 'home'
                home.mkdir()
                path = root / 'completion'
                path.write_text('fixture')
                log = root / 'calls'
                source = (ROOT / 'scripts/uninstall-nosh.sh').read_text().replace('/etc/bash_completion.d/nosh', str(path))
                (scripts / 'uninstall-nosh.sh').write_text(source)
                (scripts / 'nosh-bash-completion.py').write_text(
                    'import json, pathlib, sys\n' + f'pathlib.Path({str(log)!r}).write_text(json.dumps(sys.argv[1:]))\n')
                commands = root / 'bin'
                commands.mkdir()
                for name, text in [('sudo', '#!/bin/sh\nexit 0\n'),
                                   ('dpkg-query', '#!/bin/sh\necho "install ok installed"\n')]:
                    (commands / name).write_text(text)
                    (commands / name).chmod(0o755)
                env = {key: value for key, value in os.environ.items() if not key.startswith(('SUDO_', 'XDG_'))}
                env.update(HOME=str(home), PATH=str(commands) + ':' + os.environ['PATH'])
                result = subprocess.run(['bash', str(scripts / 'uninstall-nosh.sh'), *args],
                                        env=env, input='', capture_output=True, text=True, timeout=10)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                if expected is None:
                    self.assertFalse(log.exists())
                else:
                    arguments = json.loads(log.read_text())
                    self.assertEqual('--dry-run' in arguments, expected)
                    self.assertEqual(arguments[:3], ['remove', '--source-root', str(scripts.parent)])


if __name__ == '__main__':
    unittest.main()
