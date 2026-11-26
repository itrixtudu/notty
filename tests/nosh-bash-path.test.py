"""Exercise installed PATH blocks in real disposable Bash startup files."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'lib'))
from nosh import bash_path


class BashPathTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.home = Path(temporary.name)
        environment = patch.dict(os.environ, {'HOME': str(self.home)})
        environment.start()
        self.addCleanup(environment.stop)
        self.bin = self.home / "bin with spaces ' $(false)"
        self.bin.mkdir()
        self.launcher = self.bin / 'nosh'
        self.launcher.write_text('#!/bin/sh\nprintf ready')
        self.launcher.chmod(0o700)

    def test_interactive_and_login_startup_resolve_launcher_once(self):
        original = '# custom settings\nalias keep=true'  # Preserve even a missing newline.
        (self.home / '.bashrc').write_text(original)
        (self.home / '.bash_profile').write_text('export KEEP_ME=present\n')
        changes = bash_path.plan(self.bin)
        self.assertEqual({Path(item['path']).name for item in changes}, {'.bashrc', '.bash_profile'})
        bash_path.apply(changes)
        self.assertEqual(bash_path.plan(self.bin), [])
        commands = [(['bash', '--noprofile', '--rcfile', str(self.home / '.bashrc'), '-ic', 'nosh'], 'ready'),
                    (['bash', '--noprofile', '--norc', '-c', '. "$HOME/.bash_profile"; . "$HOME/.bash_profile"; nosh; printf " %s" "$KEEP_ME"'], 'ready present')]
        for command, expected in commands:
            result = subprocess.run(command, env={**os.environ, 'PATH': '/usr/bin:/bin'},
                                    capture_output=True, text=True, check=False)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout, expected)
        bash_path.apply(bash_path.plan())
        self.assertEqual((self.home / '.bashrc').read_text(), original)
        self.assertEqual((self.home / '.bash_profile').read_text(), 'export KEEP_ME=present\n')

    def test_first_install_creates_profile_and_bashrc_only_on_apply(self):
        changes = bash_path.plan(self.bin)
        self.assertFalse((self.home / '.profile').exists())
        bash_path.apply(changes)
        self.assertTrue((self.home / '.profile').exists())
        self.assertTrue((self.home / '.bashrc').exists())

    def test_user_edit_after_preflight_is_preserved(self):
        changes = bash_path.plan(self.bin)
        (self.home / '.profile').write_text('user edit\n')
        with self.assertRaisesRegex(ValueError, 'changed since review'):
            bash_path.apply(changes)
        self.assertFalse((self.home / '.bashrc').exists())
        self.assertEqual((self.home / '.profile').read_text(), 'user edit\n')

    def test_duplicate_markers_and_symlinks_are_rejected(self):
        path = self.home / '.bashrc'
        path.write_text(bash_path.BEGIN + bash_path.BEGIN + bash_path.END)
        with self.assertRaisesRegex(ValueError, 'duplicate'):
            bash_path.plan(self.bin)
        path.unlink()
        path.symlink_to(self.launcher)
        with self.assertRaisesRegex(ValueError, 'symlinks'):
            bash_path.plan(self.bin)


if __name__ == '__main__':
    unittest.main()
