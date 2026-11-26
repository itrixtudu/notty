#!/usr/bin/env python3
"""Exercise crash cleanup against a real pseudo-terminal."""
import os
import json
from pathlib import Path
import pty
import select
import subprocess
import sys
import termios
import unittest

ROOT = Path(__file__).resolve().parents[1]
WRAPPER = ROOT / 'scripts/nosh-terminal-session.py'
sys.path.insert(0, str(ROOT / 'lib'))
from nosh.terminal import terminal_environment


class TerminalSessionTest(unittest.TestCase):
    def test_terminal_environment_preserves_saved_empty_and_unset_values(self):
        for term in ('xterm-kitty', 'xterm-256color', 'screen-256color', 'xterm-ghostty', '', None):
            with self.subTest(term=term):
                environment = {} if term is None else {'TERM': term}
                expected = 'xterm-256color' if term == 'xterm-kitty' else term
                self.assertEqual(terminal_environment(environment, bootstrap=True),
                                 {'TERM': expected, 'NOSH_CALLER_TERM': term})
                self.assertEqual(terminal_environment(environment),
                                 {'TERM': term, 'NOSH_CALLER_TERM': term})
        self.assertEqual(terminal_environment({'TERM': 'xterm-256color', 'NOSH_CALLER_TERM': 'xterm-kitty'}),
                         {'TERM': 'xterm-kitty', 'NOSH_CALLER_TERM': 'xterm-kitty'})

    def test_wrapper_saves_caller_before_bootstrap_and_preserves_other_terms(self):
        for term in ('xterm-kitty', 'xterm-256color', 'screen-256color', 'xterm-ghostty', '', None):
            with self.subTest(term=term):
                master, slave = pty.openpty()
                try:
                    environment = dict(os.environ)
                    environment.pop('NOSH_CALLER_TERM', None)
                    environment.pop('TERM', None)
                    if term is not None:
                        environment['TERM'] = term
                    code = ('import json,os; print(json.dumps('
                            '[os.environ.get("TERM"), os.environ.get("NOSH_CALLER_TERM")]))')
                    child = subprocess.Popen([sys.executable, '-I', '-S', str(WRAPPER),
                                              sys.executable, '-c', code],
                                             stdin=slave, stdout=slave, stderr=slave, env=environment)
                    self.assertEqual(child.wait(timeout=10), 0)
                    output = b''
                    while select.select([master], [], [], 0.1)[0]:
                        output += os.read(master, 65536)
                    expected = 'xterm-256color' if term == 'xterm-kitty' else term
                    self.assertEqual(json.loads(output.splitlines()[0]), [expected, term])
                finally:
                    os.close(slave)
                    os.close(master)

    def test_plain_launcher_installs_cleanup_before_early_failure(self):
        master, slave = pty.openpty()
        try:
            original = termios.tcgetattr(slave)
            child = subprocess.Popen(['bash', str(ROOT / 'scripts/nosh.sh'), '--docker', '--qemu'],
                                     stdin=slave, stdout=slave, stderr=slave,
                                     env={**os.environ, 'NOSH_HOME': str(ROOT)})
            self.assertEqual(child.wait(timeout=10), 2)
            output = b''
            while select.select([master], [], [], 0.1)[0]:
                output += os.read(master, 65536)
            self.assertIn(b'conflicting backend selectors', output)
            self.assertEqual(output.count(b'\x1b[?1003l'), 1)
            self.assertEqual(termios.tcgetattr(slave), original)
        finally:
            os.close(slave)
            os.close(master)

    def test_exit_and_crash_disable_mouse_and_restore_shell_settings(self):
        for ending, expected in [('sys.exit(0)', 0), ('sys.exit(17)', 17),
                                 ('os.kill(os.getpid(), signal.SIGTERM)', 143)]:
            with self.subTest(ending=ending):
                master, slave = pty.openpty()
                try:
                    original = termios.tcgetattr(slave)
                    code = ('import os, sys, tty, signal; tty.setraw(0); '
                            'os.write(1, b"\\x1b[?1003h\\x1b[?1006h\\x1b[?2004h"); '
                            + ending)
                    child = subprocess.Popen([sys.executable, '-I', '-S', str(WRAPPER),
                                              sys.executable, '-c', code],
                                             stdin=slave, stdout=slave, stderr=slave)
                    self.assertEqual(child.wait(timeout=10), expected)
                    self.assertEqual(termios.tcgetattr(slave), original)
                    output = b''
                    while select.select([master], [], [], 0.1)[0]:
                        output += os.read(master, 65536)
                    for mode in (1000, 1002, 1003, 1006, 1004, 2004):
                        self.assertIn(f'\x1b[?{mode}l'.encode(), output)
                    self.assertGreater(output.index(b'\x1b[?1003l'),
                                       output.index(b'\x1b[?1003h'))
                finally:
                    os.close(slave)
                    os.close(master)

    def test_redirected_output_has_no_terminal_escape_sequences(self):
        result = subprocess.run([sys.executable, '-I', '-S', str(WRAPPER),
                                 sys.executable, '-c', 'print("plain output"); exit(17)'],
                                capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 17)
        self.assertEqual(result.stdout, b'plain output\n')
        self.assertEqual(result.stderr, b'')


if __name__ == '__main__':
    unittest.main()
