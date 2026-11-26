#!/usr/bin/env python3
"""Process and streaming checks, executed inside the repository test container."""
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'lib'))
from nosh.image_build import execution
from nosh.image_build.contract import BuildError, DEFAULT_LIMITS


class StreamingTests(unittest.TestCase):
    def sanitized(self, chunks):
        output = []
        sanitizer = execution._LogSanitizer(output.append, 65536)
        for chunk in chunks:
            sanitizer.feed(chunk)
        sanitizer.feed(b'', final=True)
        return b''.join(output).decode()

    def test_split_credentials_and_ansi_are_redacted_at_every_chunk_boundary(self):
        source = (b'normal\nGITHUB_TO\x1b[0mKEN=split-value\n'
                  b'Authorization: Bearer private-value\n'
                  b'"api_key": "quoted secret with spaces"\n'
                  b'password=\n  delayed-secret\n'
                  b'\x1b]52;clipboard;hidden-osc\x1b\\visible\n'
                  b'\x1bPprivate-control-data\x1b\\done\n')
        expected = ('normal\nGITHUB_TOKEN=[redacted]\nAuthorization: [redacted]\n'
                    '"api_key": [redacted]\npassword=[redacted]\n[redacted]\nvisible\ndone\n')
        for split in range(len(source) + 1):
            with self.subTest(split=split):
                self.assertEqual(self.sanitized([source[:split], source[split:]]), expected)
        self.assertEqual(self.sanitized([bytes([byte]) for byte in source]), expected)

    def test_utf8_and_c1_controls_survive_arbitrary_chunking_safely(self):
        source = 'snow ☃\x9b31m red\x9dhidden\x9c visible\n'.encode()
        self.assertEqual(self.sanitized([bytes([byte]) for byte in source]), 'snow ☃ red visible\n')

    def test_unfinished_control_sequences_and_final_secrets_are_not_emitted(self):
        self.assertEqual(self.sanitized([b'visible\x1b]hidden']), 'visible')
        self.assertEqual(self.sanitized([b'TOK', b'EN=secret-no-newline']), 'TOKEN=[redacted]')

    def test_unterminated_line_has_a_fixed_memory_bound(self):
        sanitizer = execution._LogSanitizer(lambda value: None, 1024 ** 2)
        with self.assertRaisesRegex(BuildError, 'unterminated line'):
            sanitizer.feed(b'x' * 65537)
        self.assertLessEqual(len(sanitizer.line), 65537)


class ProcessTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='nosh-image-execution-')
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)

    def runner(self, **limits):
        return execution.Execution(self.root, {'maxSeconds': 10, 'limits': {**DEFAULT_LIMITS, **limits}})

    @staticmethod
    def child(code):
        return [sys.executable, '-c', code]

    @staticmethod
    def running(pid):
        try:
            return Path(f'/proc/{pid}/stat').read_text().rsplit(')', 1)[1].split()[0] != 'Z'
        except FileNotFoundError:
            return False

    def test_real_streams_keep_binary_output_and_redact_stderr(self):
        runner = self.runner()
        output = self.root / 'binary'
        data = bytes(range(256))
        runner.run(self.child('import os; os.write(1, bytes(range(256))); '
                              'os.write(2,b"Authorization: Bearer private-value\\n")'), output_path=output)
        runner.close()
        self.assertEqual(output.read_bytes(), data)
        self.assertEqual((self.root / 'build.log').read_text(), 'Authorization: [redacted]\n')
        self.assertTrue(all(not thread.is_alive() for thread in runner.threads))

    def test_close_raises_a_late_quota_error_after_process_exit(self):
        runner = self.runner(logBytes=1024)
        runner.message('x' * 900)
        child = runner.start(self.child('import os; os.write(1,b"y"*200)'))
        child.wait(timeout=5)
        with self.assertRaisesRegex(BuildError, 'log quota'):
            runner.close()
        self.assertLessEqual((self.root / 'build.log').stat().st_size, 1024)
        self.assertTrue(runner.log.closed)
        self.assertTrue(runner.cleanup_complete)
        self.assertTrue(all(not thread.is_alive() for thread in runner.threads))
        runner.close()

    def test_reported_quota_failure_does_not_break_cleanup(self):
        runner = self.runner(artifactBytes=4)
        with self.assertRaisesRegex(BuildError, 'artifact quota'):
            runner.run(self.child('print("too much")'), output_path=self.root / 'binary')
        runner.close()
        self.assertTrue(runner.log.closed)
        self.assertTrue(runner.cleanup_complete)
        self.assertTrue(all(not thread.is_alive() for thread in runner.threads))

    def test_final_partial_secret_is_sanitized_when_a_process_is_stopped(self):
        runner = self.runner()
        child = runner.start(self.child('import os,time; os.write(1,b"TOKEN=private-value"); time.sleep(60)'))
        time.sleep(0.08)
        runner.close()
        self.assertIsNotNone(child.poll())
        self.assertNotIn('private-value', (self.root / 'build.log').read_text())
        self.assertTrue(all(not thread.is_alive() for thread in runner.threads))

    def test_detached_pipe_holder_is_reported_and_reader_threads_stop(self):
        runner = self.runner()
        holder = subprocess.Popen(self.child('import time; time.sleep(60)'),
                                  stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                  start_new_session=True)
        self.addCleanup(lambda: holder.stdout.close())
        self.addCleanup(lambda: holder.wait(timeout=5))
        self.addCleanup(lambda: holder.kill() if holder.poll() is None else None)
        # An escaped process could retain a pipe after its supervised group exits.
        # The containing cgroup is the outer supervisor's cleanup responsibility.
        runner._start_pump(holder.stdout)
        with self.assertRaisesRegex(BuildError, 'pipe remained open'):
            runner.close()
        self.assertTrue(all(not thread.is_alive() for thread in runner.threads))
        self.assertTrue(runner.log.closed)
        self.assertFalse(runner.cleanup_complete)
        self.assertIsNone(holder.poll(), 'cleanup must not signal an unowned pipe holder')

    def test_timeout_kills_descendants_that_keep_output_open(self):
        runner = self.runner()
        runner.deadline = time.monotonic() + 0.2
        pid_file = self.root / 'descendant'
        code = ('import pathlib,subprocess,sys; '
                'p=subprocess.Popen([sys.executable,"-c","import time; time.sleep(60)"]); '
                f'pathlib.Path({str(pid_file)!r}).write_text(str(p.pid))')
        with self.assertRaises(execution.DeadlineExceeded):
            runner.run(self.child(code))
        runner.close()
        self.assertFalse(self.running(int(pid_file.read_text())))
        self.assertTrue(all(not thread.is_alive() for thread in runner.threads))

    def test_late_cancel_and_deadline_are_reported_by_close(self):
        runner = self.runner()
        (self.root / 'cancel').touch()
        with self.assertRaises(execution.Cancelled):
            runner.close()
        (self.root / 'cancel').unlink()
        runner = self.runner()
        runner.deadline = time.monotonic() - 1
        with self.assertRaises(execution.DeadlineExceeded):
            runner.close()

    def test_process_ownership_and_identity_are_checked_before_signaling(self):
        runner = self.runner()
        child = runner.start(self.child('import time; time.sleep(60)'))
        try:
            with patch.object(execution, '_process_identity', return_value='different'), \
                    patch.object(execution.os, 'killpg') as signal_group, \
                    self.assertRaisesRegex(BuildError, 'reused process identity'):
                runner.stop(child)
            signal_group.assert_not_called()
            with self.assertRaisesRegex(BuildError, 'unowned process'):
                runner.stop(object())
        finally:
            runner.close()

    def test_existing_oversized_or_shared_logs_are_rejected(self):
        log = self.root / 'build.log'
        log.write_bytes(b'x' * 1025)
        log.chmod(0o600)
        with self.assertRaisesRegex(BuildError, 'existing build log'):
            self.runner(logBytes=1024)
        log.chmod(0o644)
        with self.assertRaisesRegex(BuildError, 'unsafe build log'):
            self.runner()

    def test_node_resolver_uses_fixed_path_then_packaged_fallback(self):
        fallback = str(execution.PACKAGED_NODE)
        visited = []

        def trusted(candidate):
            visited.append(str(candidate))
            return fallback if str(candidate) == fallback else None

        with patch.dict(os.environ, {'PATH': '/untrusted'}), \
                patch.object(execution, '_trusted_executable', side_effect=trusted):
            self.assertEqual(execution.node_binary(), fallback)
        self.assertNotIn('/untrusted/node', visited)
        self.assertEqual(visited[-1], fallback)

    def test_node_resolver_rejects_writable_ancestor_and_untrusted_fallback(self):
        node = self.root / 'node'
        node.symlink_to(sys.executable)
        self.assertIsNone(execution._trusted_executable(node), 'temporary-directory symlink must not be trusted')
        with patch.object(execution, '_trusted_executable', return_value=None), \
                self.assertRaisesRegex(BuildError, 'root-owned Node'):
            execution.node_binary()


if __name__ == '__main__':
    unittest.main()
