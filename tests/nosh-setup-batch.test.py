#!/usr/bin/env python3
"""Noninteractive command streaming and process-group cleanup, using local fixtures."""

import asyncio
import os
from pathlib import Path
import signal
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'lib'))
from nosh.setup.batch import BatchRunner


def python(source):
    return (sys.executable, '-u', '-c', source)


class BatchTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.workspace = Path(self.temporary.name)
        self.output = []

    def runner(self, **kwargs):
        return BatchRunner(self.output.append, grace_seconds=0.05, **kwargs)

    async def wait_file(self, filename):
        async with asyncio.timeout(5):
            while True:
                if filename.exists():
                    value = filename.read_text()
                    if value:
                        return value
                await asyncio.sleep(0.01)

    async def test_output_streams_before_process_exits_without_newline(self):
        ready = asyncio.Event()
        release = self.workspace / 'release'
        def output(text):
            self.output.append(text)
            if 'waiting' in ''.join(self.output):
                ready.set()
        runner = BatchRunner(output, grace_seconds=0.05)
        task = asyncio.create_task(runner.run([python(
            'import pathlib, sys, time\n'
            'sys.stdout.write("waiting"); sys.stdout.flush()\n'
            'while not pathlib.Path("release").exists(): time.sleep(0.01)\n'
            'print(" done")\n'
        )], self.workspace))
        try:
            await asyncio.wait_for(ready.wait(), 5)
            self.assertFalse(task.done())
            release.touch()
            self.assertEqual(await asyncio.wait_for(task, 5), 0)
            self.assertEqual(''.join(self.output), 'waiting done\n')
        finally:
            await runner.stop()
            await task

    async def test_stderr_unicode_fragments_and_large_unterminated_output(self):
        code = await self.runner().run([python(
            'import os, time\n'
            'os.write(1, b"stdout "); os.write(2, b"stderr ")\n'
            'os.write(1, b"\\xe2"); time.sleep(0.05)\n'
            'os.write(1, b"\\x98\\x83")\n'
            'os.write(1, b"x" * 100000)\n'
        )], self.workspace)
        self.assertEqual(code, 0)
        self.assertEqual(''.join(self.output), 'stdout stderr ☃' + 'x' * 100000)
        self.assertTrue(all(len(chunk) <= 4096 for chunk in self.output))

    async def test_stdin_is_eof_and_arguments_are_not_shell_interpreted(self):
        argv = (*python('import json, sys; print(json.dumps([sys.stdin.read(), *sys.argv[1:]]))'),
                '', 'two words', '$(touch unexpected)')
        self.assertEqual(await self.runner().run([argv], self.workspace), 0)
        self.assertEqual(''.join(self.output), '["", "", "two words", "$(touch unexpected)"]\n')
        self.assertFalse((self.workspace / 'unexpected').exists())

    async def test_sequence_stops_on_first_failure(self):
        started = []
        commands = [python('print("first")'), python('print("failed"); raise SystemExit(17)'),
                    python('open("unexpected", "w").close()')]
        code = await self.runner(on_command=started.append).run(commands, self.workspace)
        self.assertEqual(code, 17)
        self.assertEqual(started, commands[:2])
        self.assertEqual(''.join(self.output), 'first\nfailed\n')
        self.assertFalse((self.workspace / 'unexpected').exists())

    async def test_all_vectors_are_validated_before_any_process_starts(self):
        for invalid in ([], [''], ['echo', '\0'], ['echo', 1], 'echo bad'):
            with self.subTest(invalid=invalid):
                with self.assertRaises(ValueError):
                    await self.runner().run([python('open("unexpected", "w").close()'), invalid], self.workspace)
                self.assertFalse((self.workspace / 'unexpected').exists())

    async def test_stop_before_run_prevents_spawn(self):
        runner = self.runner()
        await runner.stop()
        self.assertEqual(await runner.run([python('open("unexpected", "w").close()')], self.workspace), 130)
        self.assertFalse((self.workspace / 'unexpected').exists())

    async def test_stop_during_spawn_cannot_orphan_the_child(self):
        actual_spawn = asyncio.create_subprocess_exec
        spawning = asyncio.Event()
        release = asyncio.Event()
        async def delayed_spawn(*args, **kwargs):
            spawning.set()
            await release.wait()
            return await actual_spawn(*args, **kwargs)
        runner = self.runner()
        with patch('nosh.setup.batch.asyncio.create_subprocess_exec', side_effect=delayed_spawn):
            task = asyncio.create_task(runner.run([python('import time; time.sleep(30)')], self.workspace))
            await spawning.wait()
            stop = asyncio.create_task(runner.stop())
            release.set()
            await asyncio.wait_for(stop, 5)
            self.assertEqual(await asyncio.wait_for(task, 5), 130)

    async def test_cancel_reaps_process_and_stops_descendants(self):
        # The leader waits for its child after SIGINT, so this checks both that
        # the whole group is signalled and that its direct parent reaps it.
        child_source = 'import time; time.sleep(30)'
        source = (
            'import os, pathlib, signal, subprocess, sys, time\n'
            f'child = subprocess.Popen([sys.executable, "-c", {child_source!r}])\n'
            'def stop(sig, frame):\n'
            '    child.wait(); raise SystemExit(0)\n'
            'signal.signal(signal.SIGINT, stop)\n'
            'pathlib.Path("pids").write_text(str(os.getpid()) + " " + str(child.pid))\n'
            'while True: time.sleep(1)\n'
        )
        runner = self.runner()
        task = asyncio.create_task(runner.run([python(source)], self.workspace))
        pids = [int(pid) for pid in (await self.wait_file(self.workspace / 'pids')).split()]
        await asyncio.wait_for(runner.stop(), 5)
        self.assertEqual(await asyncio.wait_for(task, 5), 130)
        for pid in pids:
            with self.assertRaises(ProcessLookupError):
                os.kill(pid, 0)

    async def test_stop_escalates_for_child_ignoring_interrupt_and_termination(self):
        source = (
            'import os, pathlib, signal, time\n'
            'signal.signal(signal.SIGINT, signal.SIG_IGN)\n'
            'signal.signal(signal.SIGTERM, signal.SIG_IGN)\n'
            'pathlib.Path("pid").write_text(str(os.getpid()))\n'
            'while True: time.sleep(1)\n'
        )
        runner = self.runner()
        task = asyncio.create_task(runner.run([python(source)], self.workspace))
        pid = int(await self.wait_file(self.workspace / 'pid'))
        await asyncio.wait_for(runner.stop(), 5)
        self.assertEqual(await asyncio.wait_for(task, 5), 130)
        with self.assertRaises(ProcessLookupError):
            os.kill(pid, 0)

    async def test_cancelling_run_task_cleans_up_before_propagating(self):
        runner = self.runner()
        task = asyncio.create_task(runner.run([python(
            'import os, pathlib, time\n'
            'pathlib.Path("pid").write_text(str(os.getpid()))\n'
            'time.sleep(30)\n'
        )], self.workspace))
        pid = int(await self.wait_file(self.workspace / 'pid'))
        task.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await asyncio.wait_for(task, 5)
        with self.assertRaises(ProcessLookupError):
            os.kill(pid, 0)

    async def test_output_callback_failure_cleans_up_child(self):
        def fail(text):
            raise ValueError('output view unavailable')
        runner = BatchRunner(fail, grace_seconds=0.05)
        with self.assertRaisesRegex(ValueError, 'output view unavailable'):
            await runner.run([python(
                'import os, pathlib, time\n'
                'pathlib.Path("pid").write_text(str(os.getpid()))\n'
                'print("ready", flush=True)\n'
                'time.sleep(30)\n'
            )], self.workspace)
        with self.assertRaises(ProcessLookupError):
            os.kill(int((self.workspace / 'pid').read_text()), 0)

    async def test_signal_exit_status_is_normalized(self):
        self.assertEqual(await self.runner().run([python(
            'import os, signal; os.kill(os.getpid(), signal.SIGTERM)'
        )], self.workspace), 128 + signal.SIGTERM)

    async def test_runner_cannot_be_reused(self):
        runner = self.runner()
        self.assertEqual(await runner.run([], self.workspace), 0)
        with self.assertRaises(RuntimeError):
            await runner.run([], self.workspace)


if __name__ == '__main__':
    unittest.main()
