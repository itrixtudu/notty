"""Stream explicitly noninteractive setup commands without taking over the terminal.

This runner does not decide whether a command is safe to run without a terminal.
Callers opt known batch operations into it; interactive work keeps the ordinary
terminal execution path.
"""

from __future__ import annotations

import asyncio
import codecs
import inspect
import os
import signal


def checked_commands(commands):
    """Validate the entire sequence before starting its first process."""
    if not isinstance(commands, (list, tuple)):
        raise ValueError('batch commands must be an argument-vector sequence')
    result = []
    for argv in commands:
        if (not isinstance(argv, (list, tuple)) or not argv
                or not isinstance(argv[0], str) or not argv[0]
                or any(not isinstance(value, str) or '\0' in value for value in argv)):
            raise ValueError('batch command must be a valid argument vector')
        result.append(tuple(argv))
    return tuple(result)


class BatchRunner:
    """One batch, streamed through callbacks on the caller's asyncio loop.

    ``on_output(text)`` receives bounded, incrementally decoded UTF-8 chunks,
    including output without a trailing newline. ``on_command(argv)`` is called
    before each child starts. Both callbacks may be synchronous or asynchronous.

    ``stop()`` requests cancellation and waits for process-group termination;
    awaiting ``run()`` additionally drains output and returns exit status 130.
    Calling ``stop()`` before ``run()`` prevents any command from starting. A
    runner is single-use, so a later independent operation needs a new instance.
    """

    def __init__(self, on_output, *, on_command=None, grace_seconds=2.0):
        if grace_seconds < 0:
            raise ValueError('grace_seconds must be nonnegative')
        self.on_output = on_output
        self.on_command = on_command
        self.grace_seconds = grace_seconds
        self._used = False
        self._stopped = False
        self._spawn = None
        self._process = None
        self._shutdown = None

    async def _notify(self, callback, value):
        if callback is not None:
            result = callback(value)
            if inspect.isawaitable(result):
                await result

    @staticmethod
    def _group_exists(pid):
        try:
            os.killpg(pid, 0)
        except ProcessLookupError:
            return False
        return True

    async def _terminate_group(self, pid):
        # Check the whole group even after its leader exits: a grandchild may
        # still hold stdout open or ignore the initial interrupt.
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGKILL):
            try:
                os.killpg(pid, sig)
            except ProcessLookupError:
                return
            if sig == signal.SIGKILL:
                return
            deadline = loop.time() + self.grace_seconds
            while self._group_exists(pid):
                remaining = deadline - loop.time()
                if remaining <= 0:
                    break
                await asyncio.sleep(min(0.05, remaining))
            else:
                return

    async def _stop_child(self):
        # A cancelled create_subprocess_exec await must not leave its child
        # detached from our cleanup. The spawn itself is shielded in run().
        if self._process is None and self._spawn is not None:
            self._process = await asyncio.shield(self._spawn)
        if self._process is not None:
            if self._shutdown is None:
                self._shutdown = asyncio.create_task(self._terminate_group(self._process.pid))
            await asyncio.shield(self._shutdown)

    async def stop(self):
        self._stopped = True
        await self._stop_child()

    async def _read_output(self, stream, *, discard=False):
        decoder = codecs.getincrementaldecoder('utf-8')(errors='replace')
        while chunk := await stream.read(4096):
            if not discard:
                text = decoder.decode(chunk)
                if text:
                    await self._notify(self.on_output, text)
        if not discard:
            final = decoder.decode(b'', final=True)
            if final:
                await self._notify(self.on_output, final)

    async def run(self, commands, workspace):
        commands = checked_commands(commands)
        if self._used:
            raise RuntimeError('a batch runner can only be used once')
        self._used = True
        for argv in commands:
            if self._stopped:
                return 130
            try:
                await self._notify(self.on_command, argv)
                if self._stopped:
                    return 130
                self._spawn = asyncio.create_task(asyncio.create_subprocess_exec(
                    *argv, cwd=workspace, stdin=asyncio.subprocess.DEVNULL,
                    stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT,
                    start_new_session=True, limit=32768,
                ))
                self._process = await asyncio.shield(self._spawn)
                if self._stopped:
                    await self._stop_child()
                await self._read_output(self._process.stdout)
                code = await self._process.wait()
                if self._stopped:
                    await self._stop_child()
                    return 130
                if code:
                    return code if code > 0 else 128 - code
            except BaseException:
                # This also covers task cancellation and callback failures.
                # Drain without callbacks after terminating to let asyncio's
                # pipe transports close, then reap the direct child.
                async def cleanup():
                    try:
                        await self._stop_child()
                    finally:
                        if self._process is not None:
                            await self._read_output(self._process.stdout, discard=True)
                            await self._process.wait()
                cleanup_task = asyncio.create_task(cleanup())
                while not cleanup_task.done():
                    try:
                        await asyncio.shield(cleanup_task)
                    except asyncio.CancelledError:
                        # Repeated quit/cancel gestures cannot detach cleanup
                        # while it still owns the child or its pipe transports.
                        continue
                cleanup_task.result()
                raise
            finally:
                self._spawn = None
                self._process = None
                self._shutdown = None
        return 130 if self._stopped else 0
