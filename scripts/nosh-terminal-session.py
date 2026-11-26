#!/usr/bin/env python3
"""Restore the caller's terminal even when a container application crashes."""

import os
from pathlib import Path
import signal
import subprocess
import sys
import termios

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'lib'))
from nosh.terminal import terminal_environment


# Mouse tracking and encodings, focus events, bracketed paste, synchronized
# output, alternate screen, cursor visibility, and text attributes.
RESET_MODES = (b'\x1b[?1000l\x1b[?1002l\x1b[?1003l\x1b[?1005l'
               b'\x1b[?1006l\x1b[?1015l\x1b[?1016l\x1b[?1004l'
               b'\x1b[?2004l\x1b[?2026l\x1b[?1049l\x1b[?25h\x1b[0m')


def main():
    command = sys.argv[1:]
    if not command:
        return 2
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        os.execvp(command[0], command)
    descriptor = sys.stdin.fileno()
    original = termios.tcgetattr(descriptor)
    environment = dict(os.environ, NOSH_TERMINAL_GUARD_PID=str(os.getpid()))
    for key, value in terminal_environment(bootstrap=True).items():
        if value is None:
            environment.pop(key, None)
        else:
            environment[key] = value
    child = None
    handlers = {}
    try:
        child = subprocess.Popen(command, env=environment)
        # Ctrl-C already reaches the child through the foreground process group.
        # Keep the supervisor alive until that child has finished its cleanup.
        handlers[signal.SIGINT] = signal.signal(signal.SIGINT, lambda *_: None)
        def forward(signum, _frame):
            if child.poll() is None:
                child.send_signal(signum)
        for signum in (signal.SIGTERM, signal.SIGHUP):
            handlers[signum] = signal.signal(signum, forward)
        status = child.wait()
        return status if status >= 0 else 128 - status
    finally:
        try:
            # Flush queued mouse reports before returning control to the shell.
            os.write(sys.stdout.fileno(), RESET_MODES)
        finally:
            termios.tcsetattr(descriptor, termios.TCSAFLUSH, original)
            for signum, handler in handlers.items():
                signal.signal(signum, handler)


if __name__ == '__main__':
    sys.exit(main())
