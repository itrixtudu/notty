#!/usr/bin/env python3
"""Stop an exact caller-owned profiling process through a Linux pidfd."""
import hashlib
import json
import os
from pathlib import Path
import select
import signal
import sys


def stop(record):
    pid = record.get('pid')
    if type(pid) is not int or pid < 2 or pid == os.getpid() or record.get('uid') != os.getuid():
        raise ValueError('invalid profiling process ownership')
    if not hasattr(os, 'pidfd_open') or not hasattr(signal, 'pidfd_send_signal'):
        raise ValueError('host Python and kernel must support pidfd process cancellation')
    try:
        fd = os.pidfd_open(pid)
    except ProcessLookupError:
        return
    try:
        proc = Path('/proc') / str(pid)
        try:
            stat = (proc / 'stat').read_text()
            start = stat[stat.rindex(')') + 2:].split()[19]
            digest = hashlib.sha256((proc / 'cmdline').read_bytes()).hexdigest()
            if proc.stat().st_uid != os.getuid() or str(record.get('startTime')) != start or record.get('cmdlineDigest') != digest:
                raise ValueError('profiling process identity changed; refusing cancellation')
        except FileNotFoundError:
            return
        signal.pidfd_send_signal(fd, signal.SIGTERM)
        poll = select.poll()
        poll.register(fd, select.POLLIN)
        if not poll.poll(40000):
            raise ValueError('profiling process has not stopped; its capture remains running')
    finally:
        os.close(fd)


if __name__ == '__main__':
    try:
        data = sys.stdin.buffer.read(16385)
        if len(data) > 16384:
            raise ValueError('process receipt is too large')
        stop(json.loads(data))
    except (ValueError, OSError) as error:
        print(str(error), file=sys.stderr)
        raise SystemExit(1)
