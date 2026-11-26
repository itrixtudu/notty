#!/usr/bin/env python3
"""Opt-in integration test; only mutates its own disposable filesystem fixtures."""
import array
import fcntl
import json
import os
from pathlib import Path
import queue
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time

GETFLAGS = 0x80006601 | (struct.calcsize('l') << 16)
SETFLAGS = 0x40006602 | (struct.calcsize('l') << 16)
APPEND = 0x20
PERIODIC = os.environ.get('NOSH_SESSIONS_PERIODIC_TEST') == '1'
SCAN_TIMEOUT = 75 if PERIODIC else 5


def flags(path, clear=False):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        value = array.array('i', [0])
        fcntl.ioctl(fd, GETFLAGS, value)
        if clear and value[0] & APPEND:
            value[0] &= ~APPEND
            fcntl.ioctl(fd, SETFLAGS, value)
        return value[0]
    finally:
        os.close(fd)


def eventually(predicate, timeout=SCAN_TIMEOUT):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.025)
    raise AssertionError('condition did not become true before deadline')


class Monitor:
    def __init__(self, helper, root):
        self.process = subprocess.Popen([str(helper), '--periodic-root' if PERIODIC else '--root', str(root)],
                                        stdout=subprocess.PIPE, text=True)
        self.reports = queue.Queue()
        self.reader = threading.Thread(target=self.read, daemon=True)
        self.reader.start()

    def read(self):
        for line in self.process.stdout:
            self.reports.put(json.loads(line))

    def report(self, predicate, timeout=SCAN_TIMEOUT):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.process.poll() is not None:
                raise AssertionError(f'helper exited: {self.process.returncode}')
            try:
                report = self.reports.get(timeout=max(0.001, min(0.2, deadline - time.monotonic())))
            except queue.Empty:
                continue
            if predicate(report):
                return report
        raise AssertionError('expected helper status was not reported')

    def stop(self):
        if self.process.poll() is None:
            self.process.terminate()
        try:
            self.process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait()
            raise AssertionError('helper did not stop on SIGTERM')
        self.reader.join(timeout=2)
        self.process.stdout.close()


def unprivileged(operation, path):
    source = '''
import os, sys
operation, path = sys.argv[1:]
if operation == 'append':
    fd = os.open(path, os.O_WRONLY | os.O_APPEND)
    os.write(fd, b'appended\\n')
    os.close(fd)
elif operation == 'overwrite':
    with open(path, 'r+b') as stream: stream.write(b'X')
elif operation == 'truncate': os.truncate(path, 0)
elif operation == 'unlink': os.unlink(path)
elif operation == 'rename': os.rename(path, path + '.moved')
elif operation == 'replace':
    with open(path + '.replacement', 'w') as stream: stream.write('replacement')
    os.replace(path + '.replacement', path)
'''
    def drop():
        os.setgroups([])
        os.setgid(65534)
        os.setuid(65534)
    return subprocess.run([sys.executable, '-c', source, operation, str(path)],
                          preexec_fn=drop, capture_output=True).returncode


def main():
    if (os.environ.get('NOSH_SESSIONS_KERNEL_TEST') != '1' or
            not Path('/.dockerenv').exists() or os.geteuid() != 0 or len(sys.argv) != 3):
        raise SystemExit('requires opt-in privileged Docker test container; arguments: HELPER SCRATCH')
    helper = Path(sys.argv[1]).resolve()
    if not helper.is_file():
        raise SystemExit('required monitor binary is missing; provide/build it in the supplied container')
    base = Path(tempfile.mkdtemp(prefix='nosh-sessions-test-', dir=sys.argv[2]))
    monitors = []
    try:
        root = base / '.codex' / 'sessions'
        root.mkdir(parents=True)
        for directory in [base, root.parent, root]:
            directory.chmod(0o755)
            os.chown(directory, 65534, 65534)
        existing = root / 'existing.jsonl'
        existing.write_text('original\n')
        os.chown(existing, 65534, 65534)
        outside = base / 'outside.jsonl'
        outside.write_text('outside\n')
        (root / 'symlink').symlink_to(outside)
        (root / 'directory-link').symlink_to(base, target_is_directory=True)
        os.mkfifo(root / 'fifo')
        monitor = Monitor(helper, root)
        monitors.append(monitor)
        initial = monitor.report(lambda value: value['ok'])
        assert initial['mode'] == ('periodic' if PERIODIC else 'bpf')
        assert bool(initial['fallbackReason']) == PERIODIC
        assert flags(existing) & APPEND
        assert not flags(outside) & APPEND
        assert unprivileged('append', existing) == 0
        content = existing.read_bytes()
        for operation in ['overwrite', 'truncate', 'unlink', 'rename', 'replace']:
            assert unprivileged(operation, existing) != 0, operation
            assert existing.read_bytes() == content, operation

        # BPF deadlines require prompt events; periodic mode allows its 60-second scan.
        new = root / 'new.jsonl'
        new.write_text('new\n')
        eventually(lambda: flags(new) & APPEND)
        nested = root / '2026' / '11' / '02'
        nested.mkdir(parents=True)
        nested_file = nested / 'nested.jsonl'
        nested_file.write_text('nested\n')
        eventually(lambda: flags(nested_file) & APPEND)
        incoming = base / 'incoming'
        incoming.mkdir()
        (incoming / 'moved.jsonl').write_text('moved\n')
        incoming.rename(root / 'incoming')
        eventually(lambda: flags(root / 'incoming' / 'moved.jsonl') & APPEND)
        os.link(outside, root / 'hardlink')
        monitor.report(lambda value: value['skippedHardlinks'] == 1 and not value['ok'])
        assert not flags(outside) & APPEND
        (root / 'hardlink').unlink()
        monitor.stop()
        monitors.remove(monitor)

        # Startup reconciliation catches files created while monitoring is down.
        offline = root / 'offline.jsonl'
        offline.write_text('offline\n')
        monitor = Monitor(helper, root)
        monitors.append(monitor)
        monitor.report(lambda value: value['ok'])
        assert flags(offline) & APPEND
        monitor.stop()
        monitors.remove(monitor)

        # Cleanup works without starting BPF and preserves content and outside files.
        before = existing.read_bytes()
        subprocess.run([str(helper), '--clear-root', str(root)], check=True)
        assert not flags(existing) & APPEND
        assert existing.read_bytes() == before
        assert not flags(outside) & APPEND
        assert unprivileged('overwrite', existing) == 0

        missing = base / 'other' / '.codex' / 'sessions'
        monitor = Monitor(helper, missing)
        monitors.append(monitor)
        monitor.report(lambda value: value['rootErrno'] != 0 and not value['ok'])
        missing.mkdir(parents=True)
        (missing / 'later.jsonl').write_text('later\n')
        monitor.report(lambda value: value['ok'], timeout=75 if PERIODIC else 35)
        assert flags(missing / 'later.jsonl') & APPEND
        missing.rename(missing.with_name('old-sessions'))
        missing.mkdir()
        (missing / 'replacement.jsonl').write_text('replacement root\n')
        monitor.report(lambda value: value['ok'] and value['rootReplaced'], timeout=75 if PERIODIC else 35)
        assert flags(missing / 'replacement.jsonl') & APPEND
        print('session monitor kernel integration passed')
    finally:
        try:
            for monitor in monitors:
                monitor.stop()
        finally:
            for directory, _, names in os.walk(base, followlinks=False):
                for name in names:
                    candidate = Path(directory) / name
                    if stat.S_ISREG(candidate.lstat().st_mode):
                        flags(candidate, clear=True)
            shutil.rmtree(base)


if __name__ == '__main__':
    main()
