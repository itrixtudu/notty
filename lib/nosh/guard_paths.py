"""Resolve the installed Guard command at a host privilege boundary."""

import os
from pathlib import Path
import stat


def checked_guard(prefix):
    guard = (Path(prefix) / 'bin/nosh-guard').resolve(strict=True)
    for node in (guard, *guard.parents):
        info = node.stat()
        if info.st_uid != 0 or info.st_mode & 0o022:
            raise ValueError('Install the root-owned Guard host bundle before privileged checks')
    if not guard.is_file() or guard.stat().st_nlink != 1 or not os.access(guard, os.X_OK):
        raise ValueError('Invalid installed Guard helper')
    return str(guard)


def installed_guard():
    receipt = Path('/etc/nosh-guard-install-layout.conf')
    try:
        info = receipt.lstat()
    except FileNotFoundError:
        prefix = '/opt/notty'
    else:
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != 0
                or stat.S_IMODE(info.st_mode) != 0o644 or info.st_size > 8192):
            raise ValueError('Unsafe Guard installation receipt')
        prefixes = [value.split('=', 1)[1] for value in receipt.read_text().splitlines()
                    if value.startswith('NOSH_GUARD_PREFIX=')]
        if len(prefixes) != 1 or not Path(prefixes[0]).is_absolute():
            raise ValueError('Invalid Guard installation prefix')
        prefix = prefixes[0]
    try:
        cli = checked_guard(prefix)
    except FileNotFoundError as error:
        raise ValueError('Provide the installed Guard host bundle to start runtime HTTP inspection') from error
    return [cli] if os.geteuid() == 0 else ['sudo', '-n', '--', cli]
