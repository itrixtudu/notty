"""One shared base-image cache, with leases for readers and persistent disks."""
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys

from nosh.setup import host


def directory():
    root = Path(os.environ.get('XDG_CACHE_HOME', Path.home() / '.cache')) / 'nosh/qemu'
    if not root.is_absolute():
        raise ValueError('XDG_CACHE_HOME must be absolute')
    return root


@contextmanager
def lease(root=None, *, exclusive=False, blocking=True, name='.cache.lock'):
    root = Path(root or directory())
    if not root.is_absolute() or root.resolve() != root:
        raise ValueError(f'unsafe image-cache directory: {root}')
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = root.stat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o022:
        raise ValueError(f'image-cache directory must be owned and not writable by others: {root}')
    fd = os.open(root / name, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        host.private_path(root / name)
        operation = fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH
        fcntl.flock(fd, operation | (0 if blocking else fcntl.LOCK_NB))
        yield fd
    finally:
        os.close(fd)


def retain(image, disk):
    """A stopped VM still needs its backing image; record its disk inode."""
    root = Path(image).parent
    users = host.private_dir(root / '.users')
    info = Path(disk).stat()
    key = hashlib.sha256(os.fsencode(str(disk))).hexdigest()
    host.write_json(users / (key + '.json'), {'disk': str(disk), 'dev': info.st_dev,
                    'ino': info.st_ino, 'image': Path(image).name})


def prune(root, *, stack, discard_disks=()):
    """Return unused files for the reset journal while holding an exclusive lease."""
    root = Path(root)
    if not root.exists():
        return []
    try:
        stack.enter_context(lease(root, exclusive=True, blocking=False))
    except BlockingIOError:
        print(f'nosh-reset: retained active image cache: {root}', file=sys.stderr)
        return []
    retained = set()
    candidates = []
    users = root / '.users'
    if users.exists():
        host.private_path(users, True)
        for path in users.iterdir():
            record = host.read_json(path)
            disk = Path(record['disk'])
            if str(disk) not in discard_disks and (disk.exists() or disk.is_symlink()):
                # A replaced disk is ambiguous; retain its base until its new
                # owner explicitly removes it or updates the reference.
                retained.add(record['image'])
            else:
                candidates.append(path)
    for path in root.iterdir():
        if (re.fullmatch(r'[a-f0-9]{64}\.qcow2', path.name)
                or re.fullmatch(r'download-[A-Za-z0-9_-]+\.partial', path.name)):
            info = path.lstat()
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or path.is_symlink():
                raise ValueError(f'unsafe QEMU cache entry: {path}')
            if path.name not in retained:
                candidates.append(path)
    return candidates
