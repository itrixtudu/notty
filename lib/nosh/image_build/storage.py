"""Private, bounded host records. Workspace artifacts never authorize import."""
import hashlib
from contextlib import contextmanager
import fcntl
import json
import os
from pathlib import Path
import stat
import tempfile
import time

from .contract import BuildError


@contextmanager
def run_lock(directory, timeout=180):
    path = Path(directory) / 'run.lock'
    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or info.st_nlink != 1 or info.st_mode & 0o077):
            raise BuildError(f'unsafe build lifecycle lock: {path}')
        deadline = time.monotonic() + timeout
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise BuildError(f'build did not stop: {directory}') from None
                time.sleep(0.2)
        yield
    finally:
        os.close(fd)


def private_directory(path):
    path = Path(os.path.abspath(path))
    if path.resolve() != path:
        raise BuildError(f'image-build state cannot traverse symlinks: {path}')
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = path.stat()
    if info.st_uid != os.getuid() or info.st_mode & 0o077 or not stat.S_ISDIR(info.st_mode):
        raise BuildError(f'image-build directory must be private and caller-owned: {path}')
    return path


def state_root():
    base = Path(os.environ.get('XDG_STATE_HOME', str(Path.home() / '.local/state')))
    if not base.is_absolute():
        raise BuildError('XDG_STATE_HOME must be absolute')
    return base / 'nosh/image-build'


def hash_file(path):
    digest = hashlib.sha256()
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise BuildError('expected a regular artifact file')
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(chunk)
    return digest.hexdigest()


def digest_json(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def write_json(path, value):
    path = Path(path)
    private_directory(path.parent)
    if path.is_symlink():
        raise BuildError('refusing symlink record')
    payload = (json.dumps(value, sort_keys=True, indent=2) + '\n').encode()
    if len(payload) > 4 * 1024 ** 2:
        raise BuildError('image-build metadata exceeds size limit')
    fd, temporary = tempfile.mkstemp(prefix='.record-', dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as output:
            output.write(payload)
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, path)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        Path(temporary).unlink(missing_ok=True)


def read_json(path, maximum=4 * 1024 ** 2):
    path = Path(path)
    if path.resolve() != path.absolute():
        raise BuildError('refusing noncanonical record path')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or info.st_mode & 0o077 or info.st_nlink != 1 or info.st_size > maximum):
            raise BuildError('image-build record must be private, bounded, and caller-owned')
        value = stream.read(maximum + 1)
        if len(value) > maximum:
            raise BuildError('image-build record exceeds size limit')
        return json.loads(value)
