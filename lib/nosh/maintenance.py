"""User-side workspace startup reservations for an explicit refresh operation."""
from contextlib import contextmanager, ExitStack
import fcntl
import hashlib
import json
import os
from pathlib import Path
import stat
import uuid

from nosh.diagnostics import LaunchDiagnostic


def paths(workspace):
    key = 'installation' if workspace is None else hashlib.sha256(str(Path(workspace).resolve()).encode()).hexdigest()
    root = Path(os.environ.get('XDG_STATE_HOME', str(Path.home() / '.local/state'))) / 'nosh/refresh/maintenance'
    if not root.is_absolute() or root.resolve() != root:
        raise ValueError('refresh state must be an absolute path without symlinks')
    return root, root / (key + '.lock'), root / (key + '.json')


def assert_available(workspace):
    for scope in (None, workspace):
        _, _, marker = paths(scope)
        if marker.exists() or marker.is_symlink():
            raise LaunchDiagnostic('workspace refresh is pending', found=[f'Workspace: {Path(workspace).resolve()}',
                f'Recovery record: {marker}'], why='A refresh reserved this workspace or installation; starting another workload would race with cleanup.',
                next_steps=['Resume the recorded refresh using the recovery command saved in this private record.'],
                expected='Complete the pending refresh before starting another workload.')


def _open(workspace):
    root, lock, marker = paths(workspace)
    # pathlib parents=True applies mode only to the leaf. Private intermediate
    # directories must not inherit a group-writable caller umask.
    for directory in reversed((root, *root.parents)):
        try:
            directory.mkdir(mode=0o700)
        except FileExistsError:
            pass
    info = root.stat()
    if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
        raise ValueError('refresh maintenance directory must be owned and mode 0700')
    fd = os.open(lock, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1 or info.st_mode & 0o077:
        os.close(fd)
        raise ValueError('unsafe workspace maintenance lock')
    return fd, marker


@contextmanager
def _hold(workspace, exclusive=False):
    fd, _ = _open(workspace)
    try:
        try:
            fcntl.flock(fd, (fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH) | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ValueError('workspace startup is still in progress or a foreground workload is active; finish it before refresh'
                             if exclusive else 'workspace refresh is in progress; wait for it to finish') from None
        yield
    finally:
        os.close(fd)


@contextmanager
def launch_reservation(workspace):
    with _hold(None), _hold(workspace):
        assert_available(workspace)
        yield


def _read(marker):
    descriptor = os.open(marker, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor) as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or info.st_mode & 0o077 or info.st_nlink != 1 or info.st_size > 65536):
            raise ValueError('unsafe refresh reservation record')
        return json.load(stream)


def _record(marker, document):
    temporary = marker.with_name('.' + uuid.uuid4().hex + '.tmp')
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(descriptor, 'w') as stream:
            json.dump(document, stream)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, marker)
        _sync_directory(marker.parent)
    finally:
        temporary.unlink(missing_ok=True)


def _sync_directory(path):
    descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


@contextmanager
def reserve(workspace, run_id, recovery, *, all_workspaces=False):
    with ExitStack() as stack:
        stack.enter_context(_hold(None, exclusive=all_workspaces))
        stack.enter_context(_hold(workspace, exclusive=True))
        for scope in (None, workspace):
            marker = paths(scope)[2]
            if marker.exists() or marker.is_symlink():
                record = _read(marker)
                if record.get('runId') != run_id or record.get('workspace') != str(Path(workspace).resolve()):
                    raise ValueError(f'another refresh is pending; resume {record.get("runId")}')
            elif scope is not None or all_workspaces:
                _record(marker, {'runId': run_id, 'workspace': str(Path(workspace).resolve()), 'recovery': recovery})
        yield


def complete(workspace, run_id):
    for scope in (workspace, None):
        marker = paths(scope)[2]
        if scope is None and not marker.exists():
            continue
        record = _read(marker)
        if record.get('runId') != run_id:
            raise ValueError('refresh reservation changed')
        marker.unlink()
        _sync_directory(marker.parent)
