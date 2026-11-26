"""Project-selected QEMU storage and private temporary-directory lifetimes."""
from contextlib import contextmanager
import fcntl
import os
from pathlib import Path
import shutil
import stat
import tempfile


def validate_setting(value, label):
    if not isinstance(value, str) or any(ord(char) < 32 or ord(char) == 127 for char in value):
        raise ValueError(f'{label} must be blank or a normalized absolute directory')
    if value and (not Path(value).is_absolute() or str(Path(value)) != value
                  or '..' in Path(value).parts):
        raise ValueError(f'{label} must be blank or a normalized absolute directory')
    return value


def default_state_directory():
    directory = Path(os.environ.get('XDG_STATE_HOME', str(Path.home() / '.local/state'))) / 'nosh/qemu'
    if not directory.is_absolute():
        raise ValueError('XDG_STATE_HOME must be absolute')
    return directory


def project_settings(workspace):
    from nosh.setup import host
    config, state = host.locations(host.workspace_identity(workspace))
    if not config.exists() and not state.exists():
        return {'qemuRuntimeDir': '', 'qemuStateDir': ''}
    return host.open_profile(workspace)[3]['profile']['host']


def state_directory(workspace, explicit=None):
    if explicit is not None:
        return Path(os.path.abspath(explicit))
    selected = project_settings(workspace).get('qemuStateDir', '')
    validate_setting(selected, 'QEMU persistent directory')
    return Path(selected) if selected else default_state_directory()


def runtime_directory(workspace, explicit=None):
    if explicit is not None:
        return Path(os.path.abspath(explicit))
    selected = project_settings(workspace).get('qemuRuntimeDir', '')
    validate_setting(selected, 'QEMU runtime directory')
    return Path(selected) if selected else Path(tempfile.gettempdir())


@contextmanager
def guard_session_start(workspace, selected, *, explicit=False):
    from nosh.maintenance import launch_reservation
    with launch_reservation(workspace), _guard_session_start(workspace, selected, explicit=explicit):
        yield


@contextmanager
def _guard_session_start(workspace, selected, *, explicit=False):
    """Serialize project-root selection and session registration with settings saves."""
    from nosh.setup import host
    config, state, _, _ = host.open_profile(workspace, create=True)
    with host.profile_lock(config):
        current = host.load_profile(config)['profile']['host']['qemuStateDir']
        expected = Path(current) if current else default_state_directory()
        if not explicit and Path(selected) != expected:
            raise ValueError('QEMU persistent directory changed during startup; retry the start command')
        registry = state / 'qemu-roots.json'
        roots = host.read_json(registry).get('roots', []) if registry.exists() else []
        roots = sorted(set([*roots, str(Path(selected))]))
        host.write_json(registry, {'roots': roots})
        # The caller acquires its session lock and writes session.json before
        # releasing this profile lock. A subsequent save sees that locked session.
        yield


def runtime_parent(selected, default):
    directory = Path(selected or default)
    if not directory.is_absolute() or directory.resolve() != directory:
        raise ValueError('QEMU runtime directory must be absolute and cannot traverse symlinks')
    info = directory.stat()
    private_owner = info.st_uid == os.getuid() and not info.st_mode & 0o022
    shared_temporary = info.st_uid == 0 and bool(info.st_mode & stat.S_ISVTX)
    if (not stat.S_ISDIR(info.st_mode) or not (private_owner or shared_temporary)
            or not os.access(directory, os.W_OK | os.X_OK)):
        raise ValueError('QEMU runtime directory must be writable and caller-owned or a sticky system temporary directory')
    return directory


def new_runtime(parent, prefix, *, sockets=True):
    parent = runtime_parent(parent, tempfile.gettempdir())
    directory = Path(tempfile.mkdtemp(prefix=prefix, dir=parent))
    info = directory.stat()
    record = {'runtime': str(directory), 'device': info.st_dev, 'inode': info.st_ino}
    # Linux AF_UNIX paths include a terminating byte in the 108-byte limit.
    if sockets and len(os.fsencode(directory / 'audit-host.sock')) >= 108:
        cleanup_runtime(record, (prefix,))
        raise ValueError('QEMU runtime directory is too long for UNIX sockets; choose a shorter directory')
    return directory, record


def allocated_bytes(directory):
    """Count regular-file blocks, without following links or mounted scratch."""
    total = 0
    seen = set()
    for parent, directories, names in os.walk(directory, followlinks=False):
        directories[:] = [name for name in directories
                          if not os.path.ismount(Path(parent) / name)]
        for name in names:
            info = (Path(parent) / name).lstat()
            key = (info.st_dev, info.st_ino)
            if stat.S_ISREG(info.st_mode) and key not in seen:
                total += info.st_blocks * 512
                seen.add(key)
    return total


def cleanup_runtime(record, prefixes):
    if (not isinstance(record, dict) or set(record) != {'runtime', 'device', 'inode'}
            or not isinstance(record['runtime'], str)
            or type(record['device']) is not int or type(record['inode']) is not int):
        raise ValueError('unsafe QEMU runtime recovery record')
    directory = Path(record['runtime'])
    if (not directory.is_absolute() or not directory.name.startswith(tuple(prefixes))
            or directory.resolve() != directory):
        raise ValueError('unsafe QEMU runtime recovery path')
    if not directory.exists() and not directory.is_symlink():
        return 0
    info = directory.lstat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077
            or (info.st_dev, info.st_ino) != (record['device'], record['inode'])):
        raise ValueError('QEMU runtime identity changed; refusing cleanup')
    allocated = allocated_bytes(directory)
    shutil.rmtree(directory)
    return allocated


@contextmanager
def guard_state_root_change(workspace, previous, selected):
    """Hold stopped session locks while changing the selected persistent root."""
    old = Path(previous) if previous else default_state_directory()
    new = Path(selected) if selected else default_state_directory()
    descriptors = []
    try:
        if old != new and (old.exists() or old.is_symlink()):
            if old.resolve() != old:
                raise ValueError('QEMU persistent directory cannot traverse symlinks')
            from nosh.setup import host
            for entry in old.iterdir():
                config = entry / 'session.json'
                if not config.exists() and not config.is_symlink():
                    continue
                saved = host.read_json(config)
                if saved.get('workspace') != str(Path(workspace).resolve()):
                    continue
                descriptor = os.open(entry / 'session.lock', os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                descriptors.append(descriptor)
                info = os.fstat(descriptor)
                if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                        or info.st_nlink != 1 or info.st_mode & 0o022):
                    raise ValueError('unsafe persistent QEMU session lock')
                try:
                    fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    raise ValueError('Stop this project\'s QEMU sessions before changing its persistent directory') from None
        yield
    finally:
        for descriptor in descriptors:
            os.close(descriptor)
