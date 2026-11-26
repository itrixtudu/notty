"""Workspace Dockerfile discovery and explicit, checked copy operations."""
import hashlib
import os
from pathlib import Path
import stat
import tempfile


def workspace_file(workspace, name):
    root = Path(workspace).resolve(strict=True)
    relative = Path(name)
    if not name or relative.is_absolute() or '..' in relative.parts or str(relative) == '.':
        raise ValueError('Choose a filename relative to the workspace, without .. components.')
    target = root / relative
    for node in (target, *target.parents):
        if node == root:
            break
        if node.is_symlink():
            raise ValueError('Dockerfile paths must not traverse symlinks.')
    if not target.parent.is_dir():
        raise ValueError('The destination parent directory must already exist.')
    if target.exists() and not target.is_file():
        raise ValueError('The Dockerfile path must be a regular file.')
    return target


def discover_dockerfiles(workspace, current):
    root = Path(workspace).resolve(strict=True)
    excluded = {'.git', '.nosh', 'node_modules', '.next', '.venv', 'venv', '__pycache__',
                'dist', 'build', 'coverage', 'nosh-build-output'}
    found = set()
    for directory, folders, files in os.walk(root, followlinks=False):
        folders[:] = sorted(name for name in folders if name not in excluded
                            and not (Path(directory) / name).is_symlink())
        for name in files:
            if name.startswith('Dockerfile') or name.endswith(('.Dockerfile', '.dockerfile')):
                path = Path(directory) / name
                if not path.is_symlink() and path.is_file():
                    found.add(path.relative_to(root).as_posix())
    choices = [(name, name) for name in sorted(found)]
    if current not in found:
        try:
            exists = workspace_file(root, current).is_file()
        except (OSError, ValueError):
            exists = False
        choices.insert(0, (current + ('' if exists else ' (missing or unavailable)'), current))
    return choices


def fingerprint(path):
    """Include content and identity so changes during confirmation invalidate it."""
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    with os.fdopen(descriptor, 'rb') as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise ValueError('Dockerfile copies require regular files.')
        content = stream.read()
        return (info.st_dev, info.st_ino, info.st_mtime_ns, info.st_size,
                hashlib.sha256(content).hexdigest()), content, stat.S_IMODE(info.st_mode)


def prepare_copy(workspace, source_name, destination_name):
    source = workspace_file(workspace, source_name)
    destination = workspace_file(workspace, destination_name)
    if source == destination or (destination.exists() and os.path.samefile(source, destination)):
        raise ValueError('Choose a different filename from the source Dockerfile.')
    original = fingerprint(source)
    if original is None:
        raise ValueError('The selected source Dockerfile is missing.')
    return original, fingerprint(destination)


def copy_dockerfile(workspace, source_name, destination_name, expected):
    source = workspace_file(workspace, source_name)
    destination = workspace_file(workspace, destination_name)
    if prepare_copy(workspace, source_name, destination_name) != expected:
        raise ValueError('A Dockerfile changed during confirmation. Review and try again.')
    descriptor, temporary = tempfile.mkstemp(prefix='.nosh-dockerfile-', dir=destination.parent)
    try:
        with os.fdopen(descriptor, 'wb') as stream:
            stream.write(expected[0][1])
            stream.flush()
            os.fsync(stream.fileno())
            os.fchmod(stream.fileno(), expected[0][2])
        # Revalidate paths and content immediately before publishing the copy.
        if prepare_copy(workspace, source_name, destination_name) != expected:
            raise ValueError('A Dockerfile changed during confirmation. Review and try again.')
        if expected[1] is None:
            os.link(temporary, destination)  # Exclusive publication: never overwrite a new arrival.
        else:
            os.replace(temporary, destination)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)
