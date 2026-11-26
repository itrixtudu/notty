"""Filesystem identity and mount-topology helpers for direct Codex profiles."""
import hashlib
import json
import os
from pathlib import Path
import re
import stat


def canonical(value, uid=None):
    path = Path(os.path.abspath(value))
    if path.resolve() != path or any(c in str(path) for c in ':,\n\r\0\t'):
        raise ValueError(f'expected a canonical mount-safe path: {path}')
    if path.exists():
        info = path.stat()
        if uid is not None and info.st_uid != uid:
            raise ValueError(f'path must belong to the invoking user: {path}')
        if info.st_mode & 0o002:
            raise ValueError(f'world-writable resource refused: {path}')
    return path


def identity(path, uid=None, kind=None):
    path = canonical(path, uid)
    info = path.lstat()
    actual = 'directory' if stat.S_ISDIR(info.st_mode) else 'file' if stat.S_ISREG(info.st_mode) else None
    if not actual or (kind and actual != kind):
        raise ValueError(f'invalid resource type: {path}')
    if actual == 'file' and info.st_nlink != 1:
        raise ValueError(f'hard-linked resource refused: {path}')
    return dict(dev=str(info.st_dev), ino=str(info.st_ino), uid=info.st_uid,
                size=info.st_size, mtime_ns=info.st_mtime_ns, ctime_ns=info.st_ctime_ns,
                kind=actual)


def _digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def mount_topology():
    """Resolve bind aliases by filesystem device/root, not pathname spelling."""
    entries = []
    unescape = lambda value: re.sub(r'\\([0-7]{3})', lambda item: chr(int(item[1], 8)), value)
    for line in Path('/proc/self/mountinfo').read_text().splitlines():
        prefix, separator, suffix = line.partition(' - ')
        fields = prefix.split()
        if not separator or len(fields) < 6 or not suffix.split():
            raise ValueError('cannot establish host mount topology')
        entries.append({'device': fields[2], 'root': Path(unescape(fields[3])),
                        'mountpoint': Path(unescape(fields[4])), 'filesystem': suffix.split()[0]})
    if not entries:
        raise ValueError('cannot establish host mount topology')
    return entries


def backing_location(path, topology):
    path = Path(path)
    matches = [entry for entry in topology if path == entry['mountpoint']
               or entry['mountpoint'] in path.parents]
    if not matches:
        raise ValueError(f'cannot establish backing filesystem identity: {path}')
    entry = max(matches, key=lambda item: len(item['mountpoint'].parts))
    return entry['device'], entry['root'] / path.relative_to(entry['mountpoint'])


def backing_overlap(source, protected, topology):
    """Include nested mounts that a recursive Docker/virtiofs export exposes."""
    source, protected = Path(source), Path(protected)
    protected_device, protected_path = backing_location(protected, topology)
    locations = [backing_location(source, topology)]
    locations.extend((entry['device'], entry['root']) for entry in topology
                     if source in entry['mountpoint'].parents)
    for device, path in locations:
        if device == protected_device and (path == protected_path or path in protected_path.parents
                                           or protected_path in path.parents):
            return True
    if source.exists() and protected.exists():
        left, right = source.stat(), protected.stat()
        if (left.st_dev, left.st_ino) == (right.st_dev, right.st_ino):
            return True
    return False


def _resource(source, target, mode, category, uid, *, authority='workload', enforcement=None):
    info = identity(source, uid) if source.exists() else None
    kind = info['kind'] if info else 'directory'
    if info and kind == 'directory':
        info = {key: info[key] for key in ('dev', 'ino', 'uid', 'kind')}
    return dict(source=str(source), hostSource=str(source), target=str(target), mode=mode,
                requiredMode=mode, category=category, resourceClass=category, kind=kind,
                uid=uid, owner=uid, creationAuthority=authority,
                enforcement=enforcement or ('read-only-bind' if mode == 'ro' else 'read-write-bind'),
                dev=info['dev'] if info else None, ino=info['ino'] if info else None,
                identity=info)
