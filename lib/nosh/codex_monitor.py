"""Read-only, best-effort health check for the host session monitor."""
import json
import os
from pathlib import Path
import stat
import time

STATUS_PATH = '/run/nosh-session-monitor.json'


def read_status(path=STATUS_PATH, *, owner=0):
    path = Path(path)
    directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(directory)
        if info.st_uid != owner or info.st_mode & 0o022 or path.parent.resolve() != path.parent:
            raise ValueError('untrusted session status directory')
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    finally:
        os.close(directory)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != owner or info.st_nlink != 1
                or stat.S_IMODE(info.st_mode) != 0o644 or info.st_size > 65536):
            raise ValueError('untrusted session status file')
        data = stream.read(65537)
    if len(data) > 65536:
        raise ValueError('oversized session status')
    document = json.loads(data)
    if not isinstance(document, dict) or document.get('schemaVersion') != 1:
        raise ValueError('invalid session status document')
    published = document.get('publishedAt')
    if type(published) is not int or not -5000 <= time.time() * 1000 - published < 120000:
        raise ValueError('session status is stale or has an invalid timestamp')
    monitor = document.get('sessionMonitor')
    if (not isinstance(monitor, dict) or type(monitor.get('enabled')) is not bool
            or type(monitor.get('ok')) is not bool
            or monitor.get('status') not in ('healthy', 'degraded', 'disabled')
            or (monitor.get('status') == 'healthy' and monitor.get('mode') not in ('bpf', 'periodic'))):
        raise ValueError('invalid session monitor health')
    return monitor


def monitor_warnings(profile):
    root = str(Path(profile) / 'sessions')
    reason = 'session monitor health missing'
    try:
        monitor = read_status()
        if (isinstance(monitor, dict) and monitor.get('enabled') is True
                and monitor.get('root') == root and monitor.get('status') == 'healthy'
                and monitor.get('ok') is True):
            if monitor.get('mode') == 'periodic':
                return ['BPF unavailable; append-only session scanning active every 60 seconds.']
            return []
        if isinstance(monitor, dict):
            if monitor.get('enabled') is not True:
                reason = 'monitor disabled; enable session protection during nosh install'
            elif monitor.get('root') != root:
                reason = f"monitor configured for {monitor.get('root')!r}"
            else:
                reason = f"monitor {monitor.get('status', 'degraded')}: {monitor.get('error') or 'scan failed'}"
                counters = {key: monitor[key] for key in ('rootErrno', 'scanFailures', 'attributeFailures',
                            'watchFailures', 'eventErrors', 'skippedHardlinks') if monitor.get(key)}
                if counters:
                    reason += f' {counters}'
    except (OSError, ValueError) as error:
        reason = f'status read failed: {error}'
    reason = ''.join(c if c.isprintable() else ' ' for c in reason)[:1000]
    return [f'WARNING: BPF append-only session monitoring is unavailable for {root}: {reason}; '
            'continuing with the host Codex profile mounted read/write. Check nosh-guardd sessionMonitor health.']
