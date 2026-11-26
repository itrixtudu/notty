"""Read-only suggestions and backend diagnostics for the BUILD setup editor."""

from __future__ import annotations

import os
from pathlib import Path
import re
import stat

MAX_DISCOVERY_ENTRIES = 2000
MAX_DISCOVERY_DEPTH = 3


def _compose_has_build(path, *, dir_fd=None):
    descriptor = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=dir_fd)
    with os.fdopen(descriptor, 'rb') as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > 1024 * 1024:
            return False
        content = stream.read(1024 * 1024 + 1)
    return (len(content) <= 1024 * 1024
            and re.search(r'^\s*build\s*:', content.decode('utf-8'), re.M) is not None)


def discover(workspace):
    """Find bounded, advisory build inputs without evaluating project files."""
    root = Path(workspace).resolve(strict=True)
    result = {"dockerfiles": [], "dockerignore": [], "compose": [], "bake": []}
    checked = 0
    directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW

    def scan(directory_fd, prefix, depth):
        nonlocal checked
        with os.scandir(directory_fd) as entries:
            while checked < MAX_DISCOVERY_ENTRIES:
                entry = next(entries, None)
                if entry is None:
                    break
                checked += 1
                name = entry.name
                relative = (prefix / name).as_posix()
                try:
                    info = entry.stat(follow_symlinks=False)
                    if stat.S_ISDIR(info.st_mode):
                        if (depth < MAX_DISCOVERY_DEPTH and not name.startswith('.')
                                and name not in ('node_modules', 'vendor', 'artifacts')):
                            child = os.open(name, directory_flags, dir_fd=directory_fd)
                            try:
                                scan(child, prefix / name, depth + 1)
                            finally:
                                os.close(child)
                        continue
                    if not stat.S_ISREG(info.st_mode) or info.st_size > 1024 * 1024:
                        continue
                    if name == '.dockerignore' or name.endswith('.dockerignore'):
                        result['dockerignore'].append(relative)
                    elif name == 'Dockerfile' or name.startswith('Dockerfile.') or name.endswith('.Dockerfile'):
                        result['dockerfiles'].append(relative)
                    elif name in ('compose.yml', 'compose.yaml', 'docker-compose.yml', 'docker-compose.yaml'):
                        # Detect a marker only; never evaluate YAML or run Compose.
                        if _compose_has_build(name, dir_fd=directory_fd):
                            result['compose'].append(relative)
                    elif name in ('docker-bake.hcl', 'docker-bake.json', 'docker-bake.override.hcl', 'docker-bake.override.json'):
                        result['bake'].append(relative)
                except (OSError, UnicodeError):
                    continue

    root_fd = os.open(root, directory_flags)
    try:
        scan(root_fd, Path(), 0)
    finally:
        os.close(root_fd)
    for values in result.values():
        values.sort()
    return result


def suggestions_text(workspace):
    found = discover(workspace)
    labels = {'dockerfiles': 'Dockerfiles', 'dockerignore': 'Ignore files',
              'compose': 'Compose build definitions', 'bake': 'Bake definitions'}
    lines = [f"{labels[key]}: {', '.join(values[:12])}" for key, values in found.items() if values]
    return ('\n'.join(lines) if lines else 'No conventional build files detected.') + (
        '\nSuggestions only. Choose a context and its Dockerfile below; detected Compose/Bake files are never executed.')


def backend_diagnostics(workspace):
    from nosh.image_build.coordinator import doctor
    return doctor(workspace)


def diagnostics_text(report):
    lines = []
    for name, details in report.get('backends', {}).items():
        available = details.get('available', False)
        reasons = details.get('reasons', [])
        lines.append(f"{name}: {'available' if available else 'unavailable'}"
                     + (f" — {'; '.join(map(str, reasons))}" if reasons else ''))
    resources = report.get('resources', {})
    if resources and not resources.get('available', False):
        lines.append('Resource limits unavailable: ' + '; '.join(map(str, resources.get('reasons', []))))
    return '\n'.join(lines) or 'No backend diagnostics were returned.'
