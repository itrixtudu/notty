"""Project image selections, stored as a Dockerfile header comment."""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
import stat
import tempfile

from nosh.configuration import compose
from nosh.diagnostics import LaunchDiagnostic

ROOT = Path(__file__).resolve().parents[3]
MARKER = re.compile(rb'^[ \t]*#[ \t]*nosh-image:[ \t]*(.*?)[\r\n]*$')


def read(workspace, relative, snapshots=None, *, compatibility=True):
    from nosh.setup import docker
    path = docker._project_path(Path(workspace).resolve(), relative, 'Dockerfile', directory=False)
    with path.open('rb') as stream:
        content = stream.read(docker.MAX_DOCKERFILE_SIZE + 1)
    if len(content) > docker.MAX_DOCKERFILE_SIZE:
        raise ValueError(f'{relative}: Dockerfile exceeds metadata size limit')
    try:
        selected = parse_record(content, compatibility=compatibility)['features']
    except LaunchDiagnostic as error:
        error.found.append(f'Dockerfile: {path}')
        raise
    except ValueError as error:
        raise ValueError(f'{relative}: {error}') from error
    if snapshots is not None:
        snapshots.setdefault(str(path), content)
    return selected


def parse_record(content, *, compatibility=True):
    # Only header comments are metadata; RUN/heredoc content is never interpreted.
    records = []
    for line in content.splitlines(keepends=True):
        if line.strip() and not line.lstrip().startswith(b'#'):
            break
        match = MARKER.match(line)
        if match:
            records.append(match.group(1))
    if not records:
        return {'version': 1, 'features': []}
    if len(records) != 1:
        raise ValueError('Duplicate nosh-image Dockerfile metadata')
    try:
        value = json.loads(records[0])
    except (ValueError, UnicodeError) as error:
        raise ValueError('Invalid nosh-image Dockerfile JSON') from error
    if isinstance(value, dict) and (type(value.get('version')) is not int or value.get('version') != 1):
        raise LaunchDiagnostic('Unsupported Dockerfile metadata version',
            found=[f'nosh-image.version={value.get("version")!r}; supported version=1'],
            why='This installation cannot interpret the selected Dockerfile metadata.',
            next_steps=['Review the nosh-image format in config/nosh-schema-changes.json, then explicitly update the header or select another Dockerfile.'],
            expected='The Dockerfile remains unchanged until you explicitly edit it.')
    if (not isinstance(value, dict) or not {'version', 'features'} <= set(value) <= {'version', 'features', 'hostRequirements'}
            or type(value['version']) is not int or value['version'] != 1
            or not isinstance(value['features'], list)
            or any(not isinstance(item, str) for item in value['features'])):
        raise ValueError('Expected nosh-image version 1 and a features list')
    try:
        selected = compose.normalize(ROOT, value['features']) if compatibility else list(value['features'])
    except ValueError as error:
        raise ValueError(f'{error}; selected features: {", ".join(value["features"])}') from error
    services = {entry['id'] for entry in compose.catalog(ROOT) if entry.get('category') == 'service'}
    if compatibility and services.intersection(selected):
        raise ValueError('Project Dockerfile features cannot include companion services')
    requirements = value.get('hostRequirements', [])
    if (not isinstance(requirements, list) or any(not isinstance(item, str) or item not in
            ('rootless-buildkit', 'qemu') for item in requirements)
            or len(set(requirements)) != len(requirements)):
        raise ValueError('hostRequirements must list unique rootless-buildkit or qemu capabilities')
    return {**value, 'features': selected}


def parse(content):
    return parse_record(content)['features']


def render(content, selected):
    value = parse_record(content, compatibility=False)
    value['features'] = selected
    record = json.dumps(value, separators=(',', ':'))
    parse(('# nosh-image: ' + record + '\n').encode())
    newline = b'\r\n' if b'\r\n' in content else b'\n'
    comment = b'# nosh-image: ' + record.encode() + newline
    lines = content.splitlines(keepends=True)
    index = 0
    for index, line in enumerate(lines):
        if line.strip() and not line.lstrip().startswith(b'#'):
            break
        if MARKER.match(line):
            lines[index] = comment
            return b''.join(lines)
    else:
        index = len(lines)
    # After the initial comment block, so syntax/escape/check directives stay first.
    prefix = b''.join(lines[:index])
    if prefix and not prefix.endswith(b'\n'):
        prefix += newline
    return prefix + comment + b''.join(lines[index:])


def hydrate(workspace, document, snapshots=None, *, strict=True):
    for workload in document['workloads'].values():
        image = workload['image']
        if image['source'] == 'dockerfile':
            path = Path(workspace) / image['dockerfile']
            # Keep missing selections visible in Setup; building still rejects them.
            try:
                image['features'] = (read(workspace, image['dockerfile'], snapshots)
                                     if path.exists() or path.is_symlink() else [])
            except (ValueError, OSError):
                if strict:
                    raise
                # Keep the saved selection editable; execution re-reads strictly.
                try:
                    image['features'] = read(workspace, image['dockerfile'], snapshots, compatibility=False)
                except (ValueError, OSError):
                    pass
    return document


def _replace(path, content, mode):
    descriptor, temporary = tempfile.mkstemp(prefix='.nosh-image-', dir=path.parent)
    try:
        with os.fdopen(descriptor, 'wb') as stream:
            os.fchmod(stream.fileno(), stat.S_IMODE(mode))
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


@contextmanager
def save(workspace, document, snapshots):
    """Preflight all files, then roll back file edits if setup persistence fails."""
    selections = {}
    for workload in document['workloads'].values():
        image = workload['image']
        if image['source'] != 'dockerfile':
            continue
        path = (Path(workspace) / image['dockerfile']).resolve()
        try:
            selected = compose.normalize(ROOT, image['features'])
        except ValueError:
            selected = list(image['features'])
        if path in selections and selections[path] != selected:
            raise ValueError(f'{path}: environments must share the same image features')
        selections[path] = selected
    changes = []
    for path, selected in selections.items():
        expected = snapshots.get(str(path))
        if expected is not None and parse_record(expected, compatibility=False)['features'] == selected:
            try:
                parse(expected)
            except ValueError:
                read(workspace, str(path), compatibility=False)
                if path.is_symlink() or path.read_bytes() != expected:
                    raise ValueError(f'{path}: Dockerfile changed externally; reload setup before saving')
                continue
        selected = compose.normalize(ROOT, selected)
        if expected is None and not selected:
            try:
                read(workspace, str(path))
            except (OSError, ValueError):
                # No valid snapshot means no authority to rewrite this header.
                # Saving a different workload must preserve this file verbatim.
                continue
        if expected is None and not path.exists() and not path.is_symlink() and not selected:
            # A missing saved choice remains editable without creating a file.
            continue
        if expected is None:
            raise ValueError(f'{path}: reload the Dockerfile before saving features')
        read(workspace, str(path), compatibility=False)  # Validate the header before explicit feature repair.
        info = path.stat()
        if path.read_bytes() != expected:
            raise ValueError(f'{path}: Dockerfile changed externally; reload setup before saving')
        if not info.st_mode & 0o222 or not os.access(path, os.W_OK):
            raise ValueError(f'{path}: Dockerfile is not writable')
        changes.append((path, expected, render(expected, selected), info.st_mode))
    written = []
    try:
        for path, before, after, mode in changes:
            if path.is_symlink() or path.read_bytes() != before:
                raise ValueError(f'{path}: Dockerfile changed externally; reload setup before saving')
            if before != after:
                _replace(path, after, mode)
                written.append((path, before, after, mode))
        yield
    except BaseException:
        for path, before, after, mode in reversed(written):
            if not path.is_symlink() and path.read_bytes() == after:
                _replace(path, before, mode)
        raise
    else:
        for path, before, after, mode in changes:
            snapshots[str(path)] = after
