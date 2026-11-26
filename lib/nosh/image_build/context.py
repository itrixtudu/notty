"""Bounded Docker build contexts captured through directory file descriptors."""
import hashlib
import os
from pathlib import Path, PurePosixPath
import posixpath
import re
import stat

from .contract import BuildError, relative_path

MAX_ENTRIES = 100000
MAX_IGNORE_BYTES = 1024 * 1024


def glob_regex(pattern):
    """Dockerignore slash-aware globbing, including ** and bracket classes."""
    result = ''
    index = 0
    while index < len(pattern):
        char = pattern[index]
        if char == '*':
            if index + 1 < len(pattern) and pattern[index + 1] == '*':
                index += 1
                if index + 1 < len(pattern) and pattern[index + 1] == '/':
                    index += 1
                    result += '(?:.*/)?'
                else:
                    result += '.*'
            else:
                result += '[^/]*'
        elif char == '?':
            result += '[^/]'
        elif char == '[':
            end = pattern.find(']', index + 1)
            if end == -1:
                raise BuildError('invalid bracket pattern in Dockerignore')
            group = pattern[index + 1:end]
            if not group or '/' in group:
                raise BuildError('invalid bracket pattern in Dockerignore')
            if group.startswith('!'):
                group = '^' + group[1:]
            result += '[' + group.replace('\\', '\\\\') + ']'
            index = end
        elif char == '\\':
            index += 1
            if index >= len(pattern):
                raise BuildError('invalid trailing escape in Dockerignore')
            result += re.escape(pattern[index])
        else:
            result += re.escape(char)
        index += 1
    try:
        return re.compile('^' + result + '$')
    except re.error as error:
        raise BuildError(f'invalid Dockerignore pattern: {error}') from error


class DockerIgnore:
    def __init__(self, text):
        self.patterns = []
        for number, raw in enumerate(text.lstrip('\ufeff').splitlines(), 1):
            if raw.startswith('#'):
                continue
            line = raw.strip()
            if not line:
                continue
            included = line.startswith('!')
            if included:
                line = line[1:]
                if not line:
                    raise BuildError(f'empty Dockerignore exclusion at line {number}')
            line = posixpath.normpath(line).strip('/')
            if line == '.':
                continue
            self.patterns.append((glob_regex(line), included))

    def ignored(self, name):
        ignored = False
        parts = name.split('/')
        candidates = ['/'.join(parts[:index]) for index in range(1, len(parts) + 1)]
        for pattern, included in self.patterns:
            if any(pattern.fullmatch(candidate) for candidate in candidates):
                ignored = not included
        return ignored


def open_relative(root_fd, name, flags):
    """Open each directory component without following a symlink."""
    parts = PurePosixPath(name).parts
    descriptor = os.dup(root_fd)
    try:
        for part in parts[:-1]:
            next_fd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=descriptor)
            os.close(descriptor)
            descriptor = next_fd
        return os.open(parts[-1] if parts else '.', flags | os.O_NOFOLLOW, dir_fd=descriptor)
    finally:
        os.close(descriptor)


def _read_ignore(root_fd, name):
    try:
        descriptor = open_relative(root_fd, name, os.O_RDONLY | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    with os.fdopen(descriptor, 'rb') as stream:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_IGNORE_BYTES or info.st_nlink != 1:
            raise BuildError('Dockerignore must be a bounded regular file')
        data = stream.read(MAX_IGNORE_BYTES + 1)
        if len(data) > MAX_IGNORE_BYTES:
            raise BuildError('Dockerignore exceeds size limit')
        return data.decode('utf-8')


def snapshot(workspace, config, destination, check_cancelled=lambda: None):
    """Copy a stable approved context; never follow a source symlink."""
    root = Path(workspace).resolve(strict=True)
    context_name = relative_path(config['context'], 'context', True)
    dockerfile = relative_path(config['dockerfile'], 'Dockerfile')
    destination = Path(destination)
    if destination.exists():
        raise BuildError('snapshot destination already exists')
    destination.mkdir(mode=0o700)
    workspace_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    context_fd = None
    try:
        context_fd = open_relative(workspace_fd, context_name, os.O_RDONLY | os.O_DIRECTORY)
        specific = dockerfile + '.dockerignore'
        ignore_text = _read_ignore(context_fd, specific)
        ignore_name = specific if ignore_text is not None else '.dockerignore'
        if ignore_text is None:
            ignore_text = _read_ignore(context_fd, ignore_name) or ''
        ignored = DockerIgnore(ignore_text)
        forced = {dockerfile, ignore_name}
        total = 0
        count = 0
        tree_hash = hashlib.sha256()

        def visit(directory_fd, prefix=''):
            nonlocal total, count
            before = os.fstat(directory_fd)
            names = []
            with os.scandir(directory_fd) as entries:
                for entry in entries:
                    check_cancelled()
                    count += 1
                    if count > MAX_ENTRIES:
                        raise BuildError('build context has too many entries')
                    names.append(entry.name)
            for name in sorted(names):
                check_cancelled()
                relative = f'{prefix}/{name}' if prefix else name
                if any(ord(char) < 32 or ord(char) == 127 for char in relative):
                    raise BuildError('build context filenames cannot contain control characters')
                # Avoid recursively ingesting this workflow's convenience exports.
                if context_name == '.' and re.match(r'^artifacts/build-[a-f0-9]{32}(?:/|$)', relative):
                    continue
                info = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
                target = destination / relative
                if stat.S_ISDIR(info.st_mode):
                    if (ignored.ignored(relative) and not any(included for _, included in ignored.patterns)
                            and not any(item.startswith(relative + '/') for item in forced)):
                        continue
                    child = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=directory_fd)
                    try:
                        visit(child, relative)
                    finally:
                        os.close(child)
                    if not ignored.ignored(relative) and not target.exists():
                        target.mkdir(parents=True, mode=0o755)
                    if target.exists():
                        tree_hash.update(f'D\0{relative}\0'.encode())
                    continue
                if relative not in forced and ignored.ignored(relative):
                    continue
                target.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
                mode = stat.S_IMODE(info.st_mode) & 0o777
                if stat.S_ISLNK(info.st_mode):
                    if relative in forced:
                        raise BuildError('Dockerfile and Dockerignore cannot be symlinks')
                    link = os.readlink(name, dir_fd=directory_fd)
                    resolved = posixpath.normpath(posixpath.join(posixpath.dirname(relative), link))
                    if (link.startswith('/') or '\\' in link or resolved == '..' or resolved.startswith('../')
                            or any(ord(c) < 32 for c in link)):
                        raise BuildError(f'build context symlink escapes approved context: {relative}')
                    os.symlink(link, target)
                    tree_hash.update(f'L\0{relative}\0{link}\0'.encode())
                    continue
                if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                    raise BuildError(f'build context contains a special or hard-linked file: {relative}')
                descriptor = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory_fd)
                digest = hashlib.sha256()
                with os.fdopen(descriptor, 'rb') as source, target.open('xb') as output:
                    opened = os.fstat(descriptor)
                    if (not stat.S_ISREG(opened.st_mode) or opened.st_nlink != 1
                            or (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino)):
                        raise BuildError('source identity changed during context capture')
                    for chunk in iter(lambda: source.read(1024 * 1024), b''):
                        check_cancelled()
                        total += len(chunk)
                        if total > config['limits']['contextBytes']:
                            raise BuildError('build context exceeds byte quota')
                        digest.update(chunk)
                        output.write(chunk)
                    final = os.fstat(descriptor)
                    if (final.st_size, final.st_mtime_ns, final.st_ctime_ns) != (
                            opened.st_size, opened.st_mtime_ns, opened.st_ctime_ns):
                        raise BuildError('source changed during context capture; retry')
                os.chmod(target, mode)
                tree_hash.update(f'F\0{relative}\0{mode:o}\0{digest.hexdigest()}\0'.encode())
            after = os.fstat(directory_fd)
            if (before.st_mtime_ns, before.st_ctime_ns) != (after.st_mtime_ns, after.st_ctime_ns):
                raise BuildError('source directory changed during context capture; retry')

        visit(context_fd)
        captured_ignore = destination / ignore_name
        if captured_ignore.exists() and captured_ignore.read_text() != ignore_text:
            raise BuildError('Dockerignore changed during context capture; retry')
        if not (destination / dockerfile).is_file():
            raise BuildError('Dockerfile is missing from approved context')
        return dict(sha256=tree_hash.hexdigest(), bytes=total, entries=count)
    finally:
        if context_fd is not None:
            os.close(context_fd)
        os.close(workspace_fd)


def detect(workspace):
    from nosh.setup.container_image import discover
    found = discover(workspace)
    return {'dockerfiles': found['dockerfiles'], 'dockerignore': bool(found['dockerignore']),
            'configuration': sorted(found['compose'] + found['bake'])}
