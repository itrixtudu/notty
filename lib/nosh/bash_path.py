"""Reviewable, idempotent Bash PATH edits owned by the Nosh installer."""
import os
from pathlib import Path
import shlex
import stat
import tempfile

BEGIN = '# >>> nosh PATH >>>\n'
END = '# <<< nosh PATH <<<\n'
STARTUP_FILES = ('.bashrc', '.bash_profile', '.bash_login', '.profile')


def read(path):
    path = Path(path)
    if path.resolve() != path.absolute():
        raise ValueError(f'Bash startup path must not traverse symlinks: {path}')
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None, 0o644
    with os.fdopen(descriptor, 'r', encoding='utf-8', newline='') as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or info.st_nlink != 1 or info.st_mode & 0o022 or info.st_size > 1024 * 1024):
            raise ValueError(f'unsafe Bash startup file: {path}')
        return stream.read(), stat.S_IMODE(info.st_mode)


def without_block(content):
    if not content or (BEGIN not in content and END not in content):
        return content or ''
    if content.count(BEGIN) != 1 or content.count(END) != 1:
        raise ValueError('Bash startup file has duplicate or incomplete Nosh PATH markers')
    start, end = content.index(BEGIN), content.index(END)
    if end < start or (start and content[start - 1] != '\n'):
        raise ValueError('Bash startup file has malformed Nosh PATH markers')
    return content[:start] + content[end + len(END):]


def plan(bin_dir=None):
    """With a directory, install in interactive/login Bash; otherwise remove."""
    home = Path.home().absolute()
    files = {name: read(home / name) for name in STARTUP_FILES}
    selected = {'.bashrc', next((name for name in STARTUP_FILES[1:]
                                if files[name][0] is not None), '.profile')}
    block = ''
    if bin_dir is not None:
        directory = str(Path(bin_dir))
        if not Path(directory).is_absolute() or any(c in directory for c in '\n\r\0:'):
            raise ValueError('launcher directory must be absolute and contain no PATH separator or control characters')
        quoted = shlex.quote(directory)
        block = (BEGIN + 'case ":${PATH:-}:" in\n'
                 f'  *:{quoted}:*) ;;\n'
                 f'  *) export PATH={quoted}:"${{PATH:-}}" ;;\n'
                 'esac\n' + END)
    changes = []
    for name, (before, mode) in files.items():
        after = without_block(before)
        if bin_dir is not None and name in selected:
            after = block + after
        if after != (before or ''):
            changes.append(dict(path=str(home / name), before=before, after=after, mode=mode))
    return changes


def apply(changes):
    # Preflight every file before modifying the first one.
    for change in changes:
        if read(change['path']) != (change['before'], change['mode']):
            raise ValueError(f'Bash startup file changed since review: {change["path"]}')
    for change in changes:
        target = Path(change['path'])
        if read(target) != (change['before'], change['mode']):
            raise ValueError(f'Bash startup file changed since review: {target}')
        descriptor, temporary = tempfile.mkstemp(prefix='.nosh-path-', dir=target.parent)
        try:
            with os.fdopen(descriptor, 'w', encoding='utf-8', newline='') as stream:
                os.fchmod(stream.fileno(), change['mode'])
                stream.write(change['after'])
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, target)
        finally:
            Path(temporary).unlink(missing_ok=True)
