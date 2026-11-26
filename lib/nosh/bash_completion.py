"""Versioned, explicitly selected system-wide Bash completion installation."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile

SYSTEM_ROOT = Path('/etc')
SOURCE_RECORD = Path('config/nosh-source.json')
MARKER = b'# nosh-managed-bash-completion: 1\n'
METADATA = b'# nosh-source: '
BODY = b'# nosh-completion-body\n'
LIMIT = 1024 * 1024


def destination():
    return SYSTEM_ROOT / 'bash_completion.d/nosh'


def digest(content):
    return hashlib.sha256(content).hexdigest()


def framework_available():
    return any(path.is_file() and os.access(path, os.R_OK) for path in (
        Path('/usr/share/bash-completion/bash_completion'), Path('/etc/bash_completion')))


def _read(path, *, system=False):
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    with os.fdopen(descriptor, 'rb') as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > LIMIT
                or (system and (info.st_uid != 0 or info.st_gid != 0
                                or stat.S_IMODE(info.st_mode) != 0o644))):
            raise ValueError(f'unsafe completion file: {path}')
        content = stream.read(LIMIT + 1)
        if len(content) > LIMIT:
            raise ValueError(f'completion file exceeds size limit: {path}')
        return content


def _identity(value):
    if (not isinstance(value, dict)
            or not isinstance(value.get('version'), str)
            or not re.fullmatch(r'[0-9A-Za-z][0-9A-Za-z.+-]{0,63}', value['version'])
            or not isinstance(value.get('commit'), str)
            or not re.fullmatch(r'(?:[a-f0-9]{40}|[a-f0-9]{64})', value['commit'])
            or type(value.get('dirty')) is not bool):
        raise ValueError('invalid Nosh source version or Git commit metadata')
    return {key: value[key] for key in ('version', 'commit', 'dirty')}


def source_record(source_root):
    """Use the CLI source itself, never the project or a separately built Guard."""
    root = Path(source_root).resolve(strict=True)
    version = json.loads((root / 'package.json').read_text())['version']
    content = _read(root / 'completions/nosh.bash')
    if content is None:
        raise ValueError('provide completions/nosh.bash from this Nosh version, then retry nosh install')
    if (root / '.git').exists():
        if not shutil.which('git'):
            raise ValueError('Git is missing; provide git to identify this checkout, then retry nosh install --bash-completion')
        def git(*args):
            environment = {key: value for key, value in os.environ.items() if not key.startswith('GIT_')}
            environment['GIT_OPTIONAL_LOCKS'] = '0'
            result = subprocess.run(['git', '-C', str(root), *args], capture_output=True,
                                    text=True, check=True, timeout=10, env=environment)
            return result.stdout.strip()
        if Path(git('rev-parse', '--show-toplevel')).resolve() != root:
            raise ValueError('Nosh source is not the Git checkout root; provide the original Nosh checkout')
        identity = _identity(dict(version=version, commit=git('rev-parse', '--verify', 'HEAD'),
                                  dirty=bool(git('status', '--porcelain', '--untracked-files=no'))))
    else:
        try:
            record = json.loads((root / SOURCE_RECORD).read_text())
        except FileNotFoundError:
            raise ValueError('Git commit metadata is missing; provide the original Nosh checkout or a package '
                             'containing config/nosh-source.json, then retry nosh install --bash-completion') from None
        identity = _identity(record)
        if (record.get('schemaVersion') != 1 or identity['version'] != version
                or not re.fullmatch(r'[a-f0-9]{64}', str(record.get('completionSha256', '')))):
            raise ValueError('packaged Nosh source metadata is inconsistent; provide a matching Nosh package')
        identity['dirty'] |= record['completionSha256'] != digest(content)
    return dict(schemaVersion=1, **identity, completionSha256=digest(content))


def render(source_root):
    root = Path(source_root).resolve(strict=True)
    record = source_record(root)
    content = _read(root / 'completions/nosh.bash')
    if content is None or digest(content) != record['completionSha256']:
        raise ValueError('completion source changed during review; retry nosh install --bash-completion')
    metadata = dict(_identity(record), source=str(root), sha256=digest(content))
    return MARKER + METADATA + json.dumps(metadata, sort_keys=True).encode() + b'\n' + BODY + content


def parse(content):
    if not content.startswith(MARKER + METADATA):
        raise ValueError('completion file is not managed by Nosh')
    line, separator, body = content[len(MARKER + METADATA):].partition(b'\n' + BODY)
    metadata = json.loads(line)
    _identity(metadata)
    source = metadata.get('source')
    if (not separator or set(metadata) != {'version', 'commit', 'dirty', 'source', 'sha256'}
            or not isinstance(source, str) or not source.startswith('/')
            or any(ord(char) < 32 or ord(char) == 127 for char in source)
            or metadata['sha256'] != digest(body)):
        raise ValueError('completion metadata or checksum was modified')
    return metadata


def _parent():
    for path in (SYSTEM_ROOT, destination().parent):
        if path.resolve() != path.absolute():
            raise ValueError(f'completion directory must not traverse symlinks: {path}')
        try:
            info = path.lstat()
        except FileNotFoundError:
            if path == SYSTEM_ROOT:
                raise
            continue
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise ValueError(f'completion directory must be root-owned and not writable by others: {path}')


def _package_owner():
    if not shutil.which('dpkg-query'):
        return
    result = subprocess.run(['dpkg-query', '-S', str(destination())], capture_output=True,
                            text=True, check=False, timeout=10, env={**os.environ, 'LC_ALL': 'C'})
    if result.returncode == 0:
        raise ValueError('completion destination is package-owned; use its package manager to change it')
    if result.returncode != 1:
        raise ValueError('cannot verify completion package ownership; repair the package database first')


def inspect():
    _parent()
    _package_owner()
    content = _read(destination(), system=True)
    if content is not None:
        parse(content)
    return content


def describe(content):
    metadata = parse(content)
    suffix = ' (tracked changes present)' if metadata['dirty'] else ''
    return f"Nosh {metadata['version']}, Git {metadata['commit']}{suffix}; source {metadata['source']}"


def choose(source_root, *, enabled=None, dry_run=False, interactive=None):
    interactive = sys.stdin.isatty() and sys.stdout.isatty() if interactive is None else interactive
    if enabled is False:
        return None
    if enabled is None and not interactive and not dry_run:
        print('Bash completion skipped; select it with nosh install --bash-completion.')
        return None
    try:
        if not framework_available():
            raise ValueError('bash-completion is missing; provide the Bash shell integration dependency '
                             'shown above, then retry nosh install --bash-completion')
        after = render(source_root)
        before = inspect()
        print('System-wide Bash completion: ' + str(destination()))
        print('  Selected: ' + describe(after))
        if before == after:
            print('  Already up to date. For this shell: source ' + str(destination()))
            return None
        if before is not None:
            print('  Replaces: ' + describe(before))
        if dry_run and enabled is None:
            print('  Would offer installation for all Bash users (default: No). Select with --bash-completion.')
            return None
        if enabled is None:
            try:
                accepted = input(f'Install system-wide Bash completion at {destination()}? [y/N] ').strip().lower()
            except EOFError:
                accepted = ''
            if accepted not in ('y', 'yes'):
                return None
        return dict(before=digest(before) if before is not None else None, after=after.decode())
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        message = (f'Bash completion pending: {error}. No completion changes made. '
                   f'Inspect the destination with: ls -ld {destination().parent} {destination()}. '
                   'Preserve any existing file before moving it aside; retry nosh install --bash-completion.')
        if enabled:
            raise ValueError(message) from error
        print(message)
        return None


def _helper(source_root):
    return ['sudo', '--', sys.executable, '-I', '-S',
            str(Path(source_root) / 'scripts/nosh-bash-completion.py')]


def apply(change, source_root, *, dry_run=False):
    print(('Would install' if dry_run else 'Installing') + ' Bash completion: ' + str(destination()), flush=True)
    if not dry_run:
        subprocess.run([*_helper(source_root), '_install'], input=json.dumps(change), text=True, check=True)
        print('For this shell: source ' + str(destination()))


def _expected(request, *, removal=False):
    keys = {'before', 'source'} if removal else {'before', 'after'}
    if not isinstance(request, dict) or set(request) != keys:
        raise ValueError('invalid completion operation')
    expected = request['before']
    if expected is not None and (not isinstance(expected, str) or not re.fullmatch('[a-f0-9]{64}', expected)):
        raise ValueError('invalid previous completion checksum')
    current = inspect()
    if (digest(current) if current is not None else None) != expected:
        raise ValueError('completion changed since review; retry the operation')
    return current


def install_reviewed(request):
    if os.geteuid() != 0:
        raise ValueError('system-wide completion installation requires sudo')
    _expected(request)
    if not isinstance(request['after'], str):
        raise ValueError('invalid completion contents')
    content = request['after'].encode()
    if len(content) > LIMIT:
        raise ValueError('completion exceeds size limit')
    parse(content)
    subprocess.run(['bash', '-n'], input=content, check=True, timeout=10)
    destination().parent.mkdir(mode=0o755, exist_ok=True)
    _parent()
    descriptor, temporary = tempfile.mkstemp(prefix='.nosh-completion-', dir=destination().parent)
    try:
        with os.fdopen(descriptor, 'wb') as stream:
            os.fchown(stream.fileno(), 0, 0)
            os.fchmod(stream.fileno(), 0o644)
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        _expected(request)
        os.replace(temporary, destination())
    finally:
        Path(temporary).unlink(missing_ok=True)


def remove_reviewed(request):
    if os.geteuid() != 0:
        raise ValueError('system-wide completion removal requires sudo')
    current = _expected(request, removal=True)
    if current is None or parse(current)['source'] != request['source']:
        raise ValueError('completion belongs to another installation; preserved')
    destination().unlink()


def remove(source_root, *, dry_run=False):
    try:
        current = inspect()
        if current is None:
            return
        if parse(current)['source'] != str(Path(source_root).resolve()):
            print('Preserved system-wide Bash completion belonging to another Nosh installation.')
            return
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print(f'Preserved system-wide Bash completion: {error}. Inspect with: ls -l {destination()}')
        return
    print(('Would remove' if dry_run else 'Removing') + ' managed Bash completion: ' + str(destination()), flush=True)
    if not dry_run:
        subprocess.run([*_helper(source_root), '_remove'], text=True, check=True,
                       input=json.dumps(dict(before=digest(current), source=str(Path(source_root).resolve()))))


def cli(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('operation', choices=('stamp', 'remove', '_install', '_remove'))
    parser.add_argument('--source-root', type=Path)
    parser.add_argument('--dry-run', action='store_true')
    args = parser.parse_args(argv)
    try:
        if args.operation in ('stamp', 'remove'):
            if args.source_root is None:
                parser.error('--source-root is required')
            if args.operation == 'stamp':
                print(json.dumps(source_record(args.source_root), sort_keys=True))
            else:
                remove(args.source_root, dry_run=args.dry_run)
        else:
            if args.dry_run or args.source_root is not None:
                parser.error('internal operations accept only the reviewed request on stdin')
            raw = sys.stdin.buffer.read(2 * LIMIT + 1)
            if len(raw) > 2 * LIMIT:
                raise ValueError('completion request exceeds size limit')
            request = json.loads(raw)
            (install_reviewed if args.operation == '_install' else remove_reviewed)(request)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        print(f'nosh bash completion: {error}', file=sys.stderr)
        return 2
    return 0
