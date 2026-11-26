"""Persistent, caller-owned tool bundles; acquisition runs only in Docker."""
import argparse
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import uuid

TOOLS = ('ollama', 'codex', 'antigravity')
MODES = ('prefer-cache', 'cache-only')
REPO = Path(__file__).resolve().parents[2]


def root():
    return Path(os.environ.get('XDG_CACHE_HOME', Path.home() / '.cache')) / 'nosh/tools'


def preferences_path():
    directory = Path(os.environ.get('XDG_CONFIG_HOME', Path.home() / '.config'))
    if not directory.is_absolute() or directory.resolve() != directory:
        raise ValueError('XDG_CONFIG_HOME must be absolute and must not traverse symlinks')
    return directory / 'nosh/tool-cache.json'


def preferences():
    try:
        return validate_preferences(json.loads(preferences_path().read_text()))
    except FileNotFoundError:
        return {'mode': 'prefer-cache'}


def validate_preferences(value):
    if not isinstance(value, dict) or set(value) != {'mode'} or value['mode'] not in MODES:
        raise ValueError('tool cache mode must be prefer-cache or cache-only')
    return dict(value)


def atomic_json(path, value):
    temporary = path.with_name('.' + uuid.uuid4().hex)
    try:
        with temporary.open('x') as stream:
            os.chmod(temporary, 0o600)
            json.dump(value, stream)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def save_preferences(value):
    value = validate_preferences(value)
    path = preferences_path()
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    atomic_json(path, value)


def mode():
    return validate_preferences({'mode': os.environ.get('NOSH_TOOL_CACHE_MODE', preferences()['mode'])})['mode']


def target_platform():
    architecture = {'x86_64': 'amd64', 'aarch64': 'arm64'}.get(platform.machine())
    if not architecture:
        raise ValueError('unsupported tool cache architecture')
    return 'linux/' + architecture


@contextmanager
def locked():
    directory = root()
    if not directory.is_absolute() or directory.resolve() != directory:
        raise ValueError('tool cache must be an absolute directory without symlinks')
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    info = directory.stat()
    if info.st_uid != os.getuid() or info.st_mode & 0o022:
        raise ValueError('tool cache must be caller-owned and not writable by others')
    descriptor = os.open(directory / '.lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX)
        yield directory
    finally:
        os.close(descriptor)


def inventory(directory):
    result = {}
    for path in sorted(directory.rglob('*')):
        if path.is_symlink() or (not path.is_dir() and not path.is_file()):
            raise ValueError('tool bundle contains an unsupported filesystem entry')
        if path.is_file():
            digest = hashlib.sha256()
            with path.open('rb') as stream:
                for chunk in iter(lambda: stream.read(1024 * 1024), b''):
                    digest.update(chunk)
            result[str(path.relative_to(directory))] = {'sha256': digest.hexdigest(), 'size': path.stat().st_size,
                                                       'mode': path.stat().st_mode & 0o777}
    return result


def current(directory, tool, target):
    index = directory / (tool + '-' + target.replace('/', '-') + '.json')
    try:
        if index.is_symlink():
            return None
        value = json.loads(index.read_text())
        identifier = value['id']
        if not re.fullmatch('[a-f0-9]{32}', identifier):
            raise ValueError('invalid tool bundle identity')
        bundle = directory / identifier
        if bundle.is_symlink() or (bundle / 'receipt.json').is_symlink() or (bundle / 'files').is_symlink():
            return None
        receipt = json.loads((bundle / 'receipt.json').read_text())
        if receipt['format'] != 1 or receipt['tool'] != tool or receipt['platform'] != target:
            raise ValueError('tool bundle identity mismatch')
        if inventory(bundle / 'files') != receipt['files']:
            raise ValueError('tool bundle checksum mismatch')
        return bundle, receipt
    except (OSError, ValueError, KeyError):
        return None


def acquire(directory, tool, target, observed=False, http_capture='none'):
    identifier = uuid.uuid4().hex
    with tempfile.TemporaryDirectory(prefix='.staging-', dir=directory) as temporary:
        staging = Path(temporary)
        output = staging / 'files'
        arguments = ['--file', str(REPO / 'docker/Dockerfile.nosh-tool-cache'), '--target', tool,
                     '--platform', target, '--build-arg', 'FETCH_REVISION=' + identifier,
                     '--output', 'type=local,dest=' + str(output)]
        command = ([str(REPO / 'scripts/nosh.sh'), 'build', 'net', 'learn'] if observed
                   else ['docker', 'buildx', 'build'])
        if observed and http_capture != 'none':
            arguments += ['--http-capture', http_capture]
        subprocess.run([*command, *arguments, str(REPO)], check=True)
        version = (output / 'version.txt').read_text().strip()
        if not version:
            raise ValueError('tool did not report its installed version')
        receipt = {'format': 1, 'tool': tool, 'platform': target, 'version': version,
                   'provenance': {'kind': 'official-installer', 'observed': observed,
                                  'recipeSha256': hashlib.sha256((REPO / 'docker/Dockerfile.nosh-tool-cache').read_bytes()).hexdigest()},
                   'files': inventory(output)}
        atomic_json(staging / 'receipt.json', receipt)
        os.rename(staging, directory / identifier)
        atomic_json(directory / (tool + '-' + target.replace('/', '-') + '.json'), {'id': identifier})
    return current(directory, tool, target)


def required_tools(filename, target):
    source = Path(filename).read_text()
    matches = list(re.finditer(r'^FROM\s+(\S+)(?:\s+AS\s+(\S+))?\s*$', source, re.M | re.I))
    stages = {}
    for index, match in enumerate(matches):
        stages[match[2] or str(index)] = (match[1], source[match.end():matches[index + 1].start() if index + 1 < len(matches) else len(source)])
    result, visited = set(), set()
    def visit(name):
        if name not in stages or name in visited:
            return
        visited.add(name)
        parent, body = stages[name]
        visit(parent)
        result.update(re.findall(r'# nosh-cached-tool: (ollama|codex|antigravity)', body))
        for dependency in re.findall(r'--from=([\w-]+)', body):
            visit(dependency)
    if stages:
        visit(target or next(reversed(stages)))
    return sorted(result)


def run_build(filename, target, command, *, observed=False):
    selected = required_tools(filename, target)
    if '--dry-run' in command or '--help' in command or '-h' in command:
        return subprocess.run(command, check=False).returncode
    if not selected:
        return subprocess.run(command, check=False).returncode
    selected_mode = mode()
    target_os = target_platform()
    for i, arg in enumerate(command):
        if arg == '--platform':
            target_os = command[i + 1]
        elif arg.startswith('--platform='):
            target_os = arg.split('=', 1)[1]
    if target_os not in ('linux/amd64', 'linux/arm64'):
        raise ValueError('tool cache builds require one Linux amd64 or arm64 platform')
    with locked() as directory:
        bundles = {tool: current(directory, tool, target_os) for tool in selected}
        missing = [tool for tool in selected if bundles[tool] is None]
        if missing and selected_mode == 'cache-only':
            raise ValueError('Missing or invalid cached tools: ' + ', '.join(missing) + f' for {target_os}. On an unmetered connection run nosh cache fetch --platform {target_os} ' + ' '.join(missing))
        for tool in missing:
            capture = command[command.index('--http-capture') + 1] if '--http-capture' in command else 'none'
            bundles[tool] = acquire(directory, tool, target_os, observed, capture)
        with tempfile.TemporaryDirectory(prefix='.view-', dir=directory) as temporary:
            view = Path(temporary)
            for tool, (bundle, receipt) in bundles.items():
                print(f'Tool cache: {tool} {receipt["version"]} ({target_os})', file=sys.stderr, flush=True)
                shutil.copytree(bundle / 'files', view / tool, copy_function=os.link)
            option = '--build-context=nosh-tool-cache=' + str(view)
            # Both Docker and nosh build accept build-context as a passthrough.
            if observed:
                command = [*command, option] if '--' in command else [*command, '--', option]
            else:
                position = 3 if command[1:2] == ['buildx'] else 2
                command = [*command[:position], option, *command[position:]]
            return subprocess.run(command, check=False).returncode


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='operation', required=True)
    fetched = sub.add_parser('fetch')
    fetched.add_argument('tools', nargs='*')
    fetched.add_argument('--refresh', action='store_true')
    fetched.add_argument('--platform', choices=('linux/amd64', 'linux/arm64'), default=target_platform())
    chosen = sub.add_parser('mode')
    chosen.add_argument('value', choices=MODES)
    sub.add_parser('status')
    sub.add_parser('prune')
    run = sub.add_parser('run')
    run.add_argument('--file', required=True)
    run.add_argument('--target', default='')
    run.add_argument('--observed', action='store_true')
    run.add_argument('command', nargs=argparse.REMAINDER)
    args = parser.parse_args(argv)
    if args.operation == 'fetch' and any(tool not in TOOLS for tool in args.tools):
        parser.error('tools must be ollama, codex, or antigravity')
    if args.operation == 'mode':
        save_preferences({'mode': args.value})
        return 0
    if args.operation == 'run':
        return run_build(args.file, args.target, args.command[1:] if args.command[:1] == ['--'] else args.command, observed=args.observed)
    with locked() as directory:
        if args.operation == 'fetch':
            for tool in dict.fromkeys(args.tools or TOOLS):
                if args.refresh or current(directory, tool, args.platform) is None:
                    acquire(directory, tool, args.platform)
        elif args.operation == 'status':
            print(f'{mode()}: {directory}')
            for tool in TOOLS:
                entry = current(directory, tool, target_platform())
                print(tool, entry[1]['version'] if entry else 'missing or invalid',
                      sum(f['size'] for f in entry[1]['files'].values()) if entry else 0, 'bytes')
        else:
            retained = set()
            for pointer in directory.glob('*.json'):
                value = json.loads(pointer.read_text())
                identifier = value.get('id') if isinstance(value, dict) else None
                if not isinstance(identifier, str) or not re.fullmatch('[a-f0-9]{32}', identifier):
                    raise ValueError(f'invalid cache selection: {pointer}; repair it before pruning')
                retained.add(identifier)
            for path in directory.iterdir():
                if path.name not in retained and (re.fullmatch('[a-f0-9]{32}', path.name) or path.name.startswith(('.staging-', '.view-'))):
                    if path.is_dir() and not path.is_symlink():
                        shutil.rmtree(path)
    return 0
