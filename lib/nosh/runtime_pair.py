"""Host-owned lifecycle for an isolated service and its workload container.

The Docker daemon is used only by this host helper. Neither member receives its
socket, the host registry, or the other member's filesystem/process namespace.
"""

from __future__ import annotations

import contextlib
import fcntl
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import selectors
import stat
import subprocess
import sys
import time
import uuid
from urllib.parse import urlsplit
from functools import lru_cache

from nosh.setup.mounts import PRESETS as HOST_MOUNT_PRESETS
from nosh import codex_launch, codex_profile, inspection as http_inspection
from nosh.codex_monitor import monitor_warnings
from nosh.diagnostics import LaunchDiagnostic, describe, safe

LABEL = 'io.notty.pair.'
SERVICE_ABI = '1'
WORKLOAD_BROKER_ABI = '1'
SERVICE_IMAGE = 'nosh-service:latest'
CONTAINER_ID = re.compile(r'[a-f0-9]{64}\Z')
IMAGE_ID = re.compile(r'sha256:[a-f0-9]{64}\Z')
SERVICE_MARKER = '/app/scripts/nosh-services.mjs'
BROKER = '/app/scripts/nosh-workload-broker.mjs'


class PairStartRecord(dict):
    created = True


class PairNotFoundError(ValueError):
    """No ordinary pair record exists; another trusted backend may be queried."""


def guard_cli(*, run=subprocess.run):
    """Use only the installed, root-owned Guard at the privilege boundary."""
    repository = Path(__file__).resolve().parents[2]
    result = run(['bash', str(repository / 'scripts/install-nosh-launchers.sh'), '--check-json'],
                 capture_output=True, text=True, check=False, timeout=30)
    if result.returncode not in (0, 1):
        raise ValueError('Provide a ready installed Guard host bundle before managing a guarded pair')
    report = json.loads(result.stdout)
    if (not isinstance(report, dict) or report.get('guardReady') is not True
            or not isinstance(report.get('guardPrefix'), str) or not report['guardPrefix'].startswith('/')):
        raise ValueError('Provide a ready installed Guard host bundle before managing a guarded pair')
    from nosh.setup.host import checked_guard
    executable = checked_guard(report['guardPrefix'])
    return [executable] if os.geteuid() == 0 else ['sudo', '-n', '--', executable]


def container_name(workdir):
    return re.sub(r'^[^A-Za-z0-9]+|[^A-Za-z0-9]+$', '',
                  re.sub(r'[^A-Za-z0-9_.-]', '-', Path(workdir).name)) or 'workspace'


def pair_directory(*, name=None, workdir=None):
    name = name or container_name(Path(workdir or os.getcwd()).expanduser().resolve())
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]*', name):
        raise ValueError('invalid pair container name')
    state = Path(os.environ.get('XDG_STATE_HOME') or Path.home() / '.local/state').expanduser()
    if not state.is_absolute():
        raise ValueError('XDG_STATE_HOME must be absolute')
    return state / 'nosh/pairs' / hashlib.sha256(name.encode()).hexdigest()


def _safe_path(path, *, create=False):
    """Refuse redirected/shared state; never repair or chmod existing paths."""
    path = Path(path)
    if any(character in str(path) for character in ':,\n\r\0'):
        raise ValueError('pair state paths cannot contain mount separators or control characters')
    for parent in reversed((path, *path.parents)):
        if not parent.exists() and create:
            parent.mkdir(mode=0o700)
        metadata = parent.lstat()
        if not stat.S_ISDIR(metadata.st_mode) or stat.S_ISLNK(metadata.st_mode):
            raise ValueError(f'unsafe pair state directory: {parent}')
        if metadata.st_uid not in (0, os.getuid()):
            raise ValueError(f'pair state directory is owned by another user: {parent}')
        if metadata.st_mode & 0o022 and not metadata.st_mode & stat.S_ISVTX:
            raise ValueError(f'pair state directory is writable by others: {parent}')
    metadata = path.stat()
    if metadata.st_uid != os.getuid() or stat.S_IMODE(metadata.st_mode) != 0o700:
        raise ValueError(f'pair state directory must be owned by this user with mode 0700: {path}')
    return path


def _read_record(directory):
    path = directory / 'pair.json'
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(descriptor, encoding='utf-8') as stream:
        metadata = os.fstat(stream.fileno())
        if (not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != os.getuid()
                or stat.S_IMODE(metadata.st_mode) != 0o600 or metadata.st_nlink != 1
                or metadata.st_size > 1024 * 1024):
            raise ValueError('unsafe pair registry file')
        record = json.load(stream)
    if (not isinstance(record, dict) or record.get('schemaVersion') != 1
            or not re.fullmatch(r'[a-f0-9-]{36}', str(record.get('pairId', '')))
            or any(not CONTAINER_ID.fullmatch(str(record.get(role + 'Id', '')))
                   and not (record.get(role + 'Id') is None
                            and record.get('creationPending') is True)
                   for role in ('workload', 'service'))
            or not IMAGE_ID.fullmatch(str(record.get('workloadImageId', '')))
            or not IMAGE_ID.fullmatch(str(record.get('serviceImageId', '')))
            or not isinstance(record.get('serviceMounts'), dict)):
        raise ValueError('invalid pair registry')
    return record


def load_pair(*, workdir=None, name=None):
    directory = pair_directory(name=name, workdir=workdir)
    try:
        _safe_path(directory)
        record = _read_record(directory)
    except FileNotFoundError:
        raise PairNotFoundError('No isolated service pair is registered; start the project first') from None
    if workdir is not None and record.get('workspace') != str(Path(workdir).expanduser().resolve()):
        raise ValueError('pair belongs to a different workspace')
    if name is not None and record.get('name') != name:
        raise ValueError('pair registry name does not match the requested container')
    return record


def _write_record(directory, record):
    temporary = directory / ('.pair-' + uuid.uuid4().hex)
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(descriptor, 'w', encoding='utf-8') as stream:
            json.dump(record, stream, sort_keys=True)
            stream.write('\n')
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, directory / 'pair.json')
        directory_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    finally:
        if temporary.exists():
            temporary.unlink()


@contextlib.contextmanager
def _lock(directory):
    _safe_path(directory, create=True)
    descriptor = os.open(directory / '.lock', os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        metadata = os.fstat(descriptor)
        if (not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != os.getuid()
                or stat.S_IMODE(metadata.st_mode) != 0o600 or metadata.st_nlink != 1):
            raise ValueError('unsafe pair lock file')
        fcntl.flock(descriptor, fcntl.LOCK_EX)
        yield
    finally:
        os.close(descriptor)


def _docker(arguments, *, run=subprocess.run, capture=True):
    try:
        result = run(['docker', *arguments], capture_output=capture, text=True, check=False, timeout=30)
    except subprocess.TimeoutExpired as error:
        raise LaunchDiagnostic(f'Docker {arguments[0]} timed out',
                               found=('No completion within 30 seconds.',),
                               why='The Docker operation did not finish; its final state is not yet verified.',
                               next_steps=('Run docker info to check daemon responsiveness.',
                                           'Run docker ps -a to inspect any containers already created before retrying.'),
                               expected='Docker responds and the previous operation state is known.') from error
    if result.returncode and arguments[:2] == ['image', 'inspect'] and 'no such image' in (result.stderr or '').lower():
        raise LaunchDiagnostic('Required local image is missing',
                               found=(arguments[-1],),
                               why='The selected workload or companion image is not available locally.',
                               next_steps=('Run nosh install to prepare bundled images. For a custom project image, compose or provide the selected image in nosh setup, then retry.',),
                               expected='The selected image passes inspection before containers are created.')
    if result.returncode:
        raise LaunchDiagnostic(f'Docker {arguments[0]} failed',
                               found=(f'Exit status: {result.returncode}', (result.stderr or '').strip() if capture else 'See Docker output above.'),
                               why='Nosh could not complete this Docker operation; the underlying cause is not established by the exit status.',
                               next_steps=('Run docker context show and docker info to check the selected daemon.',
                                           'Resolve the reported Docker error, inspect docker ps -a for any containers already created, then retry.'),
                               expected='The selected daemon responds and the failed operation can complete.')
    return result.stdout if capture else ''


def _inspect(identity, *, run=subprocess.run):
    records = json.loads(_docker(['container', 'inspect', identity], run=run))
    if (not isinstance(records, list) or len(records) != 1
            or not isinstance(records[0], dict) or records[0].get('Id') != identity):
        raise ValueError('container identity changed during inspection')
    return records[0]


def pair_presence(record, *, run=subprocess.run):
    """Absence is established by a successful daemon listing, never an error."""
    rows = _docker(['container', 'ls', '--all', '--no-trunc', '--format', '{{json .}}'], run=run)
    containers = [json.loads(line) for line in rows.splitlines() if line.strip()]
    if any(not CONTAINER_ID.fullmatch(str(item.get('ID', ''))) for item in containers):
        raise ValueError('Docker returned invalid container identities')
    ids = {item['ID'] for item in containers}
    present = [role for role in ('workload', 'service') if record[role + 'Id'] in ids]
    if not present:
        names = {item.get('Names') for item in containers}
        if record['name'] in names or record['serviceName'] in names:
            raise ValueError('Pair names are occupied by different containers; containers were left unchanged')
    return present


def validate_pair(record, *, run=subprocess.run, require_running=True):
    if record.get('creationPending') or record.get('pendingRole') or any(not record.get(role + 'Id') for role in ('workload', 'service')):
        raise _cleanup_required(record)
    for role in ('workload', 'service'):
        item = _inspect(record[role + 'Id'], run=run)
        if require_running and not (item.get('State') or {}).get('Running'):
            state = item.get('State') or {}
            raise LaunchDiagnostic(f'{role} container exited during launch',
                found=[f'Container: {record[role + "Id"]}', f'Exit code: {state.get("ExitCode")}; OOM killed: {state.get("OOMKilled")}'],
                why='The container stopped before launch verification completed.')
        labels = item.get('Config', {}).get('Labels') or {}
        for key, expected in (('id', record['pairId']), ('role', role), ('workspace', record['workspace'])):
            if labels.get(LABEL + key) != expected:
                raise ValueError(f'{role} pair identity changed')
        if item.get('Image') != record[role + 'ImageId']:
            raise ValueError(f'{role} image identity changed')
        host = item.get('HostConfig') or {}
        if (host.get('Privileged') or host.get('PidMode') or host.get('IpcMode') == 'host'
                or str(host.get('NetworkMode', '')).startswith(('host', 'container:'))
                or 'ALL' not in (host.get('CapDrop') or [])
                or not any(value.startswith('no-new-privileges') for value in host.get('SecurityOpt') or [])):
            raise ValueError(f'{role} container isolation changed')
        if role == 'service' or record.get('workloadMounts') is not None:
            if role == 'service' and not host.get('ReadonlyRootfs'):
                raise ValueError('service root filesystem is writable')
            expected = record[role + 'Mounts']
            actual = {m.get('Destination'): (m.get('Source'), bool(m.get('RW'))) for m in item.get('Mounts', [])
                      if m.get('Type') == 'bind'}
            if actual != {key: (value['source'], value['writable']) for key, value in expected.items()}:
                raise ValueError(f'{role} mounts changed')
            if any(m.get('Type') not in ('bind', 'tmpfs') for m in item.get('Mounts', [])):
                raise ValueError(f'{role} has an unexpected implicit volume')
        if role == 'workload' and record.get('toolPolicy'):
            policy = record['toolPolicy']
            _helper('nosh-tool-policy').verify_container(item, record['workspace'], policy['mode'],
                                                        pair_mounts=policy['pairMounts'])
        if role == 'workload' and record.get('resourcePolicy'):
            saved = record['resourcePolicy']
            current = codex_profile.policy(saved['home'], saved['codex'], saved['workspace'],
                                             saved['modes'], target_home=saved['target_home'])
            if saved.get('version') != 3 or current['generation'] != saved['generation']:
                raise ValueError('Codex mount contract changed; preserve old history and recreate the pair')
            if (item.get('State') or {}).get('Running'):
                _verify_live_codex_mounts(item, current, run=run)
        if role == 'workload' and record.get('resourceProjection'):
            codex_launch.verify_container(item, record['workspace'])
        if require_running and not (item.get('State') or {}).get('Running'):
            raise ValueError(f'{role} container is stopped; the pair must be restarted together')
    return record


def _verify_live_codex_mounts(inspected, manifest, *, run=subprocess.run):
    pid = (inspected.get('State') or {}).get('Pid')
    if not isinstance(pid, int) or pid <= 0:
        raise ValueError('Codex mount verification requires a live workload PID')
    for entry in manifest['resources']:
        try:
            mounted = os.stat(f'/proc/{pid}/root{entry["target"]}')
        except OSError as error:
            latest = _inspect(inspected['Id'], run=run).get('State') or {}
            stopped = not latest.get('Running') or latest.get('Pid') != pid
            raise LaunchDiagnostic('Workload exited or changed during mount verification' if stopped else 'Cannot verify live Codex mount',
                found=[f'Container: {inspected["Id"]}; target: {entry["target"]}',
                       f'Exit code: {latest.get("ExitCode")}; OOM killed: {latest.get("OOMKilled")}', str(error)],
                why='The workload process disappeared or changed.' if stopped else 'The local workload PID and mount must remain accessible for verification.',
                next_steps=[] if stopped else ['Check docker context show and docker info; use an accessible local Linux daemon.']) from error
        current = os.stat(entry['source'])
        if (mounted.st_dev, mounted.st_ino) != (current.st_dev, current.st_ino):
            raise ValueError('live Codex resource inode differs from its host source')


def _image(reference, *, service=False, run=subprocess.run):
    documents = json.loads(_docker(['image', 'inspect', reference], run=run))
    if not isinstance(documents, list) or len(documents) != 1:
        raise ValueError(f'provide the local image {reference}; no images are pulled automatically')
    image = documents[0]
    config = image.get('Config') or {}
    if config.get('Volumes') or config.get('Entrypoint'):
        raise LaunchDiagnostic(f'Paired image {reference!r} has implicit startup configuration',
                               found=(f'Image ID: {image.get("Id")}',
                                      f'Entrypoint={config.get("Entrypoint")!r}',
                                      f'Volumes={config.get("Volumes")!r}'),
                               why='Paired services require explicit startup commands and mounts; inherited entrypoints or implicit volumes change that configuration.',
                               next_steps=(f'Inspect the image: docker image inspect {shlex.quote(reference)}',
                                           'Update its recipe to use ENTRYPOINT [] and no VOLUME declarations, then rebuild the selected image.',
                                           'For a project recipe, open nosh setup, select the affected workload, and Build its image; for an existing image, provide a corrected image.'),
                               expected='Inspection shows an empty entrypoint and no implicit volumes; Nosh can continue to the remaining launch checks.')
    secret_names = {'NOTTY_BASIC_AUTH_PASSWORD', 'NOTTY_MCP_SPAWN_OTP', 'NOTTY_MCP_BEARER_TOKEN',
                    'NOTTY_GUARD_GATEWAY_TOKEN', 'NOTTY_GUARD_OTP_MINT_TOKEN', 'NOTTY_COPILOT_ACCESS_TOKEN'}
    if any(entry.partition('=')[0] in secret_names and entry.partition('=')[2]
           for entry in config.get('Env') or []):
        raise ValueError('paired images must not embed service authentication secrets')
    if not IMAGE_ID.fullmatch(image.get('Id', '')):
        raise ValueError('Docker returned an invalid image identity')
    if not service and (config.get('Labels') or {}).get('io.notty.workload-broker-abi') != WORKLOAD_BROKER_ABI:
        raise LaunchDiagnostic(f'Workload image {reference!r} has an incompatible broker ABI',
            found=(f'Required io.notty.workload-broker-abi={WORKLOAD_BROKER_ABI}',
                   f'Observed: {(config.get("Labels") or {}).get("io.notty.workload-broker-abi")!r}'),
            why='The selected workload image must implement the paired workload broker interface.',
            next_steps=(f'Inspect the image: docker image inspect {shlex.quote(reference)}',
                        'Compose this workload with the current Nosh recipe, or provide an image implementing the required broker ABI; then retry.'),
            expected='The image contains the matching broker implementation and declares its ABI.')
    if service and (image.get('Config', {}).get('Labels') or {}).get('io.notty.service-abi') != SERVICE_ABI:
        raise LaunchDiagnostic(f'Service image {reference!r} has an incompatible service ABI',
                               found=(f'Required io.notty.service-abi={SERVICE_ABI}',
                                      f'Observed: {(config.get("Labels") or {}).get("io.notty.service-abi")!r}'),
                               why='The paired workload broker requires a service image with the matching interface.',
                               next_steps=(f'Inspect the image: docker image inspect {shlex.quote(reference)}',
                                           f'Provide a trusted service image built for io.notty.service-abi={SERVICE_ABI}, then retry.'),
                               expected='The service image implements the required ABI and passes inspection.')
    return image['Id']


def _snapshot_manager(directory):
    """Freeze the watchdog before any workload code can modify a DEV checkout."""
    target = directory / 'manager'
    repository = Path(__file__).resolve().parents[2]
    files = {'scripts/nosh-pair.py': (repository / 'scripts/nosh-pair.py').read_bytes(),
             'scripts/nosh-tool-policy.py': (repository / 'scripts/nosh-tool-policy.py').read_bytes(),
             'lib/nosh/runtime_pair.py': Path(__file__).read_bytes(), 'lib/nosh/__init__.py': b''}
    for relative in ('scripts/codex-state.py', 'lib/nosh/codex_launch.py', 'lib/nosh/inspection.py', 'lib/nosh/guard_paths.py',
                     'lib/nosh/codex_resources.py', 'lib/nosh/diagnostics.py', 'lib/nosh/maintenance.py',
                     'lib/nosh/codex_profile.py', 'lib/nosh/codex_monitor.py', 'lib/nosh/codex_lock.py',
                     'lib/nosh/setup/mounts.py', 'config/codex-resources.json'):
        files[relative] = (repository / relative).read_bytes()
    files['lib/nosh/setup/__init__.py'] = b''
    for relative, content in files.items():
        destination = target / relative
        _safe_path(destination.parent, create=True)
        temporary = destination.with_name('.' + destination.name + '-' + uuid.uuid4().hex)
        descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o500)
        with os.fdopen(descriptor, 'wb') as stream:
            stream.write(content)
        os.replace(temporary, destination)
    return target / 'scripts/nosh-pair.py'


@lru_cache(maxsize=2)
def _helper(name):
    filename = Path(__file__).resolve().parents[2] / 'scripts' / (name + '.py')
    specification = importlib.util.spec_from_file_location(name.replace('-', '_'), filename)
    module = importlib.util.module_from_spec(specification)
    specification.loader.exec_module(module)
    return module


def split_launch(argv):
    """Extract the existing planned Docker command, without evaluating shell text."""
    argv = list(argv)
    if argv[:2] != ['docker', 'run'] or SERVICE_MARKER not in argv:
        raise ValueError('an isolated pair requires a planned Docker service launch')
    marker = argv.index(SERVICE_MARKER)
    if marker < 4 or argv[marker - 1] != 'node' or argv[marker + 1] != '--services':
        raise ValueError('invalid service launch command')
    selection = argv[marker + 2].split(',')
    if not selection or len(set(selection)) != len(selection) or any(s not in ('collab', 'notty-mcp') for s in selection):
        raise ValueError('invalid service selection')
    if argv[marker + 3] != '--':
        raise ValueError('missing service command separator')
    options = argv[2:marker - 2]
    if '--name' not in options:
        raise ValueError('isolated service launches require a container name')
    name = options[options.index('--name') + 1]
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]*', name):
        raise ValueError('invalid container name')
    return options, argv[marker - 2], selection, argv[marker + 4:], name


def _workload_mount(option, value, workspace, directory, *, audit=False, resource_profile=None,
                    resources=(), projection=()):
    if option == '--mount':
        fields = {}
        for part in value.split(','):
            key, _, item = part.partition('=')
            key = {'src': 'source', 'dst': 'target', 'destination': 'target', 'ro': 'readonly'}.get(key, key)
            if key in fields or key not in ('type', 'source', 'target', 'readonly'):
                raise ValueError('unsupported or duplicate workload mount option')
            fields[key] = item
        if fields.get('type') != 'bind' or fields.get('readonly', '') not in ('', 'true'):
            raise ValueError('service pairs accept only ordinary bind mounts')
        source, target = fields.get('source', ''), fields.get('target', '')
        readonly = 'readonly' in fields
    else:
        fields = value.split(':')
        if len(fields) not in (2, 3) or (len(fields) == 3 and fields[2] not in ('ro', 'rw')):
            raise ValueError('service pairs accept only explicit source:target[:ro|rw] mounts')
        source, target = fields[:2]
        readonly = len(fields) == 3 and fields[2] == 'ro'
    if not source.startswith('/') or not target.startswith('/') or any(c in source + target for c in ',\n\r\0'):
        raise ValueError('workload mounts require absolute safe paths')
    source_path = Path(source).resolve()
    target_path = Path(os.path.normpath(target))
    private_root = directory.parent
    if private_root == source_path or private_root.is_relative_to(source_path) or source_path.is_relative_to(private_root):
        raise ValueError('workload mount would expose the private service state')
    # These are replaced by service-only state; never carry old auth mounts.
    if target_path == Path('/var/lib/notty-auth'):
        return None
    home = Path.home()
    if audit and source_path == home / '.nosh/audit.sock' and target_path == Path('/run/nosh-audit.sock') and readonly:
        metadata = source_path.lstat()
        if (source_path != Path(source) or not stat.S_ISSOCK(metadata.st_mode)
                or metadata.st_uid != os.getuid() or stat.S_IMODE(metadata.st_mode) != 0o600):
            raise ValueError('QEMU audit socket must be canonical, owned by this user, and mode 0600')
        return f'type=bind,src={source_path},dst={target_path},readonly'
    blocked = tuple(Path(path) for path in ('/proc', '/sys', '/dev', '/run', '/var/run', '/var/lib/docker', '/var/lib/containerd'))
    protected_targets = (*blocked, Path('/app'), Path('/var/lib/notty'))
    projected = (str(source_path), str(target_path), 'ro' if readonly else 'rw') in projection
    if any(source_path == root or source_path.is_relative_to(root) for root in blocked):
        if not projected:
            raise ValueError('host process, device, and runtime mounts are forbidden in a service pair')
    if target_path == Path('/') or any(target_path == root or target_path.is_relative_to(root) for root in protected_targets):
        raise ValueError('workload mount target overlaps runtime or protected application paths')
    allowed = [workspace, *(home / suffix for suffix in
        ('.claude', '.claude.json', '.gemini')),
        *(home / preset.relative_path for preset in HOST_MOUNT_PRESETS)]
    approved_resource = any(source_path == Path(entry['source'])
                            and str(target_path) == entry['target']
                            and readonly == (entry['mode'] == 'ro') for entry in resources)
    if not projected and not approved_resource and not any(
            source_path == root or source_path.is_relative_to(root) for root in allowed):
        raise ValueError('workload mounts must stay in the workspace or supported user configuration directories')
    metadata = source_path.stat()
    if not stat.S_ISDIR(metadata.st_mode) and not stat.S_ISREG(metadata.st_mode):
        raise ValueError('workload mount source must be a directory or regular file')
    return f'type=bind,src={source_path},dst={target_path}' + (',readonly' if readonly else '')


def _qemu_projection(options):
    marker = 'NOSH_CODEX_QEMU_PROJECTION=/run/nosh-codex-projection.json'
    if marker not in options:
        return ()
    path = Path('/run/nosh-codex-projection.json')
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(descriptor) as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1
                or stat.S_IMODE(info.st_mode) != 0o644 or info.st_size > 1024 * 1024):
            raise ValueError('invalid host-controlled QEMU Codex projection')
        value = json.load(stream)
    if (not isinstance(value, dict) or set(value) != {'version', 'generation', 'mounts'}
            or value['version'] != 1 or not re.fullmatch('[a-f0-9]{64}', str(value['generation']))
            or 'NOSH_CODEX_INPUT_GENERATION=' + value['generation'] not in options
            or not isinstance(value['mounts'], list)):
        raise ValueError('invalid QEMU Codex projection generation')
    result = []
    for entry in value['mounts']:
        if not isinstance(entry, dict) or set(entry) != {'source', 'target', 'mode', 'required'}:
            raise ValueError('invalid QEMU Codex projection mount')
        source, target, mode = entry['source'], entry['target'], entry['mode']
        if (not isinstance(source, str) or not isinstance(target, str)
                or not source.startswith('/') or not target.startswith('/')
                or Path(source).resolve() != Path(source) or os.path.normpath(target) != target
                or any(c in source + target for c in ':,\n\r\0')
                or mode not in ('ro', 'rw') or entry['required'] is not True):
            raise ValueError('invalid QEMU Codex projection path')
        allowed = (source == '/run/nosh-codex-state' and mode == 'rw') or (
            source.startswith('/run/nosh-codex-inputs/') and mode == 'ro') or (
            re.fullmatch('/run/nosh-codex-assets/[0-9]+', source) is not None)
        if not allowed:
            raise ValueError('QEMU projection source is outside its scoped exports')
        result.append((source, target, mode))
    if len({entry[1] for entry in result}) != len(result):
        raise ValueError('duplicate QEMU Codex projection destination')
    return tuple(result)


def build_plan(argv, workspace, directory, *, workload_image, service_image, pair_id):
    workspace = Path(workspace).resolve()
    options, _, services, command, name = split_launch(argv)
    normalized = []
    for option in options:
        key, separator, value = option.partition('=')
        if separator and key in ('--env', '--mount', '--volume', '--network', '--publish',
                                  '--user', '--name', '--workdir', '--hostname', '--label', '--group-add'):
            normalized.extend((key, value))
        else:
            normalized.append(option)
    options = normalized
    audit = 'io.notty.audit.transport=ssh-streamlocal-v1' in options and 'NOSH_AUDIT_SOCKET=/run/nosh-audit.sock' in options
    manifest = codex_launch.manifest(argv, workspace)
    resource_profile = Path(manifest['codex']) if manifest else None
    projection = _qemu_projection(options)
    workload_options, publications = [], []
    service_environment = {}
    audit_mount = None
    service_network = 'bridge'
    index = 0
    value_options = {'--name', '--hostname', '--workdir', '-w', '--label', '--mount', '-v', '--volume',
                     '-e', '--env', '--network', '--user', '-u', '--group-add'}
    while index < len(options):
        option = options[index]
        if option in ('--rm', '--detach', '-d', '--init'):
            index += 1
            continue
        if option in ('--privileged', '--pid', '--ipc', '--cap-add', '--entrypoint', '--env-file', '--volumes-from') or option.startswith(
                ('--privileged=', '--pid=', '--ipc=', '--cap-add=', '--entrypoint=', '--env-file=', '--volumes-from=')):
            raise ValueError(f'isolated service pairs do not accept {option}')
        if option == '-P' or option == '--publish-all':
            raise ValueError('service pairs require explicit port publications')
        if option in ('-p', '--publish'):
            if index + 1 >= len(options):
                raise ValueError('publication requires a value')
            publications.extend((option, options[index + 1]))
            index += 2
            continue
        if option in value_options:
            if index + 1 >= len(options):
                raise ValueError(f'{option} requires a value')
            value = options[index + 1]
            index += 2
            if option in ('--user', '-u'):
                continue
            if option in ('-e', '--env'):
                key, separator, setting = value.partition('=')
                if not separator:
                    raise ValueError('pair environments require explicit key=value entries')
                if key in ('NOTTY_MCP_ALLOWED_TOOLS', 'NOTTY_PUBLIC_ORIGIN', 'NOTTY_PUBLIC_HOST',
                           'NOTTY_MCP_SPAWN_OTP_TTL_SECONDS', 'NOTTY_COLLAB_UNSANDBOXED',
                           'NOTTY_AGENTS_CONFIG', 'CODEX_BIN', 'AGY_BIN', 'CLAUDE_BIN',
                           'CURL_BIN', 'TMUX_BIN', 'OLLAMA_HOST', 'PORT'):
                    if key == 'OLLAMA_HOST':
                        endpoint = urlsplit(setting if '://' in setting else 'http://' + setting)
                        if (endpoint.scheme not in ('http', 'https') or not endpoint.hostname
                                or endpoint.username or endpoint.password or endpoint.query or endpoint.fragment
                                or endpoint.path not in ('', '/')):
                            raise ValueError('OLLAMA_HOST must be an HTTP(S) origin without credentials')
                    service_environment[key] = setting
                    if key in ('OLLAMA_HOST', 'CODEX_BIN', 'AGY_BIN', 'CLAUDE_BIN', 'CURL_BIN', 'TMUX_BIN'):
                        workload_options.extend((option, value))
                    continue
                if key.startswith('NOSH_AUDIT_'):
                    if not audit or key not in ('NOSH_AUDIT_SOCKET', 'NOSH_AUDIT_RUN_ID',
                                               'NOSH_AUDIT_WORKSPACE_KEY', 'NOSH_AUDIT_REQUIRED'):
                        raise ValueError('unsupported service audit environment')
                    service_environment[key] = setting
                if key.startswith(('NOTTY_', 'NOSH_PAIR_')) or key in (
                        'AUTHORIZATION', 'HTTP_AUTHORIZATION', 'MCP_BEARER_TOKEN', 'MCP_TOKEN',
                        'MCP_SPAWN_OTP', 'SPAWN_OTP', 'COLLAB_AGENT_SPAWN_OTP'):
                    continue
            if option == '--network' and (value == 'host' or value.startswith('container:')):
                raise ValueError('service pairs require private network namespaces')
            if option == '--network' and value == 'none':
                service_network = 'none'
            if option in ('-v', '--volume', '--mount'):
                mount = _workload_mount(option, value, workspace, directory, audit=audit,
                                        resources=manifest['resources'] if manifest else (), projection=projection)
                if mount is None:
                    continue
                if ',dst=/run/nosh-audit.sock,' in mount:
                    audit_mount = str(Path.home() / '.nosh/audit.sock')
                workload_options.extend(('--mount', mount))
                continue
            workload_options.extend((option, value))
            continue
        if option not in ('-i', '-t', '-it', '--interactive', '--tty', '--read-only'):
            raise ValueError(f'unsupported Docker option for an isolated service pair: {option}')
        workload_options.append(option)
        index += 1
    user = f'{os.getuid()}:{os.getgid()}'
    shared = ['--init', '--user', user, '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges:true']
    labels = ['--label', LABEL + 'id=' + pair_id, '--label', LABEL + 'workspace=' + str(workspace)]
    paths = {'state': str(directory / 'state'),
             **{key: str(directory / 'runtime' / pair_id / key) for key in ('broker', 'collab', 'client')}}
    workload = ['docker', 'create', *workload_options, *shared, *labels,
                '--label', LABEL + 'role=workload', '--label', LABEL + 'service=' + name + '-services',
                '--mount', f'type=bind,src={paths["broker"]},dst=/run/notty-workload',
                '--mount', f'type=bind,src={paths["collab"]},dst=/run/notty-collab,readonly',
                '--mount', f'type=bind,src={paths["client"]},dst=/run/notty-client,readonly',
                '--env', 'COLLAB_CREDENTIAL_FILE=/run/notty-client/credential.json',
                '--env', 'NOSH_PAIR_READY_FILE=/run/notty-client/ready.json',
                '--env', 'NOSH_PAIR_ID=' + pair_id, workload_image,
                'node', BROKER, '--socket', '/run/notty-workload/broker.sock', '--', *command]
    service_mounts = {'/var/lib/notty': {'source': paths['state'], 'writable': True},
                      '/run/notty-workload': {'source': paths['broker'], 'writable': False},
                      '/run/notty-collab': {'source': paths['collab'], 'writable': True},
                      '/run/notty-client': {'source': paths['client'], 'writable': True}}
    if audit:
        if not audit_mount or service_environment.get('NOSH_AUDIT_REQUIRED') != 'true':
            raise ValueError('required QEMU audit transport is incomplete')
        service_mounts['/run/nosh-audit.sock'] = {'source': audit_mount, 'writable': False}
    service = ['docker', 'create', '--name', name + '-services', *shared, *labels,
               '--label', LABEL + 'role=service', '--read-only', '--network', service_network,
               '--tmpfs', '/tmp:rw,nosuid,nodev,noexec,size=67108864', *publications,
               '--workdir', '/app']
    for target, value in service_mounts.items():
        service.extend(('--mount', f'type=bind,src={value["source"]},dst={target}' +
                        ('' if value['writable'] else ',readonly')))
    for key, value in {'NOTTY_ISOLATED_SERVICE': 'true', 'NOTTY_SERVICE_STATE_DIR': '/var/lib/notty',
                       'NOTTY_AUTH_STATE_DIR': '/var/lib/notty/auth', 'NOTTY_WORKDIR': str(workspace),
                       'NOTTY_WORKLOAD_BROKER_SOCKET': '/run/notty-workload/broker.sock',
                       'NOTTY_COLLAB_SOCKET': '/run/notty-collab/mcp.sock', 'NOSH_PAIR_ID': pair_id,
                       **service_environment}.items():
        service.extend(('--env', key + '=' + value))
    service.extend((service_image, 'node', SERVICE_MARKER, '--services', ','.join(services), '--'))
    return {'workload': workload, 'service': service, 'serviceMounts': service_mounts,
            'name': name, 'services': services, 'paths': paths,
            'resourceProfile': str(resource_profile) if resource_profile else None,
            'resourcePolicy': manifest, 'resourceProjection': projection}


def _workload_spec(command):
    image_index = next(index for index, value in enumerate(command) if IMAGE_ID.fullmatch(value))
    options = command[2:image_index]
    spec = {'Env': [], 'Labels': {}, 'HostConfig': {'Binds': []}}
    preserved = []
    index = 0
    while index < len(options):
        option = options[index]
        if option in ('--init', '-i', '-t', '-it', '--interactive', '--tty'):
            preserved.append(option)
            index += 1
            continue
        if option == '--read-only':
            spec['HostConfig']['ReadonlyRootfs'] = True
            index += 1
            continue
        value = options[index + 1]
        index += 2
        if option == '--mount':
            fields = dict((part.split('=', 1) + [''])[:2] for part in value.split(','))
            spec['HostConfig']['Binds'].append(f'{fields["src"]}:{fields["dst"]}:' + ('ro' if 'readonly' in fields else 'rw'))
        elif option in ('--env', '-e'):
            spec['Env'].append(value)
        elif option == '--label':
            key, setting = value.split('=', 1)
            spec['Labels'][key] = setting
        elif option == '--user':
            spec['User'] = value
        elif option == '--cap-drop':
            spec['HostConfig']['CapDrop'] = [value]
        elif option == '--security-opt':
            spec['HostConfig'].setdefault('SecurityOpt', []).append(value)
        else:
            preserved.extend((option, value))
            if option == '--network':
                spec['HostConfig']['NetworkMode'] = value
    return spec, preserved, command[image_index], command[image_index + 1:]


def _bind_map(binds):
    return {parts[1]: {'source': parts[0], 'writable': parts[2] == 'rw'}
            for parts in (value.split(':') for value in binds)}


def _apply_workload_policy(plan, workspace, *, tool_mode=None, run=subprocess.run):
    spec, options, image, command = _workload_spec(plan['workload'])
    if plan['resourceProfile']:
        expected = codex_launch.manifest(plan['workload'], workspace)
        codex_profile.validate_binds(expected, spec['HostConfig']['Binds'])
        actual = set(spec['HostConfig']['Binds'])
        if any(f'{item["source"]}:{item["target"]}:{item["mode"]}' not in actual for item in expected['resources']):
            raise ValueError('Codex resource policy mounts are incomplete')
    if plan.get('resourceProjection'):
        actual = set(spec['HostConfig']['Binds'])
        if any(':'.join(entry) not in actual for entry in plan['resourceProjection']):
            raise ValueError('QEMU Codex projection mounts are incomplete')
    policy = _helper('nosh-tool-policy')
    phase = spec['Labels'].get('io.notty.setup.workload', spec['Labels'].get('io.notty.guard.workload', 'dev'))
    spec['Labels']['io.notty.guard.workload'] = phase
    store = policy.Store()
    if not store.load(workspace, phase):
        if tool_mode:
            raise ValueError('No applied environment policy; provide an approved policy before using --tool-mode')
        plan['workloadMounts'] = _bind_map(spec['HostConfig']['Binds'])
        if plan['resourceProfile'] or plan.get('resourceProjection'):
            config = json.loads(_docker(['image', 'inspect', image], run=run))[0].get('Config') or {}
            codex_launch._gate_environment([*(config.get('Env') or []), *spec['Env']])
            image_index = plan['workload'].index(image)
            plan['workload'] = [*plan['workload'][:image_index], '--no-healthcheck',
                                '--tmpfs', '/run:rw,nosuid,nodev,noexec,size=67108864,mode=0755',
                                '--label', codex_launch.GATE_LABEL + '=1', '--entrypoint', '/bin/sh',
                                image, '-c', codex_launch.GATE_SCRIPT, 'nosh-resource-gate', *command]
            return policy
        return None
    pair_targets = {'/run/notty-workload', '/run/notty-collab', '/run/notty-client'}
    pair_binds = [value for value in spec['HostConfig']['Binds'] if value.split(':')[1] in pair_targets]
    spec['HostConfig']['Binds'] = [value for value in spec['HostConfig']['Binds'] if value not in pair_binds]
    image_config = json.loads(_docker(['image', 'inspect', image], run=run))[0].get('Config') or {}
    spec['Env'] = [*(image_config.get('Env') or []), *spec['Env']]
    spec = policy.adapt_spec(spec, workspace, tool_mode, store)
    host = spec['HostConfig']
    host['Binds'].extend(pair_binds)
    spec['Labels'][policy.LABEL + 'mount-digest'] = policy.digest(policy.encoded(sorted(host['Binds'])))
    create = ['docker', 'create', *options, '--no-healthcheck', '--read-only', '--cap-drop', 'ALL',
              '--security-opt', 'no-new-privileges:true', '--user', spec['User'],
              '--pids-limit', str(host['PidsLimit']), '--entrypoint', '/bin/sh']
    for value in host['Binds']:
        create.extend(('--volume', value))
    for value in spec['Env']:
        create.extend(('--env', value))
    for key, value in spec['Labels'].items():
        create.extend(('--label', key + '=' + value))
    for key, value in host['Tmpfs'].items():
        create.extend(('--tmpfs', key + ':' + value))
    gate = 'while [ ! -f /run/nosh-tool-policy-ready ]; do /bin/sleep 0.1; done; exec "$@"'
    create.extend((image, '-c', gate, 'nosh-policy-gate', *command))
    plan['workload'] = create
    plan['workloadMounts'] = _bind_map(host['Binds'])
    plan['toolPolicy'] = {'mode': spec['Labels'][policy.LABEL + 'mode'],
                          'revision': spec['Labels'][policy.LABEL + 'revision'],
                          'pairMounts': _bind_map(pair_binds)}
    return policy


SESSION_LABEL = LABEL + 'session=dev'
TERMINAL_ENV = {'TERM', 'COLORTERM', 'TERM_PROGRAM', 'TERM_PROGRAM_VERSION', 'NOSH_CALLER_TERM'}


def launch_fingerprint(argv, tool_mode=None):
    values = list(argv)
    options, reference, services, command, _ = split_launch(values)
    if SESSION_LABEL in options:
        stable = []
        index = 0
        while index < len(options):
            raw = options[index]
            flag, separator, value = raw.partition('=')
            if flag in ('-t', '--tty', '-i', '--interactive', '-it', '-d', '--detach'):
                index += 1
                continue
            if flag in codex_launch.VALUE_OPTIONS and not separator:
                index += 1
                value = options[index]
            if flag not in ('--env', '-e') or value.partition('=')[0] not in TERMINAL_ENV:
                stable.append(raw)
                if flag in codex_launch.VALUE_OPTIONS and not separator:
                    stable.append(value)
            index += 1
        values = ['docker', 'run', *stable, reference, 'node', SERVICE_MARKER,
                  '--services', ','.join(services), '--', *command]
    return hashlib.sha256(json.dumps([values, tool_mode], separators=(',', ':')).encode()).hexdigest()


def _recreate_required(record, detail):
    return LaunchDiagnostic('Pair launch configuration changed', found=[detail],
        why='The existing containers retain their original image, mounts, and security configuration.',
        next_steps=['Preserve any files needed from the container writable layers.',
                    shlex.join(['nosh', 'rm', '--name', record['name'], '--workdir', record['workspace']]),
                    shlex.join(['nosh', 'start', '--workdir', record['workspace']])],
        expected='Explicit recreation uses the selected configuration; persistent service state is retained.')


def check_launch(record, argv, tool_mode=None):
    if record.get('launchFingerprint') != launch_fingerprint(argv, tool_mode):
        raise _recreate_required(record, 'Persistent launch arguments differ from the registered pair.')


def _cleanup_required(record):
    return LaunchDiagnostic('Pair startup requires cleanup',
        found=[f'Pair: {record["pairId"]}; status: {record.get("status")}; pending create: {record.get("pendingRole")}'],
        why='A previous startup did not establish a complete, running pair. Its runtime state has been preserved.',
        next_steps=['Check docker info if the daemon was unavailable.',
                    shlex.join(['nosh', 'rm', '--name', record['name'], '--workdir', record['workspace']]),
                    shlex.join(['nosh', 'start', '--workdir', record['workspace']])],
        expected='Cleanup confirms the transaction containers are absent before another launch.')


def _reconcile_creation(record, *, run=subprocess.run):
    """Resolve a lost create response by unique transaction labels, never names."""
    rows = _docker(['container', 'ls', '--all', '--no-trunc', '--filter',
                    'label=' + LABEL + 'id=' + record['pairId'], '--format', '{{json .}}'], run=run)
    found = {}
    for line in rows.splitlines():
        if not line.strip():
            continue
        row = json.loads(line)
        identity = row.get('ID') if isinstance(row, dict) else None
        if not isinstance(identity, str) or not CONTAINER_ID.fullmatch(identity):
            raise ValueError('Docker returned an invalid transaction container identity')
        item = _inspect(identity, run=run)
        labels = (item.get('Config') or {}).get('Labels') or {}
        role = labels.get(LABEL + 'role')
        if (labels.get(LABEL + 'id') != record['pairId']
                or labels.get(LABEL + 'workspace') != record['workspace']
                or role not in ('workload', 'service') or role in found
                or item.get('Image') != record[role + 'ImageId']
                or record.get(role + 'Id') not in (None, identity)):
            raise ValueError('Docker transaction labels or immutable identities do not match; containers were preserved')
        found[role] = identity
    for role, identity in found.items():
        record[role + 'Id'] = identity
    if record.get('pendingRole') in found:
        record['pendingRole'] = None
    return found


def _collect_failure(error, record, *, run=subprocess.run):
    diagnostic = describe(error, operation='Paired startup failed')
    for role in ('workload', 'service'):
        identity = record.get(role + 'Id')
        if not identity:
            continue
        try:
            state = _inspect(identity, run=run).get('State') or {}
            diagnostic.found.append(f'{role} {identity}: status={state.get("Status")}, exit={state.get("ExitCode")}, OOM={state.get("OOMKilled")}')
            diagnostic.found.extend(_startup_logs(identity, run=run).splitlines()[-40:])
        except (OSError, ValueError, subprocess.SubprocessError) as evidence_error:
            diagnostic.found.append('Startup evidence unavailable: ' + str(evidence_error))
    return diagnostic


def _failed_creation(error, record, directory, *, run=subprocess.run):
    # Reconciliation happens even when create produced no valid CLI response.
    uncertain = False
    verified = {}
    try:
        verified = _reconcile_creation(record, run=run)
        uncertain = bool(record.get('pendingRole'))
    except (OSError, ValueError, subprocess.SubprocessError) as reconciliation_error:
        uncertain = True
        reconciliation_detail = str(reconciliation_error)
    diagnostic = _collect_failure(error, record, run=run)
    if uncertain:
        diagnostic.found.append('Creation outcome remains unknown; runtime state retained. ' +
                                locals().get('reconciliation_detail', 'The pending create has no confirmed result.'))
    failures = []
    for role in ('service', 'workload'):
        identity = verified.get(role)
        if not identity:
            continue
        try:
            _docker(['rm', '--force', identity], run=run)
        except (OSError, ValueError, subprocess.SubprocessError) as cleanup_error:
            failures.append(str(cleanup_error))
    if not uncertain and not failures:
        try:
            if _reconcile_creation(record, run=run):
                raise ValueError('Transaction containers remain after removal')
            _remove_runtime(directory, record['pairId'])
            (directory / 'pair.json').unlink(missing_ok=True)
        except (OSError, ValueError, subprocess.SubprocessError) as cleanup_error:
            failures.append(str(cleanup_error))
    if uncertain or failures:
        diagnostic.found.extend('Cleanup incomplete: ' + failure for failure in failures)
        record['status'] = 'cleanup-pending'
        try:
            _write_record(directory, record)
        except (OSError, ValueError) as save_error:
            diagnostic.found.append('Could not update the retained startup record: ' + str(save_error))
        diagnostic.next_steps = _cleanup_required(record).next_steps
    else:
        diagnostic.found.append('Created containers removed; persistent service state preserved.')
        if not diagnostic.next_steps or diagnostic.next_steps == ['nosh status --no-prompt']:
            diagnostic.next_steps = ['Resolve the startup error above, then retry nosh.']
    diagnostic.expected = 'The workload stays running and its live mounts pass verification.'
    return diagnostic


def _profile_lease(manifest, name, *, monitor, run):
    if not manifest:
        return None
    if not monitor or run is not subprocess.run:
        raise ValueError('Codex profile policy requires the host lifetime monitor')
    return _helper('codex-state').ProfileLock(manifest['codex'], name)


def _activate(record, directory, *, run=subprocess.run):
    for role in ('workload', 'service'):
        _docker(['start', record[role + 'Id']], run=run)
    validate_pair(record, run=run)
    item = _inspect(record['workloadId'], run=run)
    labels = (item.get('Config') or {}).get('Labels') or {}
    if record.get('toolPolicy') or labels.get(codex_launch.GATE_LABEL) == '1':
        # Docker exec is routed through the same daemon/runner as inspection.
        codex_launch.release_container(record['workloadId'],
            lambda *arguments: _docker(list(arguments), run=run))
    auth_status = _docker(['exec', record['serviceId'], 'node', '/app/scripts/auth-state-cli.mjs', 'init'], run=run)
    if auth_status.strip():
        print(safe(auth_status.strip()), file=sys.stderr, flush=True)
    ready = Path(record['serviceMounts']['/run/notty-client']['source']) / 'ready.json'
    deadline = time.monotonic() + 30
    while True:
        try:
            marker = json.loads(ready.read_text())
        except (FileNotFoundError, ValueError):
            marker = {}
        if isinstance(marker, dict) and marker.get('pairId') == record['pairId'] and marker.get('ready') is True:
            break
        validate_pair(record, run=run)
        if time.monotonic() >= deadline:
            raise ValueError('isolated services did not become ready; workload was not released')
        time.sleep(0.1)
    validate_pair(record, run=run)
    record['status'] = 'running'
    _write_record(directory, record)


def _start_monitor(record, manager, lease, *, monitor, run):
    if monitor and run is subprocess.run:
        subprocess.Popen([sys.executable, '-I', '-S', str(manager), 'watch', '--name', record['name'],
                          '--pair-id', record['pairId'], '--activation-id', record['activationId']],
                         stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL, start_new_session=True, close_fds=True,
                         pass_fds=(lease.fd,) if lease else ())


def _clear_stopped_runtime(record):
    """Remove known stale endpoints only; keep credentials, state and bind roots."""
    entries = (('/run/notty-workload', 'broker.sock', stat.S_ISSOCK),
               ('/run/notty-collab', 'mcp.sock', stat.S_ISSOCK),
               ('/run/notty-client', 'ready.json', stat.S_ISREG))
    opened = []
    try:
        # Validate every endpoint before changing any of them.
        for target, filename, expected_type in entries:
            source = Path(record['serviceMounts'][target]['source'])
            _safe_path(source)
            descriptor = os.open(source, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            opened.append((descriptor, filename))
            try:
                metadata = os.stat(filename, dir_fd=descriptor, follow_symlinks=False)
            except FileNotFoundError:
                continue
            if not expected_type(metadata.st_mode) or metadata.st_uid != os.getuid() or metadata.st_nlink != 1:
                raise ValueError(f'Unsafe stale runtime endpoint: {source / filename}; it was preserved')
        for descriptor, filename in opened:
            try:
                os.unlink(filename, dir_fd=descriptor)
            except FileNotFoundError:
                pass
    finally:
        for descriptor, _ in opened:
            os.close(descriptor)


def _restart_pair(record, directory, *, run, monitor):
    if record.get('inspectionId'):
        raise _recreate_required(record, 'The previous HTTP inspection session ended. A fresh workload is needed to mount the new audit socket and trust bundle.')
    validate_pair(record, run=run, require_running=False)
    states = {role: _inspect(record[role + 'Id'], run=run).get('State') or {}
              for role in ('workload', 'service')}
    if any(state.get('Running') or state.get('Restarting') or state.get('Paused')
           for state in states.values()):
        raise LaunchDiagnostic('Pair is only partially running' if not all(state.get('Running') for state in states.values()) else 'Previous pair activation is incomplete',
            found=[f'{role}: {state.get("Status", "running" if state.get("Running") else "stopped")}' for role, state in states.items()],
            why='Nosh must stop both members before clearing runtime endpoints or restarting them.',
            next_steps=[shlex.join(['nosh', 'stop', '--name', record['name'], '--workdir', record['workspace']]),
                        shlex.join(['nosh', 'start', '--workdir', record['workspace']])],
            expected='Both containers stop and restart together; their writable layers are preserved.')
    lease = None
    try:
        lease = _profile_lease(record.get('resourcePolicy'), record['name'], monitor=monitor, run=run)
        _clear_stopped_runtime(record)
        record['activationId'] = str(uuid.uuid4())
        record['status'] = 'starting'
        _write_record(directory, record)
        manager = _snapshot_manager(directory)
        _activate(record, directory, run=run)
        _start_monitor(record, manager, lease, monitor=monitor, run=run)
        return record
    except BaseException as error:
        diagnostic = _collect_failure(error, record, run=run)
        # These are existing containers: contain them, never delete their layers.
        for role in ('service', 'workload'):
            try:
                _docker(['stop', '--time', '10', record[role + 'Id']], run=run)
            except (OSError, ValueError, subprocess.SubprocessError) as cleanup_error:
                diagnostic.found.append('Could not stop ' + role + ': ' + str(cleanup_error))
        record['status'] = 'failed'
        try:
            _write_record(directory, record)
        except (OSError, ValueError) as save_error:
            diagnostic.found.append('Could not record restart failure: ' + str(save_error))
        diagnostic.found.append('Existing containers and persistent service state were preserved.')
        if not diagnostic.next_steps or diagnostic.next_steps == ['nosh status --no-prompt']:
            diagnostic.next_steps = ['Resolve the startup error above, then retry nosh start.']
        if isinstance(error, (KeyboardInterrupt, SystemExit)):
            raise
        raise diagnostic from error
    finally:
        if lease:
            lease.close()


def start_pair(argv, workspace, *, run=subprocess.run, service_image=None, monitor=True, tool_mode=None, inspection=None):
    from nosh.maintenance import launch_reservation
    with launch_reservation(workspace):
        return _start_pair(argv, workspace, run=run, service_image=service_image, monitor=monitor, tool_mode=tool_mode, inspection=inspection)


def _start_pair(argv, workspace, *, run=subprocess.run, service_image=None, monitor=True, tool_mode=None, inspection=None):
    workspace = Path(workspace).expanduser().resolve()
    _, reference, _, _, name = split_launch(argv)
    directory = pair_directory(name=name)
    if directory == workspace or directory.is_relative_to(workspace):
        raise ValueError('private pair state must be outside the workload workspace')
    with _lock(directory), contextlib.ExitStack() as captures:
        workload_id = _image(reference, run=run)
        service_id = _image(service_image or os.environ.get('NOSH_SERVICE_IMAGE') or SERVICE_IMAGE, service=True, run=run)
        fingerprint = launch_fingerprint(argv, tool_mode)
        if (directory / 'pair.json').exists():
            record = _read_record(directory)
            if record['workspace'] != str(workspace):
                raise ValueError('pair container name belongs to another workspace')
            if record.get('status') in ('creating', 'cleanup-pending') or record.get('creationPending') or record.get('pendingRole'):
                raise _cleanup_required(record)
            present = pair_presence(record, run=run)
            if len(present) == 1:
                raise LaunchDiagnostic('Container pair is incomplete',
                    found=(f"Surviving {present[0]}: {record[present[0] + 'Id']}",),
                    why='The surviving container may contain files and was preserved.',
                    next_steps=('Preserve any needed files from its writable layer.',
                        shlex.join(['nosh', 'rm', '--name', name, '--workdir', str(workspace)]),
                        shlex.join(['nosh', 'start', '--workdir', str(workspace)])),
                    expected='Explicit removal clears the pair; start uses saved setup.')
            if present:
                if record['workloadImageId'] != workload_id or record['serviceImageId'] != service_id:
                    raise _recreate_required(record, f'Workload image: {record["workloadImageId"]} -> {workload_id}; service image: {record["serviceImageId"]} -> {service_id}')
                check_launch(record, argv, tool_mode)
                states = [_inspect(record[role + 'Id'], run=run).get('State') or {} for role in ('workload', 'service')]
                if record.get('status') == 'running' and all(
                        state.get('Running') and not state.get('Paused') and not state.get('Restarting') for state in states):
                    return validate_pair(record, run=run)
                return _restart_pair(record, directory, run=run, monitor=monitor)
            try:
                _remove_runtime(directory, record['pairId'])
                (directory / 'pair.json').unlink()
            except (OSError, ValueError) as cleanup_error:
                record['status'] = 'cleanup-pending'
                _write_record(directory, record)
                diagnostic = _cleanup_required(record)
                diagnostic.found.append('Removed-pair runtime cleanup failed: ' + str(cleanup_error))
                raise diagnostic from cleanup_error
            print('Previous containers were removed; starting fresh from saved setup.', file=sys.stderr)
        pair_id = str(uuid.uuid4())
        lease = None
        record = None
        try:
            manifest = codex_launch.manifest(argv, workspace)
            lease = _profile_lease(manifest, name, monitor=monitor, run=run)
            if manifest:
                prepared = codex_profile.policy(manifest['home'], manifest['codex'], workspace,
                                                manifest['modes'], target_home=manifest['target_home'])
                for warning in monitor_warnings(manifest['codex']):
                    print(warning, file=sys.stderr, flush=True)
                if prepared['generation'] != manifest['generation']:
                    raise ValueError('Codex inputs changed during pair preparation; plan the workload again')
            plan = build_plan(argv, workspace, directory, workload_image=workload_id,
                              service_image=service_id, pair_id=pair_id)
            _safe_path(directory / 'runtime', create=True)
            (directory / 'runtime' / pair_id).mkdir(mode=0o700)
            for value in plan['paths'].values():
                _safe_path(Path(value), create=True)
            _apply_workload_policy(plan, workspace, tool_mode=tool_mode, run=run)
            receipt = None
            if inspection:
                phase = next((v.split('=', 1)[1] for v in argv if v.startswith(('io.notty.guard.workload=', 'io.notty.setup.workload='))), 'dev')
                receipt = captures.enter_context(http_inspection.prepared(inspection, workspace, phase,
                                                                           image=workload_id, run=run))
                for mount in receipt['mounts']:
                    if mount['target'] in plan['workloadMounts']:
                        raise ValueError('inspection mount conflicts with a planned workload mount')
            manager = _snapshot_manager(directory)
            record = {'schemaVersion': 1, 'pairId': pair_id, 'activationId': str(uuid.uuid4()),
                      'workspace': str(workspace), 'name': name, 'serviceName': name + '-services',
                      'workloadId': None, 'serviceId': None, 'pendingRole': None, 'creationPending': True,
                      'workloadImageId': workload_id, 'serviceImageId': service_id,
                      'launchFingerprint': fingerprint, 'services': plan['services'],
                      'serviceMounts': plan['serviceMounts'], 'workloadMounts': plan['workloadMounts'],
                      'status': 'creating'}
            if receipt:
                record['inspectionId'] = receipt['captureId']
            if plan['resourcePolicy']:
                record['resourcePolicy'] = {key: plan['resourcePolicy'][key] for key in (
                    'version', 'home', 'codex', 'workspace', 'modes', 'target_home', 'generation')}
            if plan['resourceProjection']:
                record['resourceProjection'] = list(plan['resourceProjection'])
            if plan.get('toolPolicy'):
                record['toolPolicy'] = plan['toolPolicy']
            _write_record(directory, record)
            for role in ('workload', 'service'):
                record['pendingRole'] = role
                _write_record(directory, record)
                # Even a nonzero CLI exit can lose a successful daemon response.
                # Only an owned ID or later label reconciliation resolves creation.
                if role == 'workload' and receipt:
                    def create_inspected(options):
                        record['pendingRole'] = 'workload'
                        record['workloadId'] = None
                        _write_record(directory, record)
                        identity = _docker(['create', '--pull=never', *options, *plan['workload'][2:]], run=run).strip()
                        if not CONTAINER_ID.fullmatch(identity):
                            raise ValueError('Docker returned an invalid created workload identity')
                        record['workloadId'] = identity
                        record['pendingRole'] = None
                        _write_record(directory, record)
                        return identity
                    identity = http_inspection.create_bound(receipt, create_inspected,
                        lambda cid: _docker(['rm', cid], run=run), run=run)
                    current = http_inspection.command(['status', '--id', receipt['captureId']], run=run)
                    if current['containerId'] != identity:
                        raise ValueError('Guard inspection lost the paired workload binding')
                    record['workloadMounts'].update({m['target']: {'source': m['source'], 'writable': False}
                                                    for m in current['mounts']})
                else:
                    identity = _docker(['create', '--pull=never', *plan[role][2:]], run=run).strip()
                if not CONTAINER_ID.fullmatch(identity):
                    raise ValueError('Docker returned an invalid created container identity')
                record[role + 'Id'] = identity
                record['pendingRole'] = None
                _write_record(directory, record)
            record['creationPending'] = False
            record['status'] = 'starting'
            _write_record(directory, record)
            _activate(record, directory, run=run)
            _start_monitor(record, manager, lease, monitor=monitor, run=run)
            return PairStartRecord(record)
        except BaseException as error:
            if record is not None:
                diagnostic = _failed_creation(error, record, directory, run=run)
            else:
                diagnostic = describe(error, operation='Pair preparation failed')
                try:
                    _remove_runtime(directory, pair_id)
                except (OSError, ValueError) as cleanup_error:
                    diagnostic.found.append('Runtime cleanup incomplete: ' + str(cleanup_error))
            if isinstance(error, (KeyboardInterrupt, SystemExit)):
                raise
            raise diagnostic from error
        finally:
            if lease:
                lease.close()


def _startup_logs(identity, *, run=subprocess.run):
    command = ['docker', 'logs', '--tail', '40', identity]
    if run is not subprocess.run:
        result = run(command, capture_output=True, text=True, check=False, timeout=5)
        return ((result.stdout or '') + (result.stderr or ''))[-16384:]
    # Limit bytes while reading, not after an unbounded capture_output allocation.
    with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as process:
        data = bytearray()
        deadline = time.monotonic() + 5
        try:
            with selectors.DefaultSelector() as selector:
                selector.register(process.stdout, selectors.EVENT_READ)
                while len(data) < 16384:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0 or not selector.select(remaining):
                        break
                    chunk = os.read(process.stdout.fileno(), min(4096, 16384 - len(data)))
                    if not chunk:
                        break
                    data.extend(chunk)
        finally:
            if process.poll() is None:
                process.kill()
            process.wait()
        return data.decode('utf-8', errors='replace')


def _remove_runtime(directory, pair_id):
    """Remove only the completed generation; never traverse redirected state."""
    if not re.fullmatch(r'[a-f0-9-]{36}', pair_id):
        raise ValueError('invalid runtime generation')
    runtime = directory / 'runtime' / pair_id
    if runtime.exists():
        _safe_path(runtime)
        if not shutil.rmtree.avoids_symlink_attacks:
            raise ValueError('safe runtime cleanup is unavailable')
        shutil.rmtree(runtime)


def _same_activation(record, expected_pair_id, expected_activation_id):
    return ((not expected_pair_id or record['pairId'] == expected_pair_id)
            and (not expected_activation_id or record.get('activationId') == expected_activation_id))


def _stop_locked(record, directory, *, remove, run):
    if record.get('status') in ('creating', 'cleanup-pending') or record.get('creationPending') or record.get('pendingRole'):
        _reconcile_creation(record, run=run)
    present = pair_presence(record, run=run)
    record['status'] = 'stopping'
    _write_record(directory, record)
    failures = []
    for role in ('service', 'workload'):
        if role not in present:
            continue
        try:
            _docker(['stop', '--time', '10', record[role + 'Id']], run=run)
            if remove:
                _docker(['rm', record[role + 'Id']], run=run)
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            failures.append(str(error))
    record['status'] = 'failed' if failures else 'stopped'
    if remove and not failures:
        try:
            if _reconcile_creation(record, run=run):
                raise ValueError('Transaction containers remain after removal')
            _remove_runtime(directory, record['pairId'])
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            failures.append(str(error))
    if failures:
        record['status'] = 'cleanup-pending' if remove else 'failed'
        _write_record(directory, record)
        raise LaunchDiagnostic('Pair cleanup incomplete', found=failures,
            why='The pair record and remaining runtime state were preserved.',
            next_steps=_cleanup_required(record).next_steps,
            expected='Both transaction containers are absent and runtime cleanup completes.')
    if remove:
        (directory / 'pair.json').unlink()
    else:
        record['pendingRole'] = None
        _write_record(directory, record)
    return record


def stop_pair(*, name=None, workdir=None, remove=False, run=subprocess.run,
              expected_pair_id=None, expected_activation_id=None):
    directory = pair_directory(name=name, workdir=workdir)
    with _lock(directory):
        try:
            record = load_pair(name=name, workdir=workdir)
        except PairNotFoundError:
            if expected_pair_id:
                return None
            raise
        if not _same_activation(record, expected_pair_id, expected_activation_id):
            return None
        return _stop_locked(record, directory, remove=remove, run=run)


def watch_pair(name, *, run=subprocess.run, expected_pair_id=None, expected_activation_id=None):
    directory = pair_directory(name=name)
    while True:
        with _lock(directory):
            try:
                record = load_pair(name=name)
            except PairNotFoundError:
                return
            if expected_pair_id is None:
                expected_pair_id = record['pairId']
            if expected_activation_id is None:
                expected_activation_id = record.get('activationId')
            if not _same_activation(record, expected_pair_id, expected_activation_id) or record['status'] != 'running':
                return
            try:
                validate_pair(record, run=run)
            except (ValueError, OSError, subprocess.SubprocessError):
                # Holding the lifecycle lock prevents an older monitor from
                # containing a later activation of these same container IDs.
                try:
                    _stop_locked(record, directory, remove=False, run=run)
                except (ValueError, OSError, subprocess.SubprocessError):
                    record['status'] = 'failed'
                    try:
                        _write_record(directory, record)
                    except (ValueError, OSError):
                        pass
                return
        time.sleep(1)
