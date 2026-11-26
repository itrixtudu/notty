"""Private host settings and actions shared by Setup and image builds.

Workload settings belong exclusively to .nosh/setup.json. Existing current-version
host profiles are projected onto the retained host/audit fields when read.
A workspace identity change requires an explicitly confirmed project refresh.
Old portable profiles are not accepted.
"""
import copy
import fcntl
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shlex
import stat
import subprocess
import sys
import tempfile
from contextlib import contextmanager
from datetime import datetime, timezone

from nosh import qemu_paths
from nosh.guard_paths import checked_guard
from nosh.diagnostics import LaunchDiagnostic
from nosh.schema_changes import mismatch as schema_mismatch

REPO = Path(__file__).resolve().parents[3]
MAX_BYTES = 1024 * 1024
SCHEMA = json.loads((REPO / 'config/nosh-host-schema.json').read_text())
PROFILE_SCHEMA_VERSION = 3

def now():
    return datetime.now(timezone.utc).isoformat()


def digest(value):
    return 'sha256:' + hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode()).hexdigest()


def defaults(schema=SCHEMA):
    if schema['type'] == 'object':
        return {key: defaults(value) for key, value in schema['properties'].items()}
    return copy.deepcopy(schema['default'])


def validate(value, schema=SCHEMA, label='profile'):
    kind = schema['type']
    invalid = False
    if kind == 'object':
        if not isinstance(value, dict) or set(value) != set(schema['properties']):
            raise ValueError(label + ': missing or unknown fields')
        for key, item in value.items():
            validate(item, schema['properties'][key], label + '.' + key)
    elif kind == 'array':
        if not isinstance(value, list) or len(value) > schema['maxItems']:
            raise ValueError(label + ': invalid list')
        for item in value:
            validate(item, schema['items'], label)
        if schema.get('uniqueItems') and len(set(value)) != len(value):
            raise ValueError(label + ': duplicate list entries')
    elif kind == 'string':
        invalid = (not isinstance(value, str) or len(value) > schema['maxLength']
                   or len(value) < schema.get('minLength', 0)
                   or re.search(r'[\x00-\x1f\x7f]', value)
                   or ('pattern' in schema and not re.search(schema['pattern'], value)))
    elif kind == 'boolean':
        invalid = type(value) is not bool
    elif kind == 'integer':
        invalid = type(value) is not int or not schema['minimum'] <= value <= schema['maximum']
    if invalid or ('enum' in schema and value not in schema['enum']):
        raise ValueError(label + ': invalid value')
    return value


def private_path(path, directory=False):
    path = Path(path)
    if path.is_symlink() or path.resolve() != path.absolute():
        raise ValueError('Configuration paths must not traverse symlinks')
    info = path.stat()
    valid = stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode)
    if not valid or info.st_uid != os.getuid() or info.st_mode & 0o077 or (not directory and info.st_nlink != 1):
        raise ValueError('Configuration must be private and owned by the current user')
    return path


def private_dir(path):
    path = Path(path).absolute()
    if path.resolve() != path:
        raise ValueError('Configuration paths must not traverse symlinks')
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    return private_path(path, True)


def read_json(path, private=True, maximum=MAX_BYTES):
    path = Path(path)
    if private:
        private_path(path)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd) as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > maximum:
            raise ValueError('Expected bounded JSON file')
        data = stream.read(maximum + 1)
        if len(data.encode()) > maximum:
            raise ValueError('JSON exceeds size limit')
        return json.loads(data)


def write_json(path, value):
    path = Path(path)
    private_path(path.parent, True)
    if path.exists() or path.is_symlink():
        private_path(path)
    encoded = json.dumps(value, indent=2, ensure_ascii=False) + '\n'
    if len(encoded.encode()) > MAX_BYTES:
        raise ValueError('JSON exceeds size limit')
    fd, temporary = tempfile.mkstemp(prefix='.save-', dir=path.parent)
    try:
        with os.fdopen(fd, 'w') as stream:
            stream.write(encoded)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        Path(temporary).unlink(missing_ok=True)


@contextmanager
def profile_lock(directory):
    lock = directory / '.write-lock'
    fd = os.open(lock, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        private_path(lock)
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def workspace_identity(workdir):
    directory = Path(workdir).expanduser().resolve(strict=True)
    if not directory.is_dir():
        raise ValueError('Workspace must be a directory')
    if any(character in str(directory) for character in ('\n', '\r', ',', '\0')):
        raise ValueError('Workspace path cannot contain control characters or commas')
    info = directory.stat()
    return {'path': str(directory), 'dev': str(info.st_dev), 'ino': str(info.st_ino)}


def locations(identity):
    key = hashlib.sha256(identity['path'].encode()).hexdigest()
    config = Path(os.environ.get('XDG_CONFIG_HOME', Path.home() / '.config')) / 'nosh/repositories' / key
    state = Path(os.environ.get('XDG_STATE_HOME', Path.home() / '.local/state')) / 'nosh/repositories' / key
    for root in (config, state):
        if not root.is_absolute() or root.is_relative_to(Path(identity['path'])):
            raise ValueError('Repository configuration and state must be absolute and outside the workspace')
    if config.is_relative_to(state) or state.is_relative_to(config):
        raise ValueError('Configuration and host state directories must not overlap')
    return config, state


def initial_profile(identity):
    profile = defaults()
    root = Path(os.environ.get('XDG_CONFIG_HOME', Path.home() / '.config')) / 'nosh'
    for filename, fields in [('paths.conf', {'NOSH_GUARD_PREFIX':'guardPrefix'}),
                             ('policy-review-images.conf', {'NOSH_POLICY_TOOLING_IMAGE':'toolingImage'})]:
        source = root / filename
        if source.exists() or source.is_symlink():
            private_path(source)
            if source.stat().st_size > 65536:
                raise ValueError('Host configuration exceeds size limit')
            for line in source.read_text().splitlines():
                key, separator, value = line.partition('=')
                if separator and key in fields:
                    profile['host'][fields[key]] = value
    return validate_profile(profile)


def open_profile(workdir, create=False, rebind=False):
    identity = workspace_identity(workdir)
    config, state = locations(identity)
    if create:
        private_dir(config)
        private_dir(state)
    else:
        private_path(config, True)
        private_path(state, True)
    binding_file = state / 'binding.json'
    pending_reset = state / 'reset-pending.json'
    if pending_reset.exists() or pending_reset.is_symlink():
        raise LaunchDiagnostic('A previous workspace reset is unfinished',
                               found=(f'Pending journal: {str(pending_reset)!r}',),
                               why='Opening host settings does not authorize deleting saved state or resuming a destructive reset.',
                               next_steps=('Review an explicit project refresh: nosh refresh --project-only --workdir ' + shlex.quote(identity['path']),),
                               expected='After confirmation, refresh backs up existing settings and the pending journal, then writes current defaults while retaining evidence.')
    if binding_file.exists():
        binding = read_json(binding_file)
        if binding.get('workspace') != identity and not rebind:
            raise LaunchDiagnostic('Workspace identity changed',
                                   found=(f'Saved identity: {binding.get("workspace")!r}', f'Current identity: {identity!r}'),
                                   why='The saved host profile belongs to a different directory identity. Settings and evidence were left unchanged.',
                                   next_steps=('Review an explicit project refresh: nosh refresh --project-only --workdir ' + shlex.quote(identity['path']),),
                                   expected='A confirmed refresh backs up the old settings, resets this workspace configuration, and records its current identity without deleting evidence.')
        if binding.get('launcher') != str(REPO / 'scripts/nosh.sh') and not rebind:
            raise ValueError('Profile belongs to a different Nosh installation; export/import explicitly')
    elif create and not (config / 'profile.json').exists():
        binding = {'workspace': identity, 'launcher': str(REPO / 'scripts/nosh.sh'), 'scripts': str(REPO / 'scripts')}
        write_json(binding_file, binding)
    else:
        raise ValueError('Missing workspace binding; refusing to adopt existing profile')
    if create and not (config / 'profile.json').exists():
        with profile_lock(config):
            if not (config / 'profile.json').exists():
                profile = initial_profile(identity)
                write_json(config / 'profile.json', {'kind':'NoshRepositoryProfile',
                                                      'schemaVersion':PROFILE_SCHEMA_VERSION,
                                                      'revision':1, 'profile':profile})
    return config, state, binding, load_profile(config)


def helper(name):
    if name == 'nosh-review-network':
        from nosh import review_network
        return review_network
    spec = importlib.util.spec_from_file_location(name.replace('-', '_'), REPO / 'scripts' / (name + '.py'))
    module = importlib.util.module_from_spec(spec)
    # The launcher uses -I -S. Allow bundled library imports while loading a
    # helper, without adding the caller's workspace or honoring PYTHONPATH.
    original_path = sys.path[:]
    try:
        sys.path.insert(0, str(REPO / 'lib'))
        spec.loader.exec_module(module)
    finally:
        sys.path[:] = original_path
    return module


def qemu_status(workspace):
    """Inspect the existing persistent VM; this command never starts it."""
    try:
        result = subprocess.run(['bash', str(REPO / 'scripts/nosh-qemu.sh'), 'status',
                                 '--workdir', str(workspace)], capture_output=True, text=True, timeout=5)
        value = json.loads(result.stdout) if result.returncode == 0 else {}
        return value if isinstance(value, dict) else {'status': 'unknown'}
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return {'status': 'unknown'}


def qemu_audit_status(workspace):
    """Query this workspace's live or retained user-owned QEMU audit ledger."""
    try:
        result = subprocess.run([
            'bash', str(REPO / 'scripts/nosh-qemu.sh'), 'audit', 'status',
            '--workdir', str(workspace), '--json',
        ], capture_output=True, text=True, timeout=15)
        value = json.loads(result.stdout) if result.stdout.strip() else None
        if isinstance(value, dict):
            return {**value, 'required': True, 'backend': 'qemu'}
        if 'no QEMU audit run exists for workspace' in result.stderr:
            return {
                'required': True,
                'available': True,
                'healthy': True,
                'eventCount': 0,
                'sessionCount': 0,
                'lastSequence': '0',
                'backend': 'qemu',
                'detail': 'No persistent-QEMU audit run exists yet; startup creates one.',
            }
        return {
            'required': True,
            'available': False,
            'healthy': False,
            'backend': 'qemu',
            'detail': 'Persistent-QEMU audit status failed or retained evidence is unsafe.',
        }
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return {
            'required': True,
            'available': False,
            'healthy': False,
            'backend': 'qemu',
            'detail': 'Persistent-QEMU audit status could not be verified.',
        }


def save_profile(workdir, profile, expected):
    """Save settings only, refusing to overwrite a concurrently edited revision."""
    validate_profile(profile)
    config, _, _, _ = open_profile(workdir)
    with profile_lock(config):
        current = load_profile(config)
        if current != expected:
            raise ValueError('Profile changed elsewhere. Reload before saving; your edits have been retained.')
        with qemu_paths.guard_state_root_change(workdir, current['profile']['host']['qemuStateDir'],
                                               profile['host']['qemuStateDir']):
            document = {**current, 'revision': current['revision'] + 1, 'profile': copy.deepcopy(profile)}
            write_json(config / 'profile.json', document)
    return document


def validate_profile(value):
    validate(value)
    host = value['host']
    for name, label in (('qemuRuntimeDir', 'QEMU runtime directory'),
                        ('qemuStateDir', 'QEMU persistent directory')):
        qemu_paths.validate_setting(host[name], label)
    if any(part in ('.', '..') for part in host['guardPrefix'].split('/')):
        raise ValueError('Use a normalized Guard prefix')
    path = host['containerBuildPolicy']['qemuPreparedImage']
    if path and (not Path(path).is_absolute() or '..' in Path(path).parts):
        raise ValueError('Use normalized absolute container build host paths')
    if not value['settings']['environments']:
        raise ValueError('Select at least one execution environment')
    return value


def load_profile(config):
    document = read_json(config / 'profile.json')
    if isinstance(document, dict) and (type(document.get('schemaVersion')) is not int
                                      or document['schemaVersion'] != PROFILE_SCHEMA_VERSION):
        raise schema_mismatch('NoshRepositoryProfile', document.get('schemaVersion'),
                              PROFILE_SCHEMA_VERSION, path=config / 'profile.json')
    if (not isinstance(document, dict)
            or set(document) != {'kind', 'schemaVersion', 'revision', 'profile'}
            or document['kind'] != 'NoshRepositoryProfile'
            or type(document['schemaVersion']) is not int
            or document['schemaVersion'] != PROFILE_SCHEMA_VERSION
            or type(document['revision']) is not int or document['revision'] < 1):
        raise ValueError('Unsupported host profile; configure host settings with nosh setup')
    # Retain the current host policy, audit preferences, and revision. Obsolete
    # workload fields in a saved Config profile never become Setup workloads.
    stored = document['profile']
    if not isinstance(stored, dict) or not isinstance(stored.get('settings'), dict):
        raise ValueError('Invalid host profile')
    profile = defaults()
    profile['host'] = copy.deepcopy(stored.get('host'))
    if isinstance(profile['host'], dict):
        # Review now shares the localhost setup service. These retired launch
        # selections convey no policy authority and are omitted on the next save.
        for name in ('reviewImage', 'reviewPool', 'excludedCidrs'):
            profile['host'].pop(name, None)
        for name in ('qemuRuntimeDir', 'qemuStateDir'):
            profile['host'].setdefault(name, '')
    for key in profile['settings']:
        if key in stored['settings']:
            profile['settings'][key] = copy.deepcopy(stored['settings'][key])
    return {**document, 'profile': validate_profile(profile)}


def refresh(config, state, binding, document, privileged=False, quiet=False):
    from nosh.setup import model
    project = model.load_document(binding['workspace']['path'], create=False)
    host = document['profile']['host']
    detector = helper('nosh-host-status')
    guard = checked_guard(host['guardPrefix']) if privileged else None
    snapshot = {'kind': 'NoshHostStatus', 'schemaVersion': 1, 'checkedAt': now(),
                'revision': document['revision'], 'profileDigest': digest(document['profile']),
                'authoritative': False, 'workloads': {}, 'images': {}, 'errors': []}
    for phase in ('dev', 'run'):
        workload = (project or {}).get('workloads', {}).get(phase, {})
        image = workload.get('image', {}).get('reference', '')
        authority = None
        if privileged:
            result = subprocess.run(['sudo', '--', guard, 'net', 'status', '--workdir',
                binding['workspace']['path'], '--workload', phase, '--json'],
                capture_output=True, text=True, timeout=120)
            if result.returncode == 0:
                authority = json.loads(result.stdout)
            else:
                snapshot['errors'].append(phase + ': no active policy verified')
        rows, next_step = detector.detect(binding['workspace']['path'], host['guardPrefix'],
                                         image, str(REPO), authority, phase)
        snapshot['workloads'][phase] = {'steps': {str(k): {'state': v[0], 'detail': v[1]}
                                                 for k, v in rows.items()}, 'nextStep': next_step}
        if image:
            inspected = detector.inspect_image(image)
            snapshot['images'][image] = {'state': 'available' if inspected else 'unknown',
                                         'imageDigest': inspected[0] if inspected else ''}
    snapshot['qemu'] = qemu_status(binding['workspace']['path'])
    if privileged:
        result = subprocess.run(['sudo', '--', guard, 'audit', 'status', '--workdir',
            binding['workspace']['path'], '--json'], capture_output=True, text=True, timeout=120)
        snapshot['audit'] = json.loads(result.stdout) if result.returncode == 0 else {
            'available': False, 'healthy': False, 'detail': 'No protected ledger verified'}
    else:
        snapshot['audit'] = {'available': None, 'healthy': None}
    write_json(state / 'snapshot.json', snapshot)
    if not quiet:
        print(json.dumps(snapshot, indent=2))
    return snapshot


def configuration_actions(document, binding):
    profile = validate_profile(document['profile'])
    host = profile['host']
    workspace, launcher, scripts = binding['workspace']['path'], binding['launcher'], binding['scripts']
    actions = []

    def add(key, section, label, argv, detail='', blocked=''):
        actions.append(dict(key=key, section=section, label=label, argv=tuple(argv), detail=detail, blocked=blocked))

    for privileged in (False, True):
        add('verify' if privileged else 'refresh', 'host',
            'Verify active policies' if privileged else 'Refresh status',
            [launcher, 'setup', 'refresh', '--workdir', workspace, *(['--privileged'] if privileged else [])],
            'Checks status; does not activate policy. Privileged checks use sudo.' if privileged else 'Read-only host discovery.')
    add('install', 'host', 'Install Guard and launchers',
        [launcher, 'install', '--guard-prefix', host['guardPrefix']], 'Installs host components; may use sudo.')
    add('preflight', 'host', 'Inspect host networking',
        [sys.executable, '-I', '-S', scripts + '/nosh-network-preflight.py'])
    add('tooling', 'host', 'Check policy tooling',
        ['bash', scripts + '/nosh-net-review.sh', 'tooling-status'], 'Checks the locally available tooling image.')
    add('signing', 'host', 'Prepare signing',
        [sys.executable, scripts + '/nosh-signing-setup.py', '--workdir', workspace],
        'Key creation and host trust installation retain their own confirmations.')
    setup = ['bash', scripts + '/install-nosh-launchers.sh', '--guard-prefix', host['guardPrefix'], '--require-guard']
    if host['toolingImage']:
        setup += ['--policy-tooling-image', host['toolingImage']]
    add('launchers', 'host', 'Configure launchers and policy tooling', setup)
    add('image-doctor', 'host', 'Check image build backends', [launcher, 'image', 'doctor', '--workdir', workspace])
    add('image-prepare', 'host', 'Prepare QEMU image builder', [launcher, 'image', 'prepare', 'qemu', '--workdir', workspace],
        'Prepares the authorized image-build backend; does not authorize project build networking.')
    if 'qemu' in profile['settings']['environments']:
        for operation in ('start', 'status'):
            argv = [launcher, '--qemu', operation, '--workdir', workspace]
            if operation == 'start':
                argv += ['--detach']
                if host['codexHome']:
                    argv += ['--codex-home', host['codexHome']]
            add('qemu-' + operation, 'host', operation.title() + ' persistent QEMU', argv)
    for operation in ('init', 'review', 'check', 'apply', 'status'):
        argv = [launcher, 'tools', operation, '--workdir', workspace]
        blocked = ''
        if operation == 'init':
            argv += ['--scope', 'repo']
            if host['codexHome']:
                argv += ['--codex-home', host['codexHome']]
        else:
            argv += ['--guard-prefix', host['guardPrefix']]
        if operation in ('review', 'check', 'apply'):
            argv += ['--review', host['toolReport']]
            if not host['toolReport']:
                blocked = 'Select a saved tool report first.'
        if operation == 'apply':
            argv += ['--policy-digest', host['toolPolicyDigest']]
            if not host['toolPolicyDigest']:
                blocked = 'Set the exact reviewed policy digest first.'
        add('tools-' + operation, 'tools', operation.title() + ' tool history / policy', argv,
            'Review does not activate policy. Apply requires the reviewed digest.', blocked)
    audit = ([launcher, '--qemu', 'audit'] if profile['settings']['environments'] == ['qemu']
             else ['sudo', '--', str(Path(host['guardPrefix']) / 'bin/nosh-guard'), 'audit'])
    for operation in ('status', 'view', 'follow', 'verify', 'export'):
        argv = [*audit, operation, '--workdir', workspace]
        if operation in ('verify', 'export'):
            argv += ['--full']
        if operation == 'view':
            argv += ['--limit', '100']
        add('audit-' + operation, 'audit', operation.title() + ' audit ledger', argv,
            'Uses the persistent-QEMU broker when QEMU alone is selected; otherwise uses Guard and sudo.')
    if 'docker' not in profile['settings']['environments']:
        for action in actions:
            if action['key'] in ('install', 'tooling', 'launchers', 'image-prepare', 'signing') or action['key'].startswith('tools-'):
                action['blocked'] = 'Select host Docker or run this workflow inside the QEMU guest.'
    return actions
