"""Read-only project discovery and explicitly authorized configuration flush.

The refresh controller owns the workspace reservation, stops affected workloads,
and verifies the privileged policy-clear receipt before calling ``flush``. This
module never clears Guard policy, deletes evidence, or touches agent profiles.
"""

from contextlib import ExitStack
import fcntl
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess

from nosh import schema_changes
from nosh.setup import host, model, state as source_state

ROOT = Path(__file__).resolve().parents[2]
LIMIT = 1024 * 1024


def _read(path, *, private=False):
    """Read bounded raw settings even when their saved schema is unsupported."""
    path = Path(path)
    if not path.is_absolute() or path.resolve() != path or path.is_symlink():
        raise ValueError(f'refresh refuses a noncanonical configuration path: {path}')
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return {'path': str(path), 'exists': False}, None
    with os.fdopen(descriptor, 'rb') as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.getuid()
                or info.st_mode & (0o077 if private else 0o002) or info.st_size > LIMIT):
            raise ValueError(f'refresh requires a bounded owned configuration file with safe permissions: {path}')
        content = stream.read(LIMIT + 1)
        after = os.fstat(stream.fileno())
        if len(content) > LIMIT or (info.st_size, info.st_mtime_ns, info.st_ctime_ns) != (
                after.st_size, after.st_mtime_ns, after.st_ctime_ns):
            raise ValueError(f'configuration changed during refresh discovery: {path}')
    record = {'path': str(path), 'exists': True, 'device': info.st_dev, 'inode': info.st_ino,
              'owner': info.st_uid, 'mode': stat.S_IMODE(info.st_mode), 'size': len(content),
              'sha256': hashlib.sha256(content).hexdigest()}
    try:
        document = json.loads(content)
        record['schemaVersion'] = document.get('schemaVersion') if isinstance(document, dict) else None
        record['kind'] = document.get('kind') if isinstance(document, dict) else None
        if isinstance(document, dict) and type(document.get('revision')) is int and document['revision'] > 0:
            record['revision'] = document['revision']
    except (ValueError, UnicodeError):
        record['schemaVersion'] = None
        record['invalidJson'] = True
    return record, content


def _paths(identity):
    config, state = host.locations(identity)
    state_root = Path(os.environ.get('XDG_STATE_HOME') or Path.home() / '.local/state')
    key = hashlib.sha256(identity['path'].encode()).hexdigest()
    return {'setup': Path(identity['path']) / '.nosh/setup.json',
            'profile': config / 'profile.json', 'hostBinding': state / 'binding.json',
            'sourceBinding': state_root / 'nosh/setup/source-bindings' / (key + '.json'),
            'pendingReset': state / 'reset-pending.json'}


def discover(workspace, *, source_root=ROOT):
    """Inventory settings and schema versions without creating any paths."""
    identity = host.workspace_identity(workspace)
    paths = _paths(identity)
    targets = {name: _read(path, private=name != 'setup')[0] for name, path in paths.items()}
    schemas = {}
    for name, kind, version in (('setup', model.KIND, model.SCHEMA_VERSION),
                                ('profile', 'NoshRepositoryProfile', host.PROFILE_SCHEMA_VERSION)):
        saved = targets[name]
        schemas[name] = schema_changes.describe(kind, saved.get('schemaVersion'), version,
                                               exists=saved['exists'], source_root=source_root)
        schemas[name]['path'] = saved['path']
    return {'schemaVersion': 1, 'identity': identity, 'schemas': schemas, 'targets': targets,
            'artifacts': [],
            'preserved': ['source files', 'agent credentials and history', 'policy evidence and revisions',
                          'runtime and build artifacts (owned by the refresh runtime inventory)']}


def _write_exclusive(path, content):
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, 'wb') as stream:
        stream.write(content)
        stream.flush()
        os.fsync(stream.fileno())


def _encoded(document):
    return (json.dumps(document, indent=2, ensure_ascii=False) + '\n').encode('utf-8')


def flush(workspace, backup_dir, source_root, *, expected_targets=None, run=subprocess.run):
    """Reset only reviewed configuration after the controller cleared authority.

    Original raw bytes and an operation manifest remain in ``backup_dir``. A
    resumed call accepts only the original file or the recorded replacement;
    it never overwrites the initial backup with already-reset configuration.
    Initial settings must match ``expected_targets`` when supplied by the review.
    ``run`` is accepted for orchestration consistency; no subprocess is needed.
    """
    identity = host.workspace_identity(workspace)
    workspace = Path(identity['path'])
    source_root = Path(source_root).resolve(strict=True)
    if not source_root.is_dir():
        raise ValueError('refresh source must be an existing installation directory')
    backup_dir = Path(backup_dir).absolute()
    if backup_dir == workspace or backup_dir in workspace.parents:
        raise ValueError('refresh backup directory must not be the workspace or its ancestor')
    host.private_dir(backup_dir)
    manifest_path = backup_dir / 'project-flush.json'
    config, state = host.locations(identity)
    host.private_dir(config)
    host.private_dir(state)
    paths = _paths(identity)
    with host.profile_lock(config), ExitStack() as stack:
        directory = model._open_nosh_directory(workspace, create=True)
        stack.callback(os.close, directory)
        setup_lock = model._open_lock(directory, workspace)
        stack.callback(os.close, setup_lock)
        fcntl.flock(setup_lock, fcntl.LOCK_EX)
        requested = source_state._requested(workspace, source_root)
        binding_root, binding_name = source_state._store(requested)
        binding_directory = stack.enter_context(source_state._directory(binding_root, create=True))
        binding_lock = os.open(binding_name + '.lock', os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW,
                               0o600, dir_fd=binding_directory)
        stack.callback(os.close, binding_lock)
        info = os.fstat(binding_lock)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1 or info.st_mode & 0o022:
            raise ValueError('unsafe refresh source binding lock')
        fcntl.flock(binding_lock, fcntl.LOCK_EX)
        if manifest_path.exists() or manifest_path.is_symlink():
            manifest = host.read_json(manifest_path)
            if (manifest.get('kind') != 'NoshProjectFlush' or manifest.get('schemaVersion') != 1
                    or manifest.get('workspace') != identity or manifest.get('source') != str(source_root)):
                raise ValueError('project flush backup belongs to another workspace or source')
        else:
            reviewed = {name: _read(path, private=name != 'setup') for name, path in paths.items()}
            if expected_targets is not None:
                if not isinstance(expected_targets, dict) or set(expected_targets) != set(paths):
                    raise ValueError('reviewed refresh configuration targets are invalid')
                for name, (record, _) in reviewed.items():
                    if record != expected_targets[name]:
                        raise ValueError(f'configuration changed since refresh review: {paths[name]}')
            targets = {}
            for name, path in paths.items():
                record, content = reviewed[name]
                targets[name] = record
                if content is not None:
                    destination = backup_dir / (name + '.original')
                    if destination.exists() or destination.is_symlink():
                        _, saved = _read(destination, private=True)
                        if saved != content:
                            raise ValueError(f'original refresh backup already differs: {destination}')
                    else:
                        _write_exclusive(destination, content)
                    record['backup'] = str(destination)
            outputs = {'setup': model.default_document(workspace),
                       'profile': {'kind': 'NoshRepositoryProfile', 'schemaVersion': host.PROFILE_SCHEMA_VERSION,
                                   'revision': 1, 'profile': host.initial_profile(identity)},
                       'hostBinding': {'workspace': identity, 'launcher': str(source_root / 'scripts/nosh.sh'),
                                       'scripts': str(source_root / 'scripts')},
                       'sourceBinding': {'schemaVersion': 1, **requested}}
            # Keep optimistic writer revisions monotonic so a pre-refresh editor
            # cannot save stale choices over freshly reset defaults.
            for name in ('setup', 'profile'):
                outputs[name]['revision'] = targets[name].get('revision', 0) + 1
            manifest = {'kind': 'NoshProjectFlush', 'schemaVersion': 1, 'workspace': identity,
                        'source': str(source_root), 'targets': targets, 'outputs': outputs, 'complete': False}
            host.write_json(manifest_path, manifest)
        if (not isinstance(manifest.get('targets'), dict) or set(manifest['targets']) != set(paths)
                or not isinstance(manifest.get('outputs'), dict)
                or set(manifest['outputs']) != {'setup', 'profile', 'hostBinding', 'sourceBinding'}):
            raise ValueError('invalid project flush manifest targets')
        # Verify every backup and replacement before writing any configuration.
        for name, path in paths.items():
            original = manifest['targets'][name]
            if original['path'] != str(path):
                raise ValueError('refresh configuration destination changed')
            if original['exists']:
                backup = Path(original['backup'])
                if backup != backup_dir / (name + '.original'):
                    raise ValueError('refresh backup path changed')
                record, _ = _read(backup, private=True)
                if record.get('sha256') != original['sha256']:
                    raise ValueError(f'original refresh backup changed: {backup}')
            current, _ = _read(path, private=name != 'setup')
            expected = hashlib.sha256(_encoded(manifest['outputs'][name])).hexdigest() if name in manifest['outputs'] else None
            original_match = (current == {key: value for key, value in original.items() if key != 'backup'})
            replacement_match = current.get('sha256') == expected if expected is not None else not current['exists']
            if not original_match and not replacement_match:
                raise ValueError(f'configuration changed since project flush began: {path}')
        if host.workspace_identity(workspace) != identity:
            raise ValueError('workspace identity changed during project flush')
        for name, document in manifest['outputs'].items():
            if name == 'setup':
                model._atomic_write(directory, _encoded(document))
            else:
                host.write_json(paths[name], document)
        pending = paths['pendingReset']
        if pending.exists():
            pending.unlink()
        manifest['complete'] = True
        host.write_json(manifest_path, manifest)
    return {'kind': 'NoshProjectFlushReceipt', 'schemaVersion': 1, 'workspace': identity,
            'manifest': str(manifest_path), 'backups': [item['backup'] for item in manifest['targets'].values() if item.get('backup')],
            'reset': [str(paths[name]) for name in manifest['outputs']], 'evidencePreserved': True}
