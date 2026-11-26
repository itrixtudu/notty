"""Greenfield workspace reset: raw policy copies, disposable state, fresh defaults.

The private journal survives interruption. It contains an explicit inventory,
never a glob to execute later. Policy backups are ordinary untracked project
files, not portable imports or approvals.
"""
from contextlib import ExitStack, contextmanager
from contextvars import ContextVar
from datetime import datetime, timezone
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import socket
import stat
import subprocess
import sys
import time

from nosh.setup import host, model, policy_backup, policy_library
from nosh import qemu_paths, qemu_cache

POLICY_NAMES = frozenset((
    'allow.json', 'not-yet.json', 'rules-review.json', 'planning.config.toml',
    'implementation.config.toml', 'draft.json', 'proposal.json',
    'command-policy-draft.json', 'environment-policy.json', 'decisions.json',
    'egress-profile.json', 'ebpf-policy.json', 'policy.json', 'policy-ir.json',
    'build-network-policy-draft.json', 'build-network-candidate.json',
))
JOURNAL = 'reset-pending.json'
WORKSPACE = ContextVar('nosh_reset_workspace', default=None)


@contextmanager
def workspace_scope(workspace):
    token = WORKSPACE.set(workspace)
    try:
        yield
    finally:
        WORKSPACE.reset(token)


def notice(message):
    print('nosh-reset: ' + message, file=sys.stderr, flush=True)


def checked(path):
    path = Path(path)
    if not path.is_absolute() or path.resolve() != path or path.is_symlink():
        raise ValueError(f'reset refuses a noncanonical or symlink path: {path}')
    info = path.lstat()
    workspace = WORKSPACE.get()
    writable_mask = 0o002 if workspace is not None and path.is_relative_to(workspace) else 0o022
    if (info.st_uid != os.getuid() or info.st_mode & writable_mask
            or not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode))
            or (stat.S_ISREG(info.st_mode) and info.st_nlink != 1)):
        raise ValueError(f'reset requires an owned file or directory with safe permissions: {path}')
    return info


def read_record(path):
    checked(path)
    return host.read_json(path, private=False)


def files(directory):
    """Do not follow links or descend into mounted filesystems."""
    checked(directory)
    for root, directories, names in os.walk(directory, followlinks=False):
        root = Path(root)
        for name in directories:
            child = root / name
            checked(child)
            if os.path.ismount(child):
                raise ValueError(f'reset requires unmounted storage: {child}')
        for name in names:
            path = root / name
            checked(path)
            yield path


def fingerprint(path):
    info = checked(path)
    return {'path': str(path), 'dev': info.st_dev, 'ino': info.st_ino}


def verify(item):
    path = Path(item['path'])
    if not path.exists() and not path.is_symlink():
        return None
    info = checked(path)
    if (info.st_dev, info.st_ino) != (item['dev'], item['ino']):
        raise ValueError(f'reset target changed since inventory: {path}')
    return path


def remove(item):
    path = verify(item)
    if path is None:
        return 0
    if path.is_dir() and os.path.ismount(path):
        raise ValueError(f'reset requires unmounted storage: {path}')
    entries = list(files(path)) if path.is_dir() else [path]
    allocated = sum(entry.stat().st_blocks * 512 for entry in entries)
    parent = os.open('/', os.O_RDONLY | os.O_DIRECTORY)
    try:
        for part in path.parent.parts[1:]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
            os.close(parent)
            parent = child
        info = os.stat(path.name, dir_fd=parent, follow_symlinks=False)
        if (info.st_dev, info.st_ino) != (item['dev'], item['ino']):
            raise ValueError(f'reset target changed before deletion: {path}')
        if stat.S_ISDIR(info.st_mode):
            shutil.rmtree(path.name, dir_fd=parent)
        else:
            os.unlink(path.name, dir_fd=parent)
        os.fsync(parent)
    finally:
        os.close(parent)
    notice(f'removed {path} ({allocated:,} allocated bytes)')
    return allocated


def policy_files(directory, category, *, library=False):
    if not directory.exists():
        return []
    result = []
    for path in files(directory):
        relative = path.relative_to(directory)
        if 'backup' in relative.parts:
            continue
        if (library and path.suffix in ('.json', '.toml', '.rules')
                or path.name in POLICY_NAMES or path.suffix == '.rules'
                or ('decisions' in relative.parts and path.suffix == '.json')):
            data = path.read_bytes()
            # The text is copied, not parsed. Unknown/invalid policy schemas
            # remain recoverable by a future one-off script.
            result.append({'path': str(path), 'sha256': hashlib.sha256(data).hexdigest(),
                           'content': data.decode('utf-8'), 'category': category})
    return result


def backup_policies(workspace, profile, project):
    selected = profile.get('host', {})
    candidates = []
    tool_report = selected.get('toolReport')
    if tool_report:
        candidates.extend(policy_files(Path(tool_report), 'tools'))
    for review in selected.get('reviews', {}).values():
        if review.get('directory'):
            candidates.extend(policy_files(Path(review['directory']), 'net'))
    for workload in project.get('workloads', {}).values():
        review = workload.get('networkReview') or {}
        if review.get('session'):
            candidates.extend(policy_files(Path(review['session']), 'net'))
    library = Path(os.environ.get('XDG_DATA_HOME', Path.home() / '.local/share')) / 'nosh/policy-library'
    # Follow references without invoking the library's schema normalizer. The
    # shared library itself is outside this workspace reset; unrelated policies
    # should not accidentally become committable project backups.
    pending = [reference for workload in project.get('workloads', {}).values()
               for reference in workload.get('policyInputs', [])]
    copied = set()
    while pending:
        reference = pending.pop()
        if not isinstance(reference, dict) or reference.get('type') != 'net':
            continue
        identity = {key: reference.get(key) for key in ('type', 'name', 'revision')}
        path = library / policy_library._filename(identity)
        if path in copied:
            continue
        copied.add(path)
        checked(path)
        data = path.read_bytes()
        candidates.append({'path': str(path), 'sha256': hashlib.sha256(data).hexdigest(),
                           'content': data.decode('utf-8'), 'category': 'net'})
        try:
            record = json.loads(data)
        except (ValueError, RecursionError):
            continue
        if isinstance(record, dict) and isinstance(record.get('includes'), list):
            pending.extend(record['includes'])
    local = workspace / '.nosh/policy'
    if local.exists():
        for record in policy_files(local, 'net', library=True):
            name = Path(record['path']).relative_to(local).as_posix().lower()
            if any(word in name for word in ('tool', 'command', 'environment', '.rules')):
                record['category'] = 'tools'
            candidates.append(record)
    directory = workspace / '.nosh/policy/backup'
    for parent in (workspace / '.nosh', local, directory):
        parent.mkdir(mode=0o700, exist_ok=True)
        checked(parent)
    stamp = datetime.now(timezone.utc).strftime('%Y-%m-%dT%H-%M-%S.%fZ')
    backups = []
    for category in ('tools', 'net'):
        records = {item['path']: {key: value for key, value in item.items() if key != 'category'}
                   for item in candidates if item['category'] == category}
        value = policy_backup.snapshot(category, [records[key] for key in sorted(records)], host.REPO)
        path = directory / f'{category}-{stamp}.json'
        payload = (json.dumps(value, indent=2, ensure_ascii=False) + '\n').encode()
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, 'wb') as output:
            output.write(payload)
            output.flush()
            os.fsync(output.fileno())
        if path.read_bytes() != payload:
            raise ValueError(f'policy backup verification failed: {path}')
        backups.append({**fingerprint(path), 'sha256': hashlib.sha256(payload).hexdigest()})
        notice(f'raw {category} policies saved to {path}')
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    return backups


@contextmanager
def session_lock(directory):
    """Ask the existing supervisor to stop, then hold its persistent lock."""
    lock = directory / 'session.lock'
    fd = os.open(lock, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        checked(lock)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            status = read_record(directory / 'status.json')
            runtime = Path(status['runtime'])
            checked(runtime)
            if not runtime.name.startswith('nosh-qemu-'):
                raise ValueError(f'unsafe session runtime: {runtime}')
            with socket.socket(socket.AF_UNIX) as connection:
                connection.settimeout(10)
                connection.connect(str(runtime / 'control.sock'))
                connection.sendall(b'stop')
                connection.recv(65536)
            deadline = time.monotonic() + 180
            while True:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if time.monotonic() >= deadline:
                        raise ValueError(f'session did not stop; inspect {directory / "session.log"}') from None
                    time.sleep(0.2)
        yield
    finally:
        os.close(fd)


def stop_build(directory, manifest):
    if manifest.get('status') not in ('preparing', 'running') and manifest.get('cleanup') == 'complete':
        return
    build_id = directory.name
    if not re.fullmatch(r'[a-f0-9]{32}', build_id):
        raise ValueError(f'invalid build directory: {directory}')
    unit = f'nosh-image-{build_id}.scope'
    cancel = directory / 'cancel'
    if cancel.exists() or cancel.is_symlink():
        checked(cancel)
    descriptor = os.open(cancel, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    os.close(descriptor)
    subprocess.run(['systemctl', '--user', 'stop', unit], capture_output=True, timeout=30)
    status = subprocess.run(['systemctl', '--user', 'show', unit,
                             '--property=ActiveState', '--property=LoadState'],
                            capture_output=True, text=True, timeout=10)
    fields = dict(line.split('=', 1) for line in status.stdout.splitlines() if '=' in line)
    if status.returncode or not (fields.get('ActiveState') in ('inactive', 'failed')
                                or fields.get('LoadState') == 'not-found'):
        raise ValueError(f'cannot verify build stopped: {directory}')


def inventory(workspace, config, state, selected, project, stack, reclaimed):
    paths = []
    sessions = []
    builds = []
    caches = []
    tests = []
    protected = (workspace, Path.home(), config, state, config.parent, state.parent,
                 workspace / '.nosh/policy/backup')

    def add(path):
        path = Path(path)
        if not path.exists() and not path.is_symlink():
            return
        checked(path)
        if any(root == path or root.is_relative_to(path) for root in protected):
            raise ValueError(f'reset target overlaps protected storage: {path}')
        paths.append(path)

    roots = {qemu_paths.default_state_directory()}
    if (state / 'qemu-roots.json').exists():
        roots.update(Path(value) for value in host.read_json(state / 'qemu-roots.json')['roots'])
    if selected.get('qemuStateDir'):
        roots.add(Path(selected['qemuStateDir']))
    for root in sorted(roots):
        if not root.exists():
            continue
        checked(root)
        for directory in sorted(root.iterdir()):
            record = directory / 'session.json'
            if not record.is_file():
                continue
            saved = read_record(record)
            if saved.get('workspace') != str(workspace):
                continue
            checked(directory)
            stack.enter_context(session_lock(directory))
            sessions.append(str(directory))
            status_path = directory / 'status.json'
            if status_path.exists():
                status = read_record(status_path)
                runtime_record = status.get('runtimeIdentity')
                if runtime_record and Path(runtime_record['runtime']).exists():
                    amount = qemu_paths.cleanup_runtime(runtime_record, ('nosh-qemu-',))
                    reclaimed(amount, runtime_record['runtime'])
                elif status.get('runtime') and Path(status['runtime']).exists():
                    raise ValueError(f'unverified abandoned runtime; inspect {status["runtime"]}')
            for entry in directory.iterdir():
                if entry.name != 'session.lock':
                    add(entry)
        key = hashlib.sha256(str(workspace).encode()).hexdigest()
        audit = root / '.audit'
        add(audit / 'projects' / key)
        add(audit / 'audit' / key)
        indexes = audit / 'audit/run-index'
        if indexes.exists():
            for index in indexes.glob('*.json'):
                record = read_record(index)
                if record.get('workspaceKey') == key:
                    add(index)
                    add(audit / 'cursors' / index.name)
    run_root = Path(os.environ.get('XDG_STATE_HOME', Path.home() / '.local/state')) / 'nosh/image-build/runs'
    if run_root.exists():
        checked(run_root)
        for directory in sorted(run_root.iterdir()):
            record = directory / 'manifest.json'
            if not record.is_file():
                continue
            manifest = read_record(record)
            if manifest.get('kind') != 'NoshContainerImageBuild' or manifest.get('workdir') != str(workspace):
                continue
            stop_build(directory, manifest)
            from nosh.image_build import coordinator
            from nosh.image_build.storage import run_lock
            stack.enter_context(run_lock(directory))
            before = qemu_paths.allocated_bytes(directory)
            external = coordinator.backend(manifest['backend']).cleanup(directory) or 0
            reclaimed(before - qemu_paths.allocated_bytes(directory) + external, directory)
            builds.append(str(directory))
            add(directory)
            exported = workspace / 'artifacts' / ('build-' + directory.name)
            if (exported / 'manifest.json').exists():
                copy = read_record(exported / 'manifest.json')
                if copy.get('buildId') == manifest.get('buildId') and copy.get('workdir') == str(workspace):
                    add(exported)
    # Policy evidence outside the private repository directory can be shared.
    other_references = set()
    other_prepared = set()
    for other in config.parent.glob('*/profile.json'):
        if other.parent == config:
            continue
        def collect(value):
            if isinstance(value, str):
                other_references.add(value)
            elif isinstance(value, dict):
                for child in value.values():
                    collect(child)
            elif isinstance(value, list):
                for child in value:
                    collect(child)
        other_document = read_record(other)
        collect(other_document)
        other_prepared.add(other_document.get('profile', {}).get('host', {}).get(
            'containerBuildPolicy', {}).get('qemuPreparedImage', ''))
    image_state = run_root.parent
    prepared = Path(selected.get('containerBuildPolicy', {}).get('qemuPreparedImage')
                    or image_state / 'qemu/prepared.json')
    prepared_available = False
    if prepared.exists():
        try:
            stack.enter_context(qemu_cache.lease(prepared.parent, exclusive=True, blocking=False))
        except BlockingIOError:
            notice(f'retained active prepared-image directory: {prepared.parent}')
        else:
            caches.append(str(prepared.parent))
            prepared_available = True
    if prepared_available:
        descriptor = read_record(prepared)
        if re.fullmatch(r'[a-f0-9]{64}\.qcow2', str(descriptor.get('image', ''))):
            keep = set()
            shared = str(prepared) in other_prepared or (
                prepared == image_state / 'qemu/prepared.json' and '' in other_prepared)
            if shared:
                keep.add(descriptor['image'])
                notice(f'retained shared prepared image descriptor: {prepared}')
            else:
                add(prepared)
            for other in prepared.parent.glob('*.json'):
                if other != prepared:
                    keep.add(read_record(other).get('image'))
            if run_root.exists():
                for request_path in run_root.glob('*/request.json'):
                    request = read_record(request_path)
                    manifest_path = request_path.parent / 'manifest.json'
                    if (manifest_path.exists() and read_record(manifest_path).get('status') in ('preparing', 'running')
                            and request.get('workdir') != str(workspace)):
                        digest = request.get('builderIdentity', {}).get('preparedSha256')
                        if digest:
                            keep.add(digest + '.qcow2')
            for image in prepared.parent.glob('*.qcow2'):
                if re.fullmatch(r'[a-f0-9]{64}\.qcow2', image.name) and image.name not in keep:
                    add(image)
    reports = [selected.get('toolReport')]
    reports += [review.get('directory') for review in selected.get('reviews', {}).values()]
    reports += [(workload.get('networkReview') or {}).get('session')
                for workload in project.get('workloads', {}).values()]
    for report in filter(None, reports):
        if report not in other_references:
            directory = Path(report)
            review = directory / 'runtime/review-session.json'
            tool = directory / 'allow.json'
            owned = directory.is_relative_to(state)
            if review.exists():
                owned = read_record(review).get('workdir') == str(workspace)
            elif tool.exists():
                owned = read_record(tool).get('history_scope', {}).get('root') == str(workspace)
            if owned:
                add(directory)
            else:
                notice(f'retained policy source without workspace ownership metadata: {directory}')
        else:
            notice(f'retained shared policy evidence: {report}')
    for root in (config, state):
        for path in root.iterdir():
            if path.name not in ('.write-lock', JOURNAL, 'binding.json', 'profile.json'):
                if any(reference.startswith('/') and Path(reference).is_relative_to(path)
                       for reference in other_references):
                    notice(f'retained shared repository state: {path}')
                    continue
                add(path)
    local = workspace / '.nosh/policy'
    if local.exists():
        for path in local.iterdir():
            if path.name != 'backup':
                add(path)
    key = hashlib.sha256(str(workspace).encode()).hexdigest()
    state_root = Path(os.environ.get('XDG_STATE_HOME', Path.home() / '.local/state')) / 'nosh'
    add(state_root / 'setup2/source-bindings' / (key + '.json'))
    review_root = Path(os.environ.get('NOSH_PROFILE_REVIEW_STATE_ROOT', state_root / 'policy-review'))
    index = review_root / ('inventory-' + key + '.json')
    if index.exists():
        directory = Path(read_record(index)['directory'])
        if (directory.is_relative_to(review_root) and directory.parent.name.startswith('inventory.')
                and directory.name == 'data'):
            add(directory.parent)
        add(index)
    # Old release-test results are disposable, but acquire their leases before
    # removing caches or reports. A running test keeps its result directory.
    audit = workspace / '.release-audit'
    if audit.exists():
        active_test = False
        retained_caches = []
        for record in audit.rglob('report.json'):
            report = read_record(record)
            if report.get('suite') and report.get('runId'):
                if (record.parent / '.run.lock').exists():
                    try:
                        stack.enter_context(qemu_cache.lease(record.parent, exclusive=True,
                                                            blocking=False, name='.run.lock'))
                    except BlockingIOError:
                        active_test = True
                        notice(f'retained active test: {record.parent}')
                        continue
                    tests.append(str(record.parent))
                elif report.get('status') == 'running':
                    active_test = True
                    notice(f'retained possibly active test: {record.parent}')
                    continue
                if (record.parent / 'runtime.json').exists():
                    runtime_record = read_record(record.parent / 'runtime.json')
                    amount = qemu_paths.cleanup_runtime(runtime_record, ('notty-qemu-',))
                    reclaimed(amount, runtime_record['runtime'])
                add(record.parent)
        for cache in audit.rglob('cache'):
            if cache.is_dir():
                # Old harnesses had no cache lease; their running reports are
                # the only conservative signal available for those entries.
                if active_test:
                    notice(f'retained cache with a running test: {cache}')
                    retained_caches.append(cache)
                    continue
                unused = qemu_cache.prune(cache, stack=stack)
                if any(path not in unused for path in cache.glob('*.qcow2')):
                    retained_caches.append(cache)
                for path in unused:
                    add(path)
                caches.append(str(cache))
        if not active_test:
            for record in (audit / 'profile-matrix').glob('*/report.json'):
                report = read_record(record)
                if (report.get('version') == 1 and 'backends' in report and 'manifest' in report
                        and report.get('status') in ('passed', 'failed', 'blocked', 'interrupted')
                        and not any(cache.is_relative_to(record.parent) for cache in retained_caches)):
                    add(record.parent)
    for cache in [qemu_cache.directory(), *(root / 'cache' for root in roots)]:
        # Legacy stopped VMs can reference the old per-root cache without a
        # lease record. Preserve it whenever any such disk will survive reset.
        if cache.name == 'cache' and cache.parent.exists() and any(
                (entry / 'guest.qcow2').exists() and str(entry) not in sessions
                for entry in cache.parent.iterdir()):
            notice(f'retained cache backing another VM: {cache}')
            continue
        for path in qemu_cache.prune(cache, stack=stack,
                discard_disks={str(Path(session) / 'guest.qcow2') for session in sessions}):
            add(path)
        if cache.exists():
            caches.append(str(cache))
    # Deduplicate nested targets; their root inode is checked again on retry.
    unique = sorted(set(paths), key=lambda path: (len(path.parts), str(path)))
    result = []
    for path in unique:
        if not any(path.is_relative_to(Path(item['path'])) for item in result):
            result.append(fingerprint(path))
    result.sort(key=lambda item: any(Path(item['path']).is_relative_to(Path(cache)) for cache in caches))
    return result, sessions, builds, list(dict.fromkeys(caches)), tests


def recover(identity, config, state):
    workspace = Path(identity['path'])
    journal_path = state / JOURNAL
    with workspace_scope(workspace), host.profile_lock(config), ExitStack() as stack:
        if host.workspace_identity(workspace) != identity:
            raise ValueError('workspace changed again before reset; retry')
        binding = host.read_json(state / 'binding.json')
        if binding.get('workspace') == identity and not journal_path.exists():
            return
        directory = model._open_nosh_directory(workspace, create=True)
        stack.callback(os.close, directory)
        setup_lock = model._open_lock(directory, workspace)
        stack.callback(os.close, setup_lock)
        fcntl.flock(setup_lock, fcntl.LOCK_EX)
        if journal_path.exists():
            journal = host.read_json(journal_path)
            if journal.get('workspace') != identity:
                raise ValueError(f'workspace changed during pending reset: {journal_path}')
        else:
            notice('workspace identity changed; copying policies and resetting generated state')
            document = host.read_json(config / 'profile.json') if (config / 'profile.json').exists() else {}
            profile = document.get('profile', {})
            project_path = workspace / '.nosh/setup.json'
            project = read_record(project_path) if project_path.exists() else {}
            backups = backup_policies(workspace, profile, project)
            journal = {'workspace': identity, 'backups': backups, 'profile': profile,
                       'project': project, 'pending': None, 'sessions': [], 'builds': [],
                       'caches': [], 'tests': [], 'reclaimed': 0}
            host.write_json(journal_path, journal)
        for backup in journal['backups']:
            path = verify(backup)
            if path is None or hashlib.sha256(path.read_bytes()).hexdigest() != backup['sha256']:
                raise ValueError(f'policy backup missing or changed: {backup["path"]}')
        try:
            def reclaimed(amount, path):
                if amount:
                    journal['reclaimed'] += amount
                    host.write_json(journal_path, journal)
                    notice(f'cleaned runtime {path} ({amount:,} allocated bytes)')
            if journal['pending'] is None:
                pending, sessions, builds, caches, tests = inventory(workspace, config, state,
                    journal['profile'].get('host', {}), journal['project'], stack, reclaimed)
                journal.update(pending=pending, sessions=sessions, builds=builds, caches=caches, tests=tests)
                host.write_json(journal_path, journal)
            else:
                from nosh import qemu_cache
                for test in journal['tests']:
                    if Path(test).exists():
                        stack.enter_context(qemu_cache.lease(Path(test), exclusive=True,
                                                            blocking=False, name='.run.lock'))
                for cache in journal['caches']:
                    if Path(cache).exists():
                        stack.enter_context(qemu_cache.lease(Path(cache), exclusive=True, blocking=False))
                for session in journal['sessions']:
                    if Path(session).exists():
                        stack.enter_context(session_lock(Path(session)))
                for build in journal['builds']:
                    record = Path(build) / 'manifest.json'
                    if record.exists():
                        stop_build(Path(build), read_record(record))
                        from nosh.image_build.storage import run_lock
                        stack.enter_context(run_lock(Path(build)))
            while journal['pending']:
                item = journal['pending'][0]
                journal['reclaimed'] += remove(item)
                journal['pending'].pop(0)
                host.write_json(journal_path, journal)
            # Reset the tracked project configuration under its normal writer
            # lock, even if the old document used an unsupported schema.
            model._atomic_write(directory, model._encode_document(model.default_document(workspace)))
            host.write_json(config / 'profile.json', {'kind': 'NoshRepositoryProfile',
                'schemaVersion': host.PROFILE_SCHEMA_VERSION, 'revision': 1,
                'profile': host.initial_profile(identity)})
            # The old source binding is also workspace-specific. Rebind it via
            # its existing locked writer rather than leaving a second blocker.
            from nosh.setup import state as source_state
            source_state.check_source_binding(workspace, host.REPO, adopt=True)
            host.write_json(state / 'binding.json', {'workspace': identity,
                'launcher': str(host.REPO / 'scripts/nosh.sh'), 'scripts': str(host.REPO / 'scripts')})
            journal_path.unlink()
            state_fd = os.open(state, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(state_fd)
            finally:
                os.close(state_fd)
            notice(f'reset complete; reclaimed {journal["reclaimed"]:,} allocated bytes; continuing')
        except (OSError, ValueError, RuntimeError) as error:
            raise ValueError(f'reset incomplete: {error}; retry to resume {journal_path}') from error
