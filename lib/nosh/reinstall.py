"""A journaled fresh installation from the current standalone source checkout.

Discovery never changes state. Replacement images and the verified host bundle
are staged before any service is stopped. Cleanup is pinned to owned paths and
immutable Docker identities; recovery reuses the same private journal.
"""
import argparse
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import shlex
import shutil
import stat
import subprocess
import sys
import time
import uuid

from nosh import install_reset, maintenance, refresh_install, refresh_runtime, tool_cache
from nosh.diagnostics import LaunchDiagnostic, describe, safe
from nosh.setup import host, web_host

ROOT = Path(__file__).resolve().parents[2]
ID = re.compile(r'[a-f0-9]{64}\Z')
IMAGE_ID = re.compile(r'sha256:[a-f0-9]{64}\Z')
RUN_ID = re.compile(r'[a-f0-9]{32}\Z')
PAIR_ID = re.compile(r'[a-f0-9]{32}\Z|[a-f0-9-]{36}\Z')
GENERATED = ('setup.json', 'project.json', 'policy')
CORE_IMAGES = (
    ('dev', 'nosh-dev:latest', 'docker/Dockerfile.nosh', 'local', 'io.notty.workload-broker-abi'),
    ('service', 'nosh-service:latest', 'docker/Dockerfile.nosh', 'service', 'io.notty.service-abi'),
    ('setup', 'nosh-setup:latest', 'docker/Dockerfile.nosh-setup', None, 'io.notty.setup.ui-abi'),
)


def blocked(summary, *found):
    return LaunchDiagnostic(summary, found=list(map(str, found)),
        why='Reinstall cannot safely continue until this prerequisite or ownership check succeeds.',
        next_steps=['Resolve the reported condition, then retry. If a recovery command is printed, use that command.'],
        expected='Only verified Nosh resources are reset; source, sessions, tool caches, and unrelated resources remain intact.')


def call(argv, *, run=subprocess.run, capture=False, env=None):
    result = run(list(map(str, argv)), check=False, text=True, capture_output=capture,
                 timeout=120 if capture else None, **({'env': env} if env is not None else {}))
    if result.returncode:
        raise blocked('reinstall operation failed', 'Command: ' + shlex.join(list(map(str, argv))),
                      f'Exit status: {result.returncode}',
                      safe((getattr(result, 'stderr', '') or '').strip()) if capture else 'See command output above.')
    return result.stdout if capture else result


def host_only():
    if os.geteuid() == 0 or any(os.environ.get(key) for key in ('SUDO_UID', 'SUDO_GID', 'SUDO_USER')):
        raise LaunchDiagnostic('run nosh reinstall as your normal host user, without sudo',
            why='Reinstall must retain your user identity; only its privileged operations use sudo.',
            next_steps=['Return to your normal host shell and run: nosh reinstall'],
            expected='No reinstall changes have begun.')
    if Path('/.dockerenv').exists() or Path('/run/.containerenv').exists() or os.environ.get('container'):
        raise blocked('nosh reinstall requires a host terminal outside Nosh')
    missing = [name for name in ('docker', 'sudo', 'systemctl', 'bash') if not shutil.which(name)]
    if missing:
        raise blocked('required host tools are missing; provide them before reinstall', ', '.join(missing))


def authenticate(args, *, run=subprocess.run):
    interactive = not args.dry_run and sys.stdin.isatty() and sys.stderr.isatty()
    command = ['sudo', '-v'] if interactive else ['sudo', '-n', '-v']
    result = run(command, check=False, text=True, capture_output=not interactive)
    if result.returncode:
        retry = ['nosh', 'reinstall']
        if args.workdir:
            retry += ['--workdir', args.workdir]
        if args.resume:
            retry += ['--resume', args.resume]
        if args.dry_run:
            retry += ['--dry-run']
        raise LaunchDiagnostic('reinstall needs sudo authentication',
            why='Privileged discovery must succeed before rebuilding or cleanup.',
            next_steps=['In your normal host terminal run: sudo -v', 'Then run: ' + shlex.join(retry)],
            expected='No changes began in this invocation; any existing recovery journal is retained.')


def roots():
    return install_reset.roots()


def setup_runtime_root():
    return Path('/tmp') / f'nosh-setup-{os.getuid()}'


def _canonical(path):
    path = Path(path).absolute()
    if path.resolve() != path or path == Path('/'):
        raise blocked('reinstall refuses a redirected or root path', path)
    return path


def source_file(path):
    """Checkout files may inherit a collaborative umask; staged artifacts may not."""
    path = _canonical(path)
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
            or info.st_nlink != 1 or info.st_mode & 0o002):
        raise blocked('source is not a regular caller-owned checkout file', path)
    return path


def _private(path):
    path = _canonical(path)
    for directory in reversed((path, *path.parents)):
        if directory == Path('/'):
            continue
        try:
            directory.mkdir(mode=0o700)
        except FileExistsError:
            pass
    return host.private_path(path, directory=True)


def _path_record(path):
    """Validate an owned deletion tree without following any descendant links."""
    path = _canonical(path)
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    if info.st_uid != os.getuid() or not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode)):
        raise blocked('cleanup target is not an ordinary caller-owned path', path)
    # is_mount() misses same-filesystem bind mounts. Never recurse across any
    # mount point, even if its device number equals the parent filesystem.
    mounts = []
    for line in Path('/proc/self/mountinfo').read_text().splitlines():
        raw = line.split()[4]
        mounts.append(Path(re.sub(r'\\([0-7]{3})', lambda match: chr(int(match[1], 8)), raw)))
    if any(mount == path or path in mount.parents for mount in mounts):
        raise blocked('cleanup target contains mounted storage; unmount its owner first', path)
    for base, directories, files in os.walk(path, followlinks=False) if path.is_dir() else []:
        for name in directories + files:
            child = Path(base) / name
            details = child.lstat()
            if details.st_uid != os.getuid():
                raise blocked('cleanup contains another owner; ownership will not be changed', child)
            if stat.S_ISDIR(details.st_mode) and child.is_mount():
                raise blocked('cleanup contains mounted storage', child)
            if not (stat.S_ISDIR(details.st_mode) or stat.S_ISREG(details.st_mode)
                    or stat.S_ISLNK(details.st_mode) or stat.S_ISSOCK(details.st_mode)
                    or stat.S_ISFIFO(details.st_mode)):
                raise blocked('cleanup contains an unsupported special file', child)
    return dict(path=str(path), dev=info.st_dev, ino=info.st_ino,
                mode=stat.S_IMODE(info.st_mode), kind='directory' if stat.S_ISDIR(info.st_mode) else 'file')


def generated_paths(workspace, source_root, locations=None):
    """Select only Nosh namespaces and the selected workspace's generated data.

    Maintenance directories are split at their children so their lock inodes and
    the reinstall recovery tree never become recursive deletion targets.
    """
    locations = locations or roots()
    workspace, source = _canonical(workspace), _canonical(source_root)
    home = _canonical(Path.home())
    protected = (source, workspace, home / '.codex', home / '.cache/nosh',
                 locations['cache'] / 'nosh')
    candidates = []

    def add(path, *, generated=False):
        path = _canonical(path)
        if not generated and any(path == root or path.is_relative_to(root) or root.is_relative_to(path)
                                 for root in protected):
            raise blocked('cleanup overlaps preserved source, session, or tool storage', path)
        if generated and (path.parent != workspace / '.nosh' or path.name not in GENERATED):
            raise blocked('unrecognized workspace cleanup target', path)
        record = _path_record(path)
        if record:
            candidates.append(record)

    defaults = {'config': home / '.config', 'data': home / '.local/share', 'state': home / '.local/state'}
    for kind in ('config', 'data', 'state'):
        for root in sorted({locations[kind], defaults[kind]}):
            for namespace in ('nosh', 'notty'):
                directory = root / namespace
                if not directory.exists() and not directory.is_symlink():
                    continue
                # Preserve persistent coordination, including old refresh runs
                # which may contain the only recovery record for another action.
                if kind == 'state' and namespace == 'nosh':
                    _path_record(directory)
                    for child in sorted(directory.iterdir()):
                        if child.name not in ('refresh', 'reinstall'):
                            add(child)
                else:
                    add(directory)
    if home != workspace and home != source:
        add(home / '.nosh')
    for name in GENERATED:
        add(workspace / '.nosh' / name, generated=True)
    # Runtime roots have fixed user-specific identities. Setup locks remain at
    # their original paths; deleting their inode would permit a second owner.
    setup = setup_runtime_root()
    if setup.exists() or setup.is_symlink():
        _path_record(setup)
        for directory in sorted(setup.iterdir()):
            if not re.fullmatch('[a-f0-9]{24}', directory.name) or not directory.is_dir():
                raise blocked('unrecognized setup runtime entry', directory)
            for child in sorted(directory.iterdir()):
                if child.name != 'lock':
                    # Sockets are removed only after their owning UI exits.
                    if child.is_socket():
                        details = child.lstat()
                        if details.st_uid != os.getuid():
                            raise blocked('setup runtime socket has another owner', child)
                        candidates.append(dict(path=str(child), dev=details.st_dev, ino=details.st_ino,
                                               mode=stat.S_IMODE(details.st_mode), kind='socket'))
                    else:
                        add(child)
    selected = {}
    for item in sorted(candidates, key=lambda entry: (len(Path(entry['path']).parts), entry['path'])):
        path = Path(item['path'])
        if not any(path.is_relative_to(Path(parent)) for parent in selected):
            selected[item['path']] = item
    return list(selected.values())


def _read_records(root, pattern, *, private_root=True):
    root = _canonical(root)
    if not root.exists():
        return []
    if private_root:
        host.private_path(root, directory=True)
    else:
        # Repository index parents historically inherit the caller's umask.
        # Read-only discovery checks the owner and each matched private record
        # without changing the live directory permissions.
        info = root.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o002:
            raise blocked('repository index is not an owned directory safe for inspection', root,
                          shlex.join(['stat', '--', str(root)]))
    records = []
    for path in sorted(root.glob(pattern)):
        try:
            records.append((path, host.read_json(path, maximum=16 * 1024 * 1024)))
        except (OSError, ValueError) as error:
            raise blocked('cannot inspect a private runtime record', path, str(error),
                          shlex.join(['stat', '--', str(path)])) from error
    return records


def _guard(installation, *, noninteractive=False):
    return ['sudo', *(['-n'] if noninteractive else []), '--',
            str(Path(installation['guardPrefix']) / 'bin/nosh-guard')]


def guard_records(installation, *, run=subprocess.run):
    if not installation.get('guardReady'):
        return []
    value = json.loads(call([*_guard(installation, noninteractive=True), 'runs'], run=run, capture=True))
    records = value.get('runs') if isinstance(value, dict) else value
    if not isinstance(records, list) or any(not isinstance(item, dict) or not item.get('runId') for item in records):
        raise blocked('Guard returned an invalid runtime inventory')
    return records


def _snapshot_container(item, kind, **owner):
    config = item.get('Config') or {}
    return dict(id=item['Id'], image=item.get('Image'), name=item.get('Name', '').lstrip('/'), kind=kind,
                labels=config.get('Labels') or {}, user=config.get('User', ''),
                mounts=[{key: mount.get(key) for key in ('Type', 'Source', 'Destination', 'RW')}
                        for mount in item.get('Mounts', [])],
                entrypoint=config.get('Entrypoint'), command=config.get('Cmd'), **owner)


def burp_records(locations, installation, documents, networks, *, run=subprocess.run):
    """Read receipts without relying on the installed CLI's capture version."""
    sessions = []
    for state in {locations['state'], Path.home() / '.local/state'}:
        for path, record in _read_records(state / 'nosh/burp', '*/session.json'):
            if (record.get('schemaVersion') != 1 or record.get('provider') != 'burp' or record.get('ownerUid') != os.getuid()
                    or record.get('captureId') != path.parent.name or record.get('root') != str(path.parent)):
                raise blocked('invalid private Burp ownership receipt', path)
            sessions.append(dict(record, cleanupOwner=dict(privileged=False, ownerUid=os.getuid(), root=str(path.parent.parent))))
    claimed = {(item.get('Config', {}).get('Labels') or item.get('Labels') or {}).get(key)
               for item in [*documents, *networks] for key in ('io.notty.burp.capture', 'io.notty.burp.viewer', 'io.notty.guard.http-run')}
    if claimed - {None, *(record['captureId'] for record in sessions)}:
        helper = source_file(ROOT / 'scripts/nosh-reinstall-burp-inventory.py')
        output = json.loads(call(['sudo', '-n', '--', 'python3', '-I', '-S', str(helper)], run=run, capture=True))
        values = output.get('captures') if isinstance(output, dict) else None
        if not isinstance(values, list):
            raise blocked('invalid privileged Burp ownership inventory')
        for record in values:
            if (not isinstance(record, dict) or record.get('provider') != 'burp' or record.get('schemaVersion') != 1
                    or type(record.get('ownerUid')) is not int or record['ownerUid'] < 0
                    or record.get('root') != '/var/lib/nosh-guard/burp/' + str(record.get('captureId'))):
                raise blocked('invalid privileged Burp ownership record')
            sessions.append(dict(record, cleanupOwner=dict(privileged=True, ownerUid=record['ownerUid'], root='/var/lib/nosh-guard/burp')))
    identities = [record.get('captureId') for record in sessions]
    if len(set(identities)) != len(identities) or any(not re.fullmatch(r'[a-f0-9-]{36}', str(value)) for value in identities):
        raise blocked('ambiguous Burp session identity')
    return sessions


def stop_burp_sessions(plan, prepared=None, *, run=subprocess.run):
    records = {record['captureId']: record for record in
               [*plan['runtime']['containers'], *plan['runtime'].get('networks', [])]
               if record.get('kind') == 'burp'}
    if not records:
        return
    if prepared is None:
        raise blocked('verified replacement runtime is required for capture cleanup')
    refresh_install.verify_prepared(prepared['installation'])
    bundles = list(Path(prepared['installation']['payload']).glob('bundle/*/payload'))
    if len(bundles) != 1:
        raise blocked('replacement bundle has no unambiguous capture cleanup runtime')
    payload = bundles[0]
    runtime = source_file(payload / 'runtime/node')
    helper = source_file(payload / 'scripts/nosh-reinstall-burp-stop.mjs')
    if not os.access(runtime, os.X_OK):
        raise blocked('replacement Node runtime is not executable', runtime)
    for identity, record in sorted(records.items()):
        owner = record['cleanupOwner']
        command = [str(runtime), str(helper), identity, str(owner['ownerUid']), owner['root']]
        if owner['privileged']:
            command = ['sudo', '--', *command]
        call(command, run=run, env={key: value for key, value in os.environ.items() if key not in ('NODE_OPTIONS', 'NODE_PATH')})


def inventory_containers(locations, installation, *, run=subprocess.run):
    """Corroborate labels with private records, never image tags or ABI labels."""
    documents = install_reset.docker_objects('container', run=run)
    network_ids = sorted(set(call(['docker', 'network', 'ls', '--quiet', '--no-trunc'],
                                 run=run, capture=True).split()))
    if any(not ID.fullmatch(identity) for identity in network_ids):
        raise blocked('Docker returned an invalid network identity')
    networks = refresh_runtime._inspected(call(['docker', 'network', 'inspect', *network_ids],
        run=run, capture=True), network_ids) if network_ids else []
    burp = burp_records(locations, installation, documents, networks, run=run)
    state_roots = {locations['state'], Path.home() / '.local/state'}
    pairs = []
    for root in sorted(state_roots):
        for path, record in _read_records(root / 'nosh/pairs', '*/pair.json'):
            if (not isinstance(record, dict) or not PAIR_ID.fullmatch(str(record.get('pairId', '')))
                    or not Path(record.get('workspace', '')).is_absolute()):
                raise blocked('cannot establish ordinary pair record ownership', path)
            pairs.append((path, record))
    needs_guard = any(((item.get('Config') or {}).get('Labels') or {}).get(key)
                      for item in documents for key in ('io.notty.guard.managed', 'io.notty.guard.http-attempt'))
    runs = guard_records(installation, run=run) if needs_guard else []
    run_index = {record['runId']: record for record in runs}
    flows = {}
    for path, record in _read_records(Path.home() / '.nosh/http-captures', '*.json'):
        if (not isinstance(record, dict) or record.get('schemaVersion') != 1
                or path.stem != record.get('runId') or not Path(record.get('flowPath', '')).is_absolute()):
            raise blocked('cannot establish HTTP capture index ownership', path)
        flows[record['flowPath']] = str(path)
    setup_root = setup_runtime_root()
    ui = {}
    if setup_root.exists():
        host.private_path(setup_root, directory=True)
        for directory in sorted(setup_root.iterdir()):
            if not re.fullmatch('[a-f0-9]{24}', directory.name):
                raise blocked('unrecognized setup runtime directory', directory)
            host.private_path(directory, directory=True)
            cid = directory / 'container.id'
            if cid.exists() or cid.is_symlink():
                host.private_path(cid)
                value = cid.read_text().strip()
                if not ID.fullmatch(value):
                    raise blocked('setup container identity is incomplete', cid)
                ui[value] = str(directory)
    selected, unknown = [], []
    for item in documents:
        labels = (item.get('Config') or {}).get('Labels') or {}
        identity = item['Id']
        burp_match = []
        for session in burp:
            recorder = session.get('recorder') or {}
            desktop = (identity == session.get('containerId') and item.get('Image') == session.get('imageId')
                       and labels.get('io.notty.burp.capture') == session['captureId']
                       and labels.get('io.notty.burp.attempt') == session.get('attemptId'))
            capture = (identity == recorder.get('containerId')
                       and labels.get('io.notty.guard.http-run') == session['captureId']
                       and labels.get('io.notty.guard.http-attempt') == recorder.get('attemptId')
                       and item.get('Config', {}).get('Image', '').endswith('@' + str(recorder.get('collectorIdentity', {}).get('collectorImageDigest', 'INVALID'))))
            viewer = session.get('viewer') or {}
            viewer_matches = (identity == viewer.get('containerId')
                       and labels.get('io.notty.burp.viewer') == session['captureId']
                       and labels.get('io.notty.burp.attempt') == viewer.get('attemptId')
                       and item.get('Config', {}).get('Image', '').endswith('@' + str(recorder.get('collectorIdentity', {}).get('collectorImageDigest', 'INVALID'))))
            if desktop or capture or viewer_matches:
                burp_match.append(session)
        if len(burp_match) == 1:
            selected.append(_snapshot_container(item, 'burp', captureId=burp_match[0]['captureId'], cleanupOwner=burp_match[0]['cleanupOwner']))
            continue
        managed = labels.get('io.notty.guard.managed') == 'true'
        if managed:
            run_id = labels.get('io.notty.guard.run-id')
            record = run_index.get(run_id, {})
            if record.get('containerId') == identity:
                selected.append(_snapshot_container(item, 'guard', guardRun=run_id))
                continue
            # The shared gateway is daemon-owned and backed by its fixed state
            # mount, rather than by a workload run ID.
            mounts = item.get('Mounts', [])
            if labels.get('io.notty.guard.component') == 'egress' and any(
                    mount.get('Type') == 'bind' and mount.get('Source') == '/var/lib/nosh-guard/policies'
                    and mount.get('Destination') == '/var/lib/nosh-guard/policies' for mount in mounts
            ) and installation.get('guardReady'):
                selected.append(_snapshot_container(item, 'gateway'))
                continue
        elif labels.get('io.notty.pair.id'):
            matches = [(path, record) for path, record in pairs
                       if record['pairId'] == labels.get('io.notty.pair.id')
                       and record['workspace'] == labels.get('io.notty.pair.workspace')]
            role = labels.get('io.notty.pair.role')
            if len(matches) == 1 and role in ('workload', 'service'):
                path, record = matches[0]
                if (record.get(role + 'Id') == identity
                        and record.get(role + 'ImageId') == item.get('Image')):
                    selected.append(_snapshot_container(item, 'pair', record=str(path), pair=record['pairId'],
                                                        workspace=record['workspace']))
                    continue
        elif labels.get('io.notty.guard.http-attempt'):
            run_id = labels.get('io.notty.guard.http-run')
            record = run_index.get(run_id, {})
            session = record.get('httpCaptureSession') or {}
            if (session.get('attemptId') == labels['io.notty.guard.http-attempt']
                    and session.get('containerId') in (None, identity)):
                selected.append(_snapshot_container(item, 'capture', guardRun=run_id))
                continue
        if identity in ui and install_reset.setup_container(item, Path(ui[identity])):
            selected.append(_snapshot_container(item, 'setup', runtime=ui[identity]))
            continue
        config = item.get('Config') or {}
        viewer_mounts = [mount for mount in item.get('Mounts', []) if mount.get('Type') == 'bind'
                         and mount.get('Destination') == '/capture/flows.mitm' and mount.get('RW') is False
                         and mount.get('Source') in flows]
        if (len(viewer_mounts) == 1 and config.get('Entrypoint') == ['mitmweb']
                and config.get('User') in (f'{os.getuid()}:{os.getgid()}', '0:0')
                and config.get('Cmd') == ['--no-server', '--rfile', '/capture/flows.mitm', '--web-host',
                     '0.0.0.0', '--web-port', '8081', '--no-web-open-browser', '--set', 'confdir=/tmp/mitmproxy']):
            selected.append(_snapshot_container(item, 'viewer', record=flows[viewer_mounts[0]['Source']]))
            continue
        if (managed or labels.get('io.notty.burp.capture') or labels.get('io.notty.burp.viewer') or labels.get('io.notty.pair.id') or labels.get('io.notty.guard.http-attempt')
                or labels.get('io.notty.setup.workspace') or identity in ui):
            unknown.append(dict(id=identity, reason='Nosh labels or state exist, but independent ownership evidence does not match.'))
    # A collector can disappear while its private network cleanup is pending.
    # Do not erase the Guard receipt unless an inventoried lifecycle owner can
    # finish cleanup; labels alone authorize inspection, never deletion.
    owned_networks = []
    selected_runs = {record.get('guardRun') for record in selected if record['kind'] in ('guard', 'capture')}
    for network in networks:
        labels = network.get('Labels') or {}
        matching = []
        for session in burp:
            recorder = session.get('recorder') or {}
            desktop = (network['Id'] == session.get('networkId')
                       and labels.get('io.notty.burp.capture') == session['captureId']
                       and labels.get('io.notty.burp.attempt') == session.get('attemptId'))
            capture = (network['Id'] == recorder.get('networkId')
                       and labels.get('io.notty.guard.http-run') == session['captureId']
                       and labels.get('io.notty.guard.http-attempt') == recorder.get('attemptId'))
            if desktop or capture: matching.append(session)
        if len(matching) == 1:
            owned_networks.append(dict(id=network['Id'], kind='burp', captureId=matching[0]['captureId'], cleanupOwner=matching[0]['cleanupOwner']))
            continue
        if labels.get('io.notty.burp.capture'):
            raise blocked('Burp network has no verified cleanup owner', network['Id'],
                          shlex.join(['docker', 'network', 'inspect', network['Id']]))
        attempt, run_id = labels.get('io.notty.guard.http-attempt'), labels.get('io.notty.guard.http-run')
        if not attempt and not run_id:
            continue
        session = (run_index.get(run_id) or {}).get('httpCaptureSession') or {}
        if (run_id not in selected_runs or not attempt or session.get('attemptId') != attempt
                or session.get('networkId') != network['Id']):
            raise blocked('HTTP capture network has no verified selected cleanup owner',
                          network['Id'], shlex.join(['docker', 'network', 'inspect', network['Id']]),
                          'Finish cleanup through the owning Guard run before retrying reinstall; '
                          'the network and its ownership records were retained.')
        owned_networks.append(dict(id=network['Id'], guardRun=run_id, attempt=attempt))
    return dict(containers=selected, unknown=unknown, networks=owned_networks,
                uiRuntimes=sorted(set(ui.values())))


def assert_no_qemu_sessions(locations):
    """Do not erase VM disks or the only records of a live external VM."""
    state_roots = {locations['state'], Path.home() / '.local/state'}
    config_roots = {locations['config'], Path.home() / '.config'}
    roots = {root / 'nosh/qemu' for root in state_roots}
    for root in state_roots:
        for path, document in _read_records(root / 'nosh/repositories', '*/qemu-roots.json', private_root=False):
            values = document.get('roots') if isinstance(document, dict) else None
            if not isinstance(values, list) or any(not isinstance(value, str) or not Path(value).is_absolute() for value in values):
                raise blocked('invalid QEMU root registry; preserve it for inspection', path)
            roots.update(Path(value) for value in values)
    for root in config_roots:
        for path, document in _read_records(root / 'nosh/repositories', '*/profile.json', private_root=False):
            try:
                value = document.get('profile', {}).get('host', {}).get('qemuStateDir', '')
            except AttributeError:
                raise blocked('cannot establish custom QEMU storage from host profile', path)
            if value:
                if not isinstance(value, str) or not Path(value).is_absolute():
                    raise blocked('invalid custom QEMU storage path', path)
                roots.add(Path(value))
    for root in sorted(roots):
        root = _canonical(root)
        if root.exists():
            for session in root.glob('*/session.json'):
                raise blocked('registered QEMU sessions must be explicitly reset before reinstall', session,
                              'Inspect the session with nosh --qemu status; preserve any needed VM files, '
                              'then use its QEMU reset command before retrying. No VM disk was removed.')


def discover(workspace, source_root=ROOT, *, run=subprocess.run):
    identity = host.workspace_identity(workspace)
    source = _canonical(source_root)
    installation = refresh_install.discover(source, run=run)
    if installation['packaged']:
        raise blocked('nosh reinstall supports the standalone source installation only',
                      'Package-managed installations require an explicit package workflow; no changes were made.')
    if installation['guardPrefix'] != '/opt/notty':
        raise blocked('nosh reinstall requires the standalone /opt/notty installation', installation['guardPrefix'])
    if not (source / '.git').exists():
        raise blocked('nosh reinstall must run from the current source checkout', source)
    for relative in ('docker/Dockerfile.nosh', 'docker/Dockerfile.nosh-setup',
                     'scripts/build-nosh-guard-host-bundle.sh', 'scripts/install-nosh-launchers.sh'):
        source_file(source / relative)
    locations = roots()
    assert_no_qemu_sessions(locations)
    containers = inventory_containers(locations, installation, run=run)
    if containers['unknown']:
        raise blocked('Nosh container ownership could not be verified',
                      *(entry['id'] + ': ' + entry['reason'] for entry in containers['unknown']),
                      'Inspect these exact container IDs and their owning runtime records before retrying.')
    return dict(schemaVersion=1, workspace=identity['path'], identity=identity, sourceRoot=str(source),
                installation=installation, locations={key: str(value) for key, value in locations.items()},
                runtime=containers, paths=generated_paths(Path(identity['path']), source, locations),
                activeImageBuilds=refresh_runtime.active_image_builds(identity['path']),
                preserved=['source and Dockerfiles', '~/.codex and session protection', 'tool and Docker caches',
                           'other workspaces .nosh', 'maintenance locks and reinstall recovery journals'])


def _image(reference, abi, *, run=subprocess.run):
    value = json.loads(call(['docker', 'image', 'inspect', reference], run=run, capture=True))
    if not isinstance(value, list) or len(value) != 1:
        raise blocked('replacement image inspection is ambiguous', reference)
    item = value[0]
    if not IMAGE_ID.fullmatch(str(item.get('Id', ''))) or (item.get('Config', {}).get('Labels') or {}).get(abi) != '1':
        raise blocked('replacement image identity or ABI is invalid', reference, abi + '=1 required')
    if reference.startswith('sha256:') and item['Id'] != reference:
        raise blocked('replacement image identity changed', reference)
    return item['Id']


def build_prerequisites(plan, *, run=subprocess.run):
    """Require local pinned bases and tool bundles; never acquire either."""
    source = Path(plan['sourceRoot'])
    bases = set()
    for filename in ('docker/Dockerfile.nosh', 'docker/Dockerfile.nosh-setup',
                     'docker/Dockerfile.nosh-guard-host-bundle'):
        path = source_file(source / filename)
        content = path.read_text()
        arguments = dict(re.findall(r'^ARG\s+([A-Za-z_][A-Za-z0-9_]*)=([^\s]+)\s*$', content, re.M))
        stages = set()
        for match in re.finditer(r'^FROM\s+(\S+)(?:\s+AS\s+(\S+))?\s*$', content, re.M | re.I):
            base = match[1]
            if base not in stages and base != 'scratch':
                base = re.sub(r'\$\{([A-Za-z_][A-Za-z0-9_]*)\}',
                              lambda value: arguments.get(value[1], value[0]), base)
                if '$' in base or not re.search(r'@sha256:[a-f0-9]{64}$', base):
                    raise blocked('replacement Dockerfile does not use a pinned local base', path, base)
                bases.add(base)
            if match[2]:
                stages.add(match[2])
    for base in sorted(bases):
        result = run(['docker', 'image', 'inspect', base], check=False, text=True, capture_output=True, timeout=30)
        if result.returncode:
            raise blocked('required build base is missing; provide it before reinstall', base)
        images = json.loads(result.stdout)
        if (not isinstance(images, list) or len(images) != 1
                or not IMAGE_ID.fullmatch(str(images[0].get('Id', '')))):
            raise blocked('local build base inspection is invalid', base)
    selected = tool_cache.required_tools(source / 'docker/Dockerfile.nosh', 'local')
    platform = tool_cache.target_platform()
    missing = [name for name in selected if tool_cache.current(tool_cache.root(), name, platform) is None]
    if missing:
        raise blocked('required tool bundles are missing; provide them before reinstall',
                      ', '.join(missing) + ' for ' + platform,
                      'Expected verified cache: ' + str(tool_cache.root()))


def prepare(plan, directory, *, run=subprocess.run):
    """Cached sequential builds, each checkpointed before any teardown."""
    directory = _private(directory)
    progress_path = directory / 'preparation.json'
    progress = host.read_json(progress_path) if progress_path.exists() else dict(images=[])
    run_id = plan['runId']
    username = pwd.getpwuid(os.getuid()).pw_name
    if 'installation' not in progress or len(progress['images']) != len(CORE_IMAGES):
        build_prerequisites(plan, run=run)
    for name, reference, dockerfile, target, abi in CORE_IMAGES:
        existing = next((image for image in progress['images'] if image['name'] == name), None)
        if existing:
            if _image(existing['id'], abi, run=run) != existing['id']:
                raise blocked('staged image changed', existing['staged'])
            continue
        staged = f'nosh-reinstall:{run_id}-{name}'
        argv = ['docker', 'build', '--pull=false', '--file', str(Path(plan['sourceRoot']) / dockerfile), '--tag', staged]
        if target:
            argv += ['--target', target, '--build-arg', 'USERNAME=' + username,
                     '--build-arg', f'USER_UID={os.getuid()}', '--build-arg', f'USER_GID={os.getgid()}']
        print(f'Preparing {reference} with the existing Docker cache...', flush=True)
        argv += [plan['sourceRoot']]
        if target == 'local':
            argv = ['python3', '-I', '-S', str(Path(plan['sourceRoot']) / 'scripts/nosh-cache.py'),
                    'run', '--file', str(Path(plan['sourceRoot']) / dockerfile), '--target', target, '--', *argv]
        call(argv, run=run, env={**os.environ, 'NOSH_TOOL_CACHE_MODE': 'cache-only', 'DOCKER_BUILDKIT': '1'})
        progress['images'].append(dict(name=name, reference=reference, staged=staged,
                                       id=_image(staged, abi, run=run), abi=abi))
        host.write_json(progress_path, progress)
    if 'installation' not in progress:
        # The replacement is deliberately fresh: refresh's optional image-choice
        # backup is disabled by using an absent path within this private stage.
        selected = next(image for image in progress['images'] if image['name'] == 'setup')
        installation = dict(plan['installation'], setupImage=selected['id'],
                            imageConfig=str(directory / 'fresh-image-selection.conf'))
        attempt = _private(directory / ('guard-' + uuid.uuid4().hex))
        replacement = refresh_install.prepare(dict(plan, installation=installation, allowPreparation=True), attempt, run=run)
        for argv in replacement['uninstallCommands']:
            if 'uninstall' in argv:
                argv.extend(['--purge-all-config', '--purge-state'])
        progress['installation'] = replacement
        host.write_json(progress_path, progress)
    verify_prepared(progress, run=run)
    return progress


def verify_prepared(prepared, *, run=subprocess.run):
    for image in prepared['images']:
        if _image(image['id'], image['abi'], run=run) != image['id']:
            raise blocked('staged image identity changed', image['id'])
    refresh_install.verify_prepared(prepared['installation'])


def _save(directory, journal):
    host.write_json(Path(directory) / 'journal.json', journal)


def _current_container(identity, *, run):
    listing = call(['docker', 'ps', '-aq', '--no-trunc'], run=run, capture=True).split()
    if any(not ID.fullmatch(value) for value in listing):
        raise blocked('Docker returned invalid container IDs')
    if identity not in listing:
        return None
    return refresh_runtime._inspected(call(['docker', 'inspect', identity], run=run, capture=True), [identity])[0]


def _verified_container(record, *, run):
    current = _current_container(record['id'], run=run)
    if current is None:
        return None
    snapshot = _snapshot_container(current, record['kind'])
    if any(snapshot[key] != record[key] for key in snapshot):
        raise blocked('container identity or ownership changed during reinstall', record['id'])
    return current


def stop_background(plan, *, run=subprocess.run):
    for runtime in plan['runtime']['uiRuntimes']:
        path = Path(runtime)
        control = path / 'control.sock'
        if control.exists():
            info = control.lstat()
            if not stat.S_ISSOCK(info.st_mode) or info.st_uid != os.getuid():
                raise blocked('setup control endpoint ownership changed', control)
            try:
                web_host.control(path, 'stop')
            except (ConnectionRefusedError, FileNotFoundError):
                pass
    for build in plan['activeImageBuilds']:
        if build['status'] in ('preparing', 'running'):
            call(['python3', '-I', '-S', str(Path(plan['sourceRoot']) / 'scripts/nosh-image.py'),
                  'cancel', build['buildId']], run=run)
    deadline = time.monotonic() + 180
    while refresh_runtime.active_image_builds(plan['workspace']):
        if time.monotonic() >= deadline:
            raise blocked('image build cleanup has not completed; retain its state and resume after cleanup')
        time.sleep(0.5)


def stop_containers(plan, prepared=None, *, run=subprocess.run):
    stop_burp_sessions(plan, prepared, run=run)
    for record in plan['runtime']['containers']:
        current = _verified_container(record, run=run)
        if current and (current.get('State') or {}).get('Running'):
            if record['kind'] in ('guard', 'capture'):
                call([*_guard(plan['installation']), 'run', '--action', 'stop', '--name', record['guardRun']], run=run)
            else:
                call(['docker', 'stop', record['id']], run=run)


def remove_containers(plan, *, run=subprocess.run, checkpoint=None):
    guard = _guard(plan['installation'])
    stopped_guard = set()
    # Let lifecycle owners finalize capture and enforcement before direct cleanup.
    for record in plan['runtime']['containers']:
        if record['kind'] not in ('guard', 'capture') or record['guardRun'] in stopped_guard:
            continue
        current = _verified_container(record, run=run)
        if current:
            call([*guard, 'run', '--action', 'stop', '--name', record['guardRun']], run=run)
        stopped_guard.add(record['guardRun'])
    for record in plan['runtime']['containers']:
        current = _verified_container(record, run=run)
        if current and (current.get('State') or {}).get('Running'):
            call(['docker', 'stop', record['id']], run=run)
        current = _verified_container(record, run=run)
        if current:
            if (current.get('State') or {}).get('Running'):
                raise blocked('container is still running after stop', record['id'])
            call(['docker', 'rm', record['id']], run=run)
        if _current_container(record['id'], run=run) is not None:
            raise blocked('container still exists after removal', record['id'])
        if checkpoint:
            checkpoint(record['id'])


def remove_paths(plan, *, checkpoint=None):
    """No content backups; record identity and deletion receipts only."""
    for record in plan['paths']:
        path = Path(record['path'])
        try:
            info = path.lstat()
        except FileNotFoundError:
            if checkpoint:
                checkpoint(str(path))
            continue
        if (info.st_dev, info.st_ino, stat.S_IMODE(info.st_mode), info.st_uid) != (
                record['dev'], record['ino'], record['mode'], os.getuid()):
            raise blocked('cleanup path changed since inventory; preserve and inspect it', path)
        if record['kind'] == 'socket':
            if not stat.S_ISSOCK(info.st_mode):
                raise blocked('setup runtime socket changed type', path)
            path.unlink()
        else:
            if _path_record(path) != record:
                raise blocked('cleanup path no longer matches its owned boundary', path)
            if record['kind'] == 'directory':
                if not shutil.rmtree.avoids_symlink_attacks:
                    raise blocked('this Python lacks safe recursive deletion; provide the required host Python')
                shutil.rmtree(path)
            else:
                path.unlink()
        if checkpoint:
            checkpoint(str(path))


def _publication(prepared, *, run):
    for image in prepared['images']:
        _image(image['id'], image['abi'], run=run)
        call(['docker', 'tag', image['id'], image['reference']], run=run)
        if _image(image['reference'], image['abi'], run=run) != image['id']:
            raise blocked('replacement image tag did not publish the staged identity', image['reference'])


def execute(journal, directory, *, run=subprocess.run):
    directory = Path(directory)
    plan = journal['plan']
    completed = journal.setdefault('completed', [])
    results = journal.setdefault('results', {})

    def stage(name, action):
        if name in completed:
            return results.get(name)
        journal['stage'] = name
        _save(directory, journal)
        result = action()
        results[name] = result
        completed.append(name)
        _save(directory, journal)
        return result

    if host.workspace_identity(plan['workspace']) != plan['identity']:
        raise blocked('selected workspace identity changed; source and state are retained')
    prepared = stage('prepare', lambda: prepare(dict(plan, runId=journal['runId']), directory / 'staging', run=run))
    verify_prepared(prepared, run=run)
    recovery = shlex.join(['python3', '-I', '-S', str(Path(plan['sourceRoot']) / 'scripts/nosh-reinstall.py'),
                          '--resume', journal['runId']])
    stage('stop-background', lambda: stop_background(plan, run=run))
    # Foreground launchers can hold shared startup locks until their container exits.
    # Stop only the inventoried immutable IDs before requesting the exclusive lock.
    stage('stop-containers', lambda: stop_containers(plan, prepared, run=run))
    with maintenance.reserve(plan['workspace'], journal['runId'], recovery, all_workspaces=True):
        if 'uninstall' not in completed and plan['installation'].get('guardReady'):
            stage('reserve-guard', lambda: call([*_guard(plan['installation']), 'workspace', 'reserve',
                  '--workdir', plan['workspace'], '--reservation', journal['runId'], '--all-workspaces'], run=run, capture=True))
        def container_checkpoint(identity):
            results.setdefault('removedContainerIds', [])
            if identity not in results['removedContainerIds']:
                results['removedContainerIds'].append(identity)
            _save(directory, journal)
        stage('remove-containers', lambda: remove_containers(plan, run=run, checkpoint=container_checkpoint))
        # With both startup reservations held, any new Nosh object is evidence
        # of an uncoordinated launch. Do not erase the ownership records for it.
        if 'uninstall' not in completed:
            fresh = inventory_containers({key: Path(value) for key, value in plan['locations'].items()},
                                         plan['installation'], run=run)
            if fresh['containers'] or fresh['unknown'] or fresh.get('networks'):
                raise blocked('new or unresolved Nosh resources appeared before uninstall',
                              *(item['id'] for item in [*fresh['containers'], *fresh['unknown'], *fresh.get('networks', [])]))
        stage('uninstall', lambda: refresh_install.uninstall(prepared['installation'], run=run))
        def path_checkpoint(path):
            results.setdefault('removedPaths', [])
            if path not in results['removedPaths']:
                results['removedPaths'].append(path)
            _save(directory, journal)
        stage('purge-state', lambda: remove_paths(plan, checkpoint=path_checkpoint))
        stage('publish-images', lambda: _publication(prepared, run=run))
        def install():
            verify_prepared(prepared, run=run)
            # Do not call refresh_install.reinstall: refresh restores operator
            # image choices. Reinstall intentionally starts with fresh choices.
            for argv in prepared['installation']['reinstallCommands']:
                call(argv, run=run)
        stage('install', install)
        def verify():
            report = refresh_install.discover(Path(plan['sourceRoot']), run=run)
            if not report.get('guardReady') or not report.get('launchersReady'):
                raise blocked('replacement installation did not pass its readiness check',
                              json.dumps({key: report.get(key) for key in ('launchersReady', 'guardReady', 'binDir', 'guardPrefix')}))
            for image in prepared['images']:
                if _image(image['reference'], image['abi'], run=run) != image['id']:
                    raise blocked('published core image changed', image['reference'])
            if (Path(plan['workspace']) / '.nosh/setup.json').exists():
                raise blocked('selected workspace configuration reappeared before verification')
            remaining = {item['Id'] for item in install_reset.docker_objects('container', run=run)}
            if remaining & {item['id'] for item in plan['runtime']['containers']}:
                raise blocked('selected containers remain after reinstall')
            return dict(ready=True, configured=False)
        stage('verify', verify)
        maintenance.complete(plan['workspace'], journal['runId'])
        journal['stage'] = 'complete'
        journal['complete'] = True
        _save(directory, journal)
    return journal


def runs_root():
    return _canonical(roots()['state'] / 'nosh/reinstall/runs')


@contextmanager
def journal_lock(directory):
    descriptor = os.open(Path(directory) / 'lock', os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1 or info.st_mode & 0o077:
            raise blocked('unsafe reinstall journal lock')
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise blocked('this reinstall is already running; wait for its current operation') from None
        yield
    finally:
        os.close(descriptor)


def show(plan):
    print('Fresh reinstall from: ' + plan['sourceRoot'])
    print('Selected workspace: ' + plan['workspace'])
    print('Prepare cached replacements: nosh-dev, nosh-service, nosh-setup, and the standalone Guard bundle.')
    print(f'Remove {len(plan["runtime"]["containers"])} verified Nosh containers across projects.')
    for item in plan['runtime']['containers']:
        print(f'  {item["kind"]}: {item["id"]} ({item["name"]})')
    print('Purge Nosh authentication, settings, policies, evidence, and runtime state:')
    for item in plan['paths']:
        print('  ' + item['path'])
    print('  /etc/nosh-guard and /var/lib/nosh-guard (verified Guard installer)')
    print('Preserve: ' + '; '.join(plan['preserved']) + '.')


def main(argv=None, *, source_root=ROOT, run=subprocess.run):
    parser = argparse.ArgumentParser(prog='nosh reinstall', description=__doc__, epilog=(
        'The command authorizes removal of all verified Nosh containers across projects, including their writable layers; '
        'fresh Nosh configuration, authentication, policy, evidence and runtime state; and the selected workspace\'s '
        'generated .nosh setup.json, project.json and policy directory. Source, Dockerfiles, unknown workspace files, '
        'other workspaces\' .nosh, Codex sessions and session protection, tool caches, Docker caches, maintenance locks '
        'and recovery journals are preserved. No routine confirmation is requested and Setup is not started automatically.'))
    parser.add_argument('--workdir', default=None, help='selected workspace (default: current directory)')
    parser.add_argument('--dry-run', action='store_true', help='read-only inventory; do not prepare, stop, or remove anything')
    parser.add_argument('--resume', metavar='RUN_ID', help='resume the same private reinstall journal')
    args = parser.parse_args(argv)
    if args.resume and not RUN_ID.fullmatch(args.resume):
        parser.error('--resume requires the 32-character reinstall run ID')
    host_only()
    endpoint = os.environ.get('DOCKER_HOST') or call(
        ['docker', 'context', 'inspect', '--format', '{{.Endpoints.docker.Host}}'], run=run, capture=True).strip()
    if not endpoint.startswith('unix:///'):
        raise blocked('reinstall requires a local Docker Unix socket', endpoint)
    if not (args.resume and args.dry_run):
        authenticate(args, run=run)
    if args.resume:
        directory = runs_root() / args.resume
        host.private_path(directory, directory=True)
        journal = host.read_json(directory / 'journal.json')
        if (journal.get('schemaVersion') != 1 or journal.get('operation') != 'reinstall'
                or journal.get('runId') != args.resume or journal.get('uid') != os.getuid()
                or journal.get('sourceRoot') != str(Path(source_root).resolve())):
            raise blocked('reinstall journal does not match this user and source checkout', directory)
        if args.workdir and str(Path(args.workdir).resolve()) != journal['plan']['workspace']:
            raise blocked('--workdir cannot change a resumed reinstall scope')
        show(journal['plan'])
        if args.dry_run:
            print('Dry run: no changes made. Recorded stage: ' + journal['stage'])
            return 0
    else:
        try:
            plan = discover(args.workdir or os.getcwd(), source_root, run=run)
        except Exception:
            print('Reinstall stopped during discovery; no rebuild or cleanup began and no new recovery journal was created.', file=sys.stderr)
            raise
        show(plan)
        if args.dry_run:
            print('Dry run: no changes made.')
            return 0
        run_id = uuid.uuid4().hex
        directory = _private(runs_root() / run_id)
        journal = dict(schemaVersion=1, operation='reinstall', runId=run_id, uid=os.getuid(),
                       sourceRoot=str(Path(source_root).resolve()), plan=plan, completed=[], results={}, stage='discovered')
        _save(directory, journal)
    recovery = shlex.join(['python3', '-I', '-S', str(Path(source_root).resolve() / 'scripts/nosh-reinstall.py'),
                          '--resume', journal['runId']])
    print('Recovery: ' + recovery, flush=True)
    try:
        with journal_lock(directory):
            if not journal.get('complete'):
                execute(journal, directory, run=run)
    except BaseException as error:
        print(f'Reinstall stopped at {journal.get("stage", "unknown")}; changes may have started.', file=sys.stderr)
        print('Recovery: ' + recovery, file=sys.stderr)
        if isinstance(error, KeyboardInterrupt):
            raise blocked('reinstall interrupted; retain its journal and staged replacement') from error
        raise
    print('Reinstall complete. The selected workspace is unconfigured.')
    print('Next: ' + shlex.join(['nosh', 'setup', '--workdir', journal['plan']['workspace']]))
    return 0


def cli(argv=None, *, source_root=ROOT):
    try:
        return main(argv, source_root=source_root)
    except (Exception, KeyboardInterrupt) as error:
        diagnostic = describe(error, operation='reinstall')
        print(str(diagnostic), file=sys.stderr)
        return 1
