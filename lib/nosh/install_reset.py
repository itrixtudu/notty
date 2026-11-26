"""Host installation reset. Project source and every repo/.nosh stay intact."""
import argparse
from contextlib import ExitStack
import fcntl
import hashlib
import os
from pathlib import Path
import re
import shlex
import shutil
import stat
import subprocess
import sys
import time
import uuid

from nosh import bash_path, maintenance, refresh_install, refresh_runtime
from nosh.diagnostics import LaunchDiagnostic, describe, safe
from nosh.setup import host, web_host

IMAGE_LABELS = ('io.notty.setup.ui-abi', 'io.notty.guard.runner-abi',
                'io.notty.guard.policy-tooling-abi', 'io.notty.guard.egress-abi',
                'io.notty.nosh-guard-host-bundle')


def blocked(summary, why, *next_steps, found=()):
    return LaunchDiagnostic(summary, found=found, why=why, next_steps=next_steps,
                            expected='Resolve this condition, then rerun reset for the same project.')


def inspect_path(path):
    return shlex.join(['stat', '-c', '%U:%G %u:%g %a %F %n', '--', str(path)])


def changed(summary, path=None):
    return blocked(summary, 'The resource no longer matches the inventory. Continuing could change unreviewed data.',
                   inspect_path(path) if path else 'Finish concurrent Nosh operations before retrying.')


def call(argv, *, run=subprocess.run, capture=False):
    result = run(list(map(str, argv)), check=False, text=True, capture_output=capture,
                 timeout=60 if capture else None)
    if result.returncode:
        raise blocked('reset operation failed',
                      'The command failed, so its changes cannot be assumed complete. Reset is incomplete.',
                      'Inspect the failed command output; correct the reported cause before retrying.',
                      found=['Command: ' + shlex.join(list(map(str, argv))),
                             f'Exit status: {result.returncode}',
                             (result.stderr or '').strip() if capture else 'See command output above.'])
    return result.stdout if capture else result


def host_only():
    if os.geteuid() == 0 or any(os.environ.get(key) for key in ('SUDO_UID', 'SUDO_GID', 'SUDO_USER')):
        raise blocked('reset was started as root or through sudo',
                      'Reset must identify your user-owned state; running the whole command as root selects the wrong scope.',
                      'Run reset.sh from your normal host shell without sudo. Only privileged uninstall steps use sudo.')
    if (Path('/.dockerenv').exists() or Path('/run/.containerenv').exists()
            or os.environ.get('container')):
        raise blocked('reset was started inside a container',
                      'This container may be one of the resources being reset, and it cannot reliably inspect host ownership.',
                      'Open a host terminal outside Nosh and run reset.sh there.')
    missing = [name for name in ('docker', 'sudo', 'systemctl') if not shutil.which(name)]
    if missing:
        raise blocked('required host tools are missing',
                      'Reset needs these tools to inventory resources and remove the installation; it does not acquire dependencies.',
                      'Provide these tools on the host: ' + ', '.join(missing), found=missing)


def roots():
    home = Path.home().absolute()
    result = {'config': Path(os.environ.get('XDG_CONFIG_HOME', home / '.config')),
              'data': Path(os.environ.get('XDG_DATA_HOME', home / '.local/share')),
              'state': Path(os.environ.get('XDG_STATE_HOME', home / '.local/state')),
              'cache': Path(os.environ.get('XDG_CACHE_HOME', home / '.cache'))}
    for name, path in result.items():
        if not path.is_absolute() or path == Path('/') or path.resolve() != path:
            variable = f'XDG_{name.upper()}_HOME'
            raise blocked('reset requires canonical absolute XDG directories: ' + str(path),
                          f'{variable} redirects or ambiguously identifies storage; reset cannot select a deletion boundary.',
                          f'Set {variable} to the intended absolute directory without symlinks, or unset it to use the default.')
    return result


def checked_target(path, protected):
    """Never descend through redirected paths, mounts, or project storage."""
    path = Path(path)
    if not path.is_absolute() or path.resolve() != path:
        raise blocked(f'reset refuses redirected cleanup path: {path}',
                      'Following this path could modify storage outside the selected cleanup scope.',
                      shlex.join(['namei', '-l', '--', str(path)]),
                      'Review the redirection and select canonical Nosh storage before retrying.')
    if any(path == root or path.is_relative_to(root) or root.is_relative_to(path) for root in protected):
        raise blocked(f'reset cleanup overlaps protected project storage: {path}',
                      'Cleanup would change project source or preserved .nosh storage.',
                      'Move Nosh host state outside the project and its .nosh link targets, then update the corresponding XDG or QEMU setting.')
    if path.is_mount():
        raise blocked(f'cleanup path is mounted: {path}',
                      'Deleting through this mount could erase data from another filesystem.',
                      shlex.join(['findmnt', '--target', str(path)]),
                      'Stop the mount owner and unmount this cleanup path before retrying.')
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    if info.st_uid != os.getuid():
        raise blocked(f'reset cleanup path belongs to UID {info.st_uid}, '
                      f'but the current user is UID {os.getuid()}: {path}',
                      'Reset cannot assume another user\'s files are disposable or take ownership automatically.',
                      inspect_path(path), 'Have the owner or administrator verify and correct ownership if this is your Nosh state. Do not run reset.sh with sudo.')
    if not (stat.S_ISREG(info.st_mode) or stat.S_ISDIR(info.st_mode)):
        raise blocked(f'reset refuses special cleanup path: {path}',
                      'This is not an ordinary file or directory, so normal cleanup and permission repair do not apply.',
                      inspect_path(path), 'Identify and stop the resource owner before removing this special path.')
    if stat.S_ISREG(info.st_mode) and info.st_mode & 0o022 and info.st_nlink != 1:
        raise blocked(f'permission repair would affect a multiply linked file: {path}',
                      'Changing its mode would also change every other hard link, potentially including preserved project data.',
                      shlex.join(['find', str(path.parent), '-samefile', str(path)]),
                      'Separate this Nosh file from its other hard links before retrying.')
    if path.is_dir():
        for base, directories, _ in os.walk(path, followlinks=False):
            for name in directories:
                child = Path(base) / name
                if not child.is_symlink() and child.is_mount():
                    raise blocked(f'cleanup contains mounted storage: {child}',
                                  'Recursive removal would cross a filesystem boundary.',
                                  shlex.join(['findmnt', '--target', str(child)]),
                                  'Stop the mount owner and unmount this child path before retrying.')
    return {'path': str(path), 'dev': info.st_dev, 'ino': info.st_ino,
            'mode': stat.S_IMODE(info.st_mode)}


def snapshot(path):
    """Content-only snapshot; unknown files and symlinks are preserved too."""
    path = Path(path)
    if not path.exists() and not path.is_symlink():
        return None
    result = {}

    def record(entry):
        info = entry.lstat()
        key = str(entry.relative_to(path))
        if stat.S_ISLNK(info.st_mode):
            result[key] = ['link', os.readlink(entry)]
        elif stat.S_ISDIR(info.st_mode):
            result[key] = ['directory']
        elif stat.S_ISREG(info.st_mode):
            digest = hashlib.sha256()
            descriptor = os.open(entry, os.O_RDONLY | os.O_NOFOLLOW)
            with os.fdopen(descriptor, 'rb') as stream:
                for chunk in iter(lambda: stream.read(1024 * 1024), b''):
                    digest.update(chunk)
            result[key] = ['file', digest.hexdigest()]
        else:
            result[key] = ['special', stat.S_IFMT(info.st_mode)]
    record(path)
    if path.is_dir() and not path.is_symlink():
        for base, directories, filenames in os.walk(path, followlinks=False):
            for name in directories + filenames:
                record(Path(base) / name)
    return result


def registered_projects(locations, workspace):
    projects, unknown = set(), []
    states = {locations['state'], Path.home() / '.local/state'}
    configs = {locations['config'], Path.home() / '.config'}
    directories = [(root / suffix, pattern, field) for root in sorted(states) for suffix, pattern, field in
                   (('nosh/setup/source-bindings', '*.json', 'workspace'),
                    ('nosh/repositories', '*/binding.json', 'workspace'),
                    ('nosh/pairs', '*/pair.json', 'workspace'),
                    ('nosh/image-build/runs', '*/manifest.json', 'workdir'))]
    for directory, pattern, field in directories:
        if not directory.exists():
            continue
        checked_target(directory, ())
        for path in sorted(directory.glob(pattern)):
            value = host.read_json(path)
            saved_workspace = value.get(field)
            selected = saved_workspace.get('path') if isinstance(saved_workspace, dict) else saved_workspace
            if isinstance(selected, str) and Path(selected).is_absolute():
                projects.add(str(Path(selected).resolve()))
            else:
                unknown.append(str(path))
    # Unidentified repository records still belong to someone; never purge them.
    known_keys = {hashlib.sha256(value.encode()).hexdigest() for value in projects}
    known_keys.add(hashlib.sha256(str(workspace).encode()).hexdigest())
    for base in sorted(configs | states):
        directory = base / 'nosh/repositories'
        if directory.exists():
            checked_target(directory, ())
            unknown.extend(str(path) for path in directory.iterdir() if path.name not in known_keys)
    return projects, unknown


def docker_objects(kind, *, run):
    command = ['docker', 'ps', '-aq', '--no-trunc'] if kind == 'container' else ['docker', 'image', 'ls', '-aq', '--no-trunc']
    identities = sorted(set(call(command, run=run, capture=True).split()))
    pattern = '[a-f0-9]{64}' if kind == 'container' else 'sha256:[a-f0-9]{64}'
    if any(not re.fullmatch(pattern, item) for item in identities):
        raise blocked('Docker returned an invalid resource identity',
                      'Reset cannot verify which exact Docker objects it would stop or remove.',
                      shlex.join(command), 'Check the local Docker daemon and retry when it returns valid full object IDs.')
    if not identities:
        return []
    command = ['docker', 'inspect'] if kind == 'container' else ['docker', 'image', 'inspect']
    return refresh_runtime._inspected(call([*command, *identities], run=run, capture=True), identities)


def setup_runtime(workspace):
    return Path('/tmp') / f'nosh-setup-{os.getuid()}' / hashlib.sha256(str(workspace).encode()).hexdigest()[:24]


def setup_container(item, runtime):
    mounts = item.get('Mounts', [])
    return (item.get('Config', {}).get('User') == f'{os.getuid()}:{os.getgid()}'
            and any(m.get('Type') == 'bind' and m.get('Source') == str(runtime / 'ui')
                    and m.get('Destination') == '/run/nosh-setup/socket' for m in mounts))


def discover(workspace, source_root, *, run=subprocess.run):
    workspace, source = Path(workspace).resolve(strict=True), Path(source_root).resolve(strict=True)
    locations = roots()
    protected = (workspace, source, Path.home())
    # Home is protected against deletion, not a prohibition on its child state.
    preserved = {str(root / '.nosh'): snapshot(root / '.nosh') for root in {workspace, source}}
    protected_trees = {workspace, source}
    for path, entries in preserved.items():
        for name, entry in (entries or {}).items():
            if entry[0] == 'link':
                # Removing host state must not destroy the target of a project
                # configuration link, even when that target lives outside Git.
                protected_trees.add((Path(path) / name).resolve())
    protected_trees = tuple(sorted(protected_trees))
    installation = refresh_install.discover(source, run=run)
    for path in (Path(installation['guardPrefix']), Path('/etc/nosh-guard'), Path('/var/lib/nosh-guard')):
        if any(root.is_relative_to(path) for root in protected):
            raise blocked(f'Guard uninstall overlaps protected storage: {path}',
                          'The configured installation location contains protected project or home storage.',
                          'Move the development checkout outside the installation prefix, or correct the configured Guard prefix before resetting.')
    if installation['packaged'] and source.is_relative_to('/usr/lib/notty/nosh'):
        raise blocked('reset is running from package-owned source',
                      'Package removal would delete the code that is performing this reset.',
                      'Run reset.sh from a development checkout outside /usr/lib/notty/nosh.')
    runtime = refresh_runtime.discover(workspace, run=run)
    documents = docker_objects('container', run=run)
    ui_runtime = setup_runtime(workspace)
    ui_containers = [item for item in documents if setup_container(item, ui_runtime)]
    ui_ids = {item['Id'] for item in ui_containers}
    # The UI is stopped through its supervisor, including its active jobs.
    runtime['containers'] = [item for item in runtime['containers'] if item['id'] not in ui_ids]
    selected_ids = {item['id'] for item in runtime['containers']} | ui_ids
    projects, unknown = registered_projects(locations, workspace)
    projects.discard(str(workspace))
    others = set(projects)
    image_documents = docker_objects('image', run=run)
    for item in [*documents, *image_documents]:
        labels = item.get('Config', {}).get('Labels') or {}
        for field in ('io.notty.setup.workspace', 'io.notty.pair.workspace'):
            owner = labels.get(field)
            if owner and owner != str(workspace):
                others.add(owner)
    shared_containers = []
    for item in documents:
        labels = item.get('Config', {}).get('Labels') or {}
        owner = labels.get('io.notty.setup.workspace') or labels.get('io.notty.pair.workspace')
        if owner and owner != str(workspace) and labels.get('io.notty.guard.managed') != 'true':
            shared_containers.append(dict(id=item['Id'], name=item.get('Name', '').lstrip('/'),
                image=item.get('Image'), running=bool(item.get('State', {}).get('Running')),
                guardRun=labels.get('io.notty.guard.run-id'), pair=labels.get('io.notty.pair.id'),
                workspace=owner))
    for build in runtime['activeImageBuilds']:
        if not build['selected']:
            others.add(build['workspace'])
        if build['status'] not in ('preparing', 'running'):
            raise blocked(f'build {build["buildId"]} has unfinished cleanup',
                          'The build may still own files or runtimes; automatic cancellation is no longer available in its current status.',
                          shlex.join(['nosh', 'image', 'status', build['buildId']]),
                          'Resolve the build cleanup failure shown in its status before retrying reset.')
    for root in runtime['qemuRoots']:
        directory = Path(root)
        if directory.exists():
            for record in directory.glob('*/session.json'):
                saved = host.read_json(record)
                if saved.get('workspace') and saved['workspace'] != str(workspace):
                    others.add(saved['workspace'])
    for item in runtime['guardDependencies']:
        others.add(item.get('workspace') or f'Guard session {item["name"]} ({item["id"][:12]})')
    if unknown:
        others.update('unidentified project state: ' + value for value in unknown)
    images = []
    for item in image_documents:
        labels = item.get('Config', {}).get('Labels') or {}
        owner = labels.get('io.notty.setup.workspace')
        if owner and owner != str(workspace):
            continue
        if owner != str(workspace) and not any(labels.get(key) for key in IMAGE_LABELS):
            continue
        consumers = [doc['Id'] for doc in documents if doc.get('Image') == item['Id'] and doc['Id'] not in selected_ids]
        images.append(dict(id=item['Id'], tags=item.get('RepoTags') or [], consumers=consumers,
                           shared=owner != str(workspace)))
    identity = host.workspace_identity(workspace)
    config, state = host.locations(identity)
    key = hashlib.sha256(str(workspace).encode()).hexdigest()
    targets = [config, state, locations['state'] / 'nosh/setup/source-bindings' / (key + '.json'),
               locations['state'] / 'nosh/setup/source-bindings' / (key + '.json.lock')]
    # Remove only this user's disposable namespaces when no other project owns them.
    # Keep maintenance lock inodes alive across cleanup and future launches.
    if not others:
        bases = set(locations.values()) | {Path.home() / '.config', Path.home() / '.local',
            Path.home() / '.local/share', Path.home() / '.local/state', Path.home() / '.cache'}
        coordination = locations['state'] / 'nosh/refresh'
        targets = []
        for base in sorted(bases):
            for name in ('nosh', 'notty'):
                path = base / name
                if coordination.is_relative_to(path) and path.exists():
                    targets.extend(child for child in path.iterdir() if child != coordination)
                else:
                    targets.append(path)
    for root in runtime['qemuRoots']:
        audit = Path(root) / '.audit'
        targets.extend((audit / 'projects' / key, audit / 'audit' / key))
        indexes = audit / 'audit/run-index'
        if indexes.exists():
            for path in indexes.glob('*.json'):
                if host.read_json(path).get('workspaceKey') == key:
                    targets.extend((path, audit / 'cursors' / path.name))
    paths = []
    for path in sorted(set(targets), key=lambda item: (len(item.parts), str(item))):
        if any(path.is_relative_to(Path(item['path'])) for item in paths):
            continue
        record = checked_target(path, protected_trees)
        if record:
            paths.append(record)
    for session in runtime['qemu']:
        checked_target(Path(session['path']).parent, protected_trees)
    # Existing locks/UI logs are removed only after their owner has stopped.
    if ui_runtime.exists():
        record = checked_target(ui_runtime, protected_trees)
        paths.append(record)
    repairs = {item['path']: dict(item) for item in paths if item['mode'] & 0o022}
    # The uninstaller also checks these retained parents. Repair only these
    # known Nosh directories, never XDG roots or arbitrary ancestors.
    for suffix in ('nosh', 'nosh/setup', 'nosh/setup/source-bindings'):
        record = checked_target(locations['state'] / suffix, protected_trees)
        if record and record['mode'] & 0o022:
            repairs[record['path']] = record
    shell = bash_path.plan()
    links = []
    for name, expected in (('nosh', source / 'scripts/nosh.sh'), ('nosh-guard', source / 'bin/nosh-guard')):
        path = Path(installation['binDir']) / name
        if path.is_symlink():
            if path.resolve() != expected.resolve():
                raise blocked(f'launcher belongs to another installation: {path}',
                              'Removing it would disconnect a different installation from the shell.',
                              shlex.join(['readlink', '--', str(path)]),
                              'Run reset from that installation\'s checkout, or explicitly replace the launcher with the intended installation.')
            links.append(dict(path=str(path), target=os.readlink(path)))
        elif path.exists():
            raise blocked(f'refusing foreign launcher: {path}',
                          'This path is not a verified Nosh launcher symlink; deleting it could remove unrelated software.',
                          inspect_path(path), 'Move the conflicting file aside only after identifying its owner.')
    return dict(workspace=str(workspace), sourceRoot=str(source), installation=installation,
                runtime=runtime, uiContainers=ui_containers, uiRuntime=str(ui_runtime),
                sharedContainers=shared_containers,
                otherProjects=sorted(others), images=images, paths=paths,
                permissionRepairs=sorted(repairs.values(), key=lambda item: item['path']),
                protected=[str(path) for path in protected_trees], preserved=preserved,
                bash=shell, links=links)


def show(plan):
    print('Nosh installation reset for ' + safe(plan['workspace']))
    print('  Preserve all project source, Dockerfiles, and repo/.nosh contents.')
    print('  Remove Guard software and configuration; reinstall before using managed projects.')
    print('  Preserve shared Guard evidence/state; clear this project’s active policy approvals.')
    for item in plan['runtime']['containers']:
        print('  Stop and remove container: ' + safe(item['name']) + ' ' + item['id'])
    for item in plan['runtime']['qemu']:
        print('  Stop and reset QEMU disk: ' + safe(item['path']))
    for item in plan['uiContainers']:
        print('  Stop setup UI: ' + item['Id'])
    for item in plan['runtime']['activeImageBuilds']:
        print('  Cancel image build: ' + item['buildId'] + ' in ' + safe(item['workspace']))
    for item in plan['images']:
        print('  ' + ('Retain image (unselected consumers)' if item['consumers'] else 'Remove image')
              + ': ' + item['id'] + ' ' + safe(', '.join(item['tags'])))
    for item in [*plan['paths'], *plan['links']]:
        print('  Remove: ' + safe(item['path']))
    for item in plan['permissionRepairs']:
        print(f'  Repair permissions {item["mode"]:04o} → {item["mode"] & ~0o022:04o}: '
              + safe(item['path']))
    for item in plan['bash']:
        print('  Remove only Nosh PATH block: ' + safe(item['path']))
    for note in plan['runtime'].get('warnings', []):
        print('  Inventory note: ' + safe(note))
    if plan['otherProjects']:
        print('Confirmation is required because these projects share the Nosh installation or resources:')
        for project in plan['otherProjects']:
            print('  ' + safe(project))
        print('Guard and shared launchers will be unavailable until reinstall. Running Nosh sessions listed below will stop; their containers and disks are retained.')
        for item in [*plan['runtime']['guardDependencies'], *plan['sharedContainers']]:
            if item['running']:
                print('  Stop shared Nosh session: ' + safe(item['name']))
        print('Listed unused shared images will need rebuilding. Other projects’ files and private state are preserved.')


def confirm(plan, *, ask=None):
    if not plan['otherProjects']:
        return True
    try:
        return (ask or input)('Reset with the shared-project effects explained above? [y/N]: ').strip().lower() in ('y', 'yes')
    except (EOFError, KeyboardInterrupt):
        return False


def verify_preserved(plan):
    for path, before in plan['preserved'].items():
        if snapshot(path) != before:
            raise blocked(f'project configuration changed during reset: {path}',
                          'Reset must preserve the complete .nosh tree; further cleanup cannot continue against a changed snapshot.',
                          'Finish any concurrent configuration edits and inspect the project changes before retrying.',
                          shlex.join(['git', '-C', str(Path(path).parent), 'status', '--short', '--', '.nosh']))


def open_target(path):
    """Open the inventoried inode without following any path-component links."""
    parent = os.open('/', os.O_RDONLY | os.O_DIRECTORY)
    try:
        for component in path.parts[1:-1]:
            child = os.open(component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
            os.close(parent)
            parent = child
        return os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
    finally:
        os.close(parent)


def repair_permissions(plan, *, progress):
    protected = tuple(Path(path) for path in plan['protected'])
    with ExitStack() as descriptors:
        pending = []
        # Validate all candidates before the first chmod; keep verified inodes open.
        for item in plan['permissionRepairs']:
            path = Path(item['path'])
            current = checked_target(path, protected)
            if current is None:
                continue
            if current != item:
                raise changed(f'permission repair target changed since inventory: {path}', path)
            descriptor = open_target(path)
            descriptors.callback(os.close, descriptor)
            info = os.fstat(descriptor)
            if ((info.st_dev, info.st_ino, stat.S_IMODE(info.st_mode))
                    != (item['dev'], item['ino'], item['mode']) or info.st_uid != os.getuid()
                    or not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode))
                    or (stat.S_ISREG(info.st_mode) and info.st_nlink != 1)):
                raise changed(f'permission repair target changed while opening: {path}', path)
            pending.append((item, descriptor))
        for item, descriptor in pending:
            path = Path(item['path'])
            if checked_target(path, protected) != item:
                raise changed(f'permission repair target changed before repair: {path}', path)
            mode = item['mode'] & ~0o022
            progress['changes_started'] = True
            try:
                os.fchmod(descriptor, mode)
            except OSError as error:
                raise blocked(f'permission repair failed: {path}',
                              'The operating system refused the change on the verified caller-owned path; reset cannot secure it for cleanup.',
                              inspect_path(path),
                              'Have the owner or administrator check filesystem and access restrictions for this path.',
                              found=[str(error)]) from error
            expected = dict(item, mode=mode)
            if checked_target(path, protected) != expected:
                raise changed(f'permission repair target changed during repair: {path}', path)
            for target in plan['paths']:
                if target['path'] == item['path']:
                    target['mode'] = mode
            item['mode'] = mode
            progress.setdefault('completed', []).append('Repaired permissions: ' + str(path))
            print(f'Repaired permissions to {mode:04o}: ' + safe(path), flush=True)


def stop_ui(plan, *, run):
    runtime = Path(plan['uiRuntime'])
    socket = runtime / 'control.sock'
    if socket.exists():
        if not stat.S_ISSOCK(socket.lstat().st_mode) or socket.lstat().st_uid != os.getuid():
            raise blocked('unsafe setup control socket',
                          'The control endpoint is not a socket owned by this user; contacting it could affect another process.',
                          inspect_path(socket), 'Identify the endpoint owner before stopping or correcting the setup service.')
        try:
            web_host.control(runtime, 'stop')
        except (FileNotFoundError, ConnectionRefusedError):
            pass
    lock = runtime / 'lock'
    if lock.exists():
        descriptor = os.open(lock, os.O_RDWR | os.O_NOFOLLOW)
        try:
            deadline = time.monotonic() + 60
            while True:
                try:
                    fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if time.monotonic() >= deadline:
                        raise blocked('setup service is still stopping',
                                      'Its jobs still hold the service lock, so deleting runtime files now would race active work.',
                                      shlex.join(['tail', '-n', '80', '--', str(runtime / 'service.log')]),
                                      'Wait for the jobs to finish, or resolve the shutdown failure in this log, then retry.')
                    time.sleep(0.2)
        finally:
            os.close(descriptor)
    # A crashed supervisor may leave its --rm container running.
    current = {item['Id']: item for item in docker_objects('container', run=run)}
    for item in plan['uiContainers']:
        selected = current.get(item['Id'])
        if selected is None:
            continue
        if not setup_container(selected, runtime):
            raise changed('setup container identity changed')
        if selected.get('State', {}).get('Running'):
            call(['docker', 'stop', item['Id']], run=run)
        remaining = {doc['Id'] for doc in docker_objects('container', run=run)}
        if item['Id'] in remaining:
            call(['docker', 'rm', item['Id']], run=run)


def remove_paths(plan):
    protected = tuple(Path(path) for path in plan['protected'])
    for item in plan['paths']:
        path = Path(item['path'])
        current = checked_target(path, protected)
        if current is None:
            continue
        if current != item:
            raise changed(f'cleanup path changed since review: {path}', path)
        if current['mode'] & 0o022:
            raise blocked(f'cleanup permissions were not secured: {path}',
                          'Another process may still change this directory during deletion.',
                          inspect_path(path), 'Finish any process changing permissions, then rerun reset to apply its automatic repair.')
        if path.is_dir():
            shutil.rmtree(path)
        else:
            path.unlink()


def revalidate_stopped(plan, *, run):
    """Stopping may retire reviewed objects; it cannot authorize new ones."""
    current = discover(plan['workspace'], plan['sourceRoot'], run=run)
    for key in ('installation', 'bash', 'preserved'):
        if current[key] != plan[key]:
            raise changed(f'{key} changed during shutdown')
    if not set(current['otherProjects']).issubset(plan['otherProjects']):
        raise blocked('another project appeared during shutdown',
                      'Its shared resources were not part of the effects you approved.',
                      'Rerun reset to inventory the new project and review its shared effects before cleanup.')
    for key, identity in (('paths', 'path'), ('permissionRepairs', 'path'), ('images', 'id'), ('uiContainers', 'Id')):
        approved = {item[identity] for item in plan[key]}
        if any(item[identity] not in approved for item in current[key]):
            raise changed(f'new {key} appeared during shutdown')
        if key in ('paths', 'permissionRepairs'):
            originals = {item[identity]: item for item in plan[key]}
            for item in current[key]:
                if item != originals[item[identity]]:
                    raise changed(f'{key} changed during shutdown: {item[identity]}', item[identity])
    for key, identity in (('containers', 'id'), ('guardDependencies', 'id'), ('qemu', 'path')):
        approved = {item[identity]: item for item in plan['runtime'][key]}
        for item in current['runtime'][key]:
            previous = approved.get(item[identity])
            if previous is None or any(previous.get(field) != item.get(field)
                                       for field in ('image', 'guardRun', 'pair', 'workspace', 'dev', 'ino')):
                raise changed('runtime ownership changed during shutdown')
            if item.get('running'):
                raise blocked('a reviewed container is still running',
                              'Its lifecycle owner did not finish stopping it; removing state would disrupt active work.',
                              shlex.join(['docker', 'inspect', item['id']]),
                              'Resolve the shutdown failure through this container\'s Nosh lifecycle owner before retrying.')
    approved_shared = {item['id']: item for item in plan['sharedContainers']}
    for item in current['sharedContainers']:
        if dict(item, running=False) != dict(approved_shared.get(item['id'], {}), running=False):
            raise changed('shared runtime ownership changed during shutdown')
        if item['running']:
            raise blocked('a reviewed shared container is still running',
                          'Shared installation removal cannot continue while this dependent session remains active.',
                          shlex.join(['docker', 'inspect', item['id']]),
                          'Resolve this session\'s shutdown failure before retrying reset.')


def execute(plan, *, run=subprocess.run, progress=None):
    if progress is None:
        progress = {}
    progress['stage'] = 'revalidating the inventory'
    workspace = plan['workspace']
    source = Path(plan['sourceRoot'])
    guard = ['sudo', '--', str(Path(plan['installation']['guardPrefix']) / 'bin/nosh-guard')]
    token = uuid.uuid4().hex
    reserved = False
    maintenance.assert_available(workspace)
    if discover(workspace, source, run=run) != plan:
        raise changed('reset inventory changed before execution')
    # Foreground jobs hold startup locks for their lifetime. Stop only the
    # explicitly reviewed owners before acquiring the exclusive cleanup lock.
    print('Stopping selected setup and runtime services...', flush=True)
    progress.update(stage='stopping selected services', changes_started=True)
    stop_ui(plan, run=run)
    approved_builds = {item['buildId'] for item in plan['runtime']['activeImageBuilds']}
    for build in refresh_runtime.active_image_builds(workspace):
        if build['buildId'] not in approved_builds:
            raise blocked('a new image build started',
                          'This build was not part of the inventoried cancellation scope.',
                          shlex.join(['nosh', 'image', 'status', build['buildId']]),
                          'Wait for the build to finish or rerun reset to include it in the inventory.')
        if build['status'] in ('preparing', 'running'):
            call(['python3', '-I', '-S', str(source / 'scripts/nosh-image.py'),
                  'cancel', build['buildId']], run=run)
    deadline = time.monotonic() + 180
    while refresh_runtime.active_image_builds(workspace):
        if time.monotonic() >= deadline:
            raise blocked('image builds have not completed cancellation and cleanup',
                          'Build processes may still use files that reset would remove.',
                          *(shlex.join(['nosh', 'image', 'status', build_id]) for build_id in sorted(approved_builds)),
                          'Wait for cleanup or resolve the failure shown in build status before retrying.')
        time.sleep(0.5)
    runtime = dict(plan['runtime'], selectedGuardDependencies=[item for item in
                   [*plan['runtime']['guardDependencies'], *plan['sharedContainers']] if item['running']])
    refresh_runtime.stop_selected(runtime, workspace, source, guard, run=run)
    with maintenance._hold(None, exclusive=True):
        progress['stage'] = 'reserving cleanup and revalidating stopped resources'
        maintenance.assert_available(workspace)
        revalidate_stopped(plan, run=run)
        try:
            if plan['installation']['guardReady']:
                call([*guard, 'workspace', 'reserve', '--workdir', workspace,
                      '--reservation', token, '--all-workspaces'], run=run)
                reserved = True
            progress['stage'] = 'repairing cleanup permissions'
            repair_permissions(plan, progress=progress)
            progress['stage'] = 'removing selected runtimes'
            refresh_runtime.remove_containers(runtime, [item['id'] for item in runtime['containers']],
                                              workspace, guard=guard, run=run)
            for session in runtime['qemu']:
                call(['python3', '-I', '-S', str(source / 'scripts/qemu/session.py'), 'reset',
                      '--workdir', workspace, '--name', session['name'], '--state-dir', session['root']], run=run)
            if reserved:
                call([*guard, 'workspace', 'flush', '--workdir', workspace, '--reservation', token], run=run)
                # Release before removing the daemon so no stale reservation can
                # block the next install. The user-side lock still excludes starts.
                call([*guard, 'workspace', 'release', '--workdir', workspace, '--reservation', token], run=run)
                reserved = False
            verify_preserved(plan)
            print('Removing the reviewed installation...', flush=True)
            progress['stage'] = 'removing the installation and launchers'
            command = ['bash', str(source / 'scripts/uninstall-nosh.sh'), '--guard', '--yes',
                       '--purge-config', '--preserve-source-bindings', '--clear-session-attributes']
            call(command, run=run)
            for item in plan['links']:
                path = Path(item['path'])
                if path.is_symlink() and os.readlink(path) == item['target']:
                    path.unlink()
                elif path.exists() or path.is_symlink():
                    raise changed(f'launcher changed during reset: {path}', path)
            bash_path.apply(plan['bash'])
            progress['stage'] = 'removing reviewed images'
            images = {item['Id']: item for item in docker_objects('image', run=run)}
            containers = docker_objects('container', run=run)
            for item in plan['images']:
                if item['consumers']:
                    continue
                current = images.get(item['id'])
                if current is None:
                    continue
                if (current.get('RepoTags') or []) != item['tags'] or any(doc.get('Image') == item['id'] for doc in containers):
                    raise blocked('image ownership or consumers changed',
                                  'Removing this image could affect a container or tag outside the original inventory.',
                                  shlex.join(['docker', 'image', 'inspect', item['id']]),
                                  shlex.join(['docker', 'ps', '-a', '--filter', 'ancestor=' + item['id']]))
                # Remove reviewed tags explicitly; Docker refuses an image in use.
                call(['docker', 'image', 'rm', *(item['tags'] or [item['id']])], run=run)
            verify_preserved(plan)
            progress['stage'] = 'removing host state'
            remove_paths(plan)
            verify_preserved(plan)
            progress['stage'] = 'verifying reset completion'
            remaining = {item['Id'] for item in docker_objects('container', run=run)}
            selected = {item['id'] for item in runtime['containers']} | {item['Id'] for item in plan['uiContainers']}
            if remaining & selected:
                raise blocked('selected containers remain after reset',
                              'Cleanup cannot be reported as complete while selected resources still exist.',
                              'docker ps -a --no-trunc')
            remaining_images = {item['Id'] for item in docker_objects('image', run=run)}
            if remaining_images & {item['id'] for item in plan['images'] if not item['consumers']}:
                raise blocked('selected images remain after reset',
                              'Docker still reports an image selected for removal; it may have acquired a new consumer.',
                              'docker image ls --no-trunc', 'docker ps -a --no-trunc')
            if Path(plan['installation']['guardPrefix'], 'bin/nosh-guard').exists():
                raise blocked('Guard binary remains after reset',
                              'The uninstaller did not remove the selected installation, so reset is incomplete.',
                              inspect_path(Path(plan['installation']['guardPrefix'], 'bin/nosh-guard')),
                              'Review the uninstaller output and package ownership before retrying.')
            print('Reset complete. Project source, Dockerfiles, and repo/.nosh were preserved.')
            print('Next: ' + shlex.join([str(source / 'scripts/nosh.sh'), 'install']))
            print('Then, in a new Bash terminal: ' + shlex.join(['nosh', 'setup', '--workdir', workspace]))
        finally:
            if reserved:
                call([*guard, 'workspace', 'release', '--workdir', workspace, '--reservation', token], run=run)


class ResetParser(argparse.ArgumentParser):
    def error(self, message):
        raise blocked('invalid reset arguments',
                      'Reset cannot determine the requested scope from these arguments.',
                      'Use --help to see the supported options. Run reset without --yes; ordinary resets already need no confirmation.',
                      found=[message])


def main(argv=None, *, source_root, progress=None):
    if progress is None:
        progress = {}
    progress.update(stage='checking arguments and host prerequisites', changes_started=False,
                    workspace=str(Path(source_root).resolve()))
    parser = ResetParser(prog='./reset.sh', description=__doc__)
    parser.add_argument('--workdir', default=str(source_root), help='project to reset runtimes for (default: this checkout)')
    parser.add_argument('--dry-run', action='store_true', help='show the inventory without changing files or stopping services')
    args = parser.parse_args(argv)
    progress['workspace'] = str(Path(args.workdir).absolute())
    host_only()
    endpoint = os.environ.get('DOCKER_HOST') or call(
        ['docker', 'context', 'inspect', '--format', '{{.Endpoints.docker.Host}}'], capture=True).strip()
    if not endpoint.startswith('unix:///'):
        raise blocked('reset requires a local Docker Unix socket',
                      'A remote Docker daemon may own another host\'s resources; reset cannot match those to this host\'s project paths.',
                      'docker context ls', 'Select the local Docker context and correct DOCKER_HOST if it overrides that context.',
                      found=['Docker endpoint: ' + endpoint])
    progress['stage'] = 'inventorying resources'
    plan = discover(args.workdir, source_root)
    show(plan)
    if args.dry_run:
        print('Dry run: no changes made.')
        return 0
    progress['stage'] = 'confirming effects on shared projects'
    if not confirm(plan):
        print('Reset cancelled. No changes made.')
        print('Next: rerun from a host terminal when you are ready to approve the listed shared-project effects.')
        return 0
    execute(plan, progress=progress)
    return 0


def report_failure(error, progress, source_root):
    source = Path(source_root).resolve()
    workspace = progress.get('workspace', str(source))
    retry = shlex.join([str(source / 'reset.sh'), '--workdir', workspace])
    diagnostic = describe(error, operation='reset could not complete',
        next_steps=[shlex.join(['bash', str(source / 'scripts/install-nosh-launchers.sh'), '--check-json']),
                    'Inspect the reported condition and installation status before retrying.'])
    if not isinstance(error, LaunchDiagnostic):
        diagnostic.expected = 'Identify and resolve the reported condition so reset can verify and finish the remaining work.'
    if isinstance(error, OSError) and error.filename:
        diagnostic.next_steps = [inspect_path(error.filename),
            'Check the reported path and access permissions; verify its owner before making corrections.']
    elif isinstance(error, subprocess.TimeoutExpired):
        diagnostic.next_steps = ['Inspect the timed-out operation before retrying; its subprocess may still be finishing.',
                                'Command: ' + shlex.join(list(map(str, error.cmd)))
                                if isinstance(error.cmd, (tuple, list)) else str(error.cmd)]
    elif isinstance(error, KeyboardInterrupt):
        diagnostic = blocked('reset interrupted', 'The operation was interrupted before completion.',
                             'Inspect the remaining resources in a dry run before continuing.')
    elif isinstance(error, LaunchDiagnostic) and error.summary == 'refresh runtime operation failed':
        diagnostic = blocked('reset runtime operation failed',
                             'The runtime owner did not complete its operation; continuing could remove an active resource.',
                             'docker ps -a --no-trunc', 'Resolve the failed lifecycle command shown above before retrying.',
                             found=error.found)
    diagnostic.stage = progress.get('stage', 'checking reset prerequisites')
    print('nosh reset: ' + str(diagnostic), file=sys.stderr)
    if progress.get('changes_started'):
        print('  Changes: reset has started; services, permissions, or installation files may already have changed.', file=sys.stderr)
        for action in progress.get('completed', []):
            print('  Completed: ' + safe(action), file=sys.stderr)
    else:
        print('  Changes: no reset changes were made.', file=sys.stderr)
    if diagnostic.summary == 'invalid reset arguments':
        print('  Help: ' + shlex.join([str(source / 'reset.sh'), '--help']), file=sys.stderr)
        print('  Resume: correct the original arguments, keeping your intended --workdir, and rerun.', file=sys.stderr)
        return
    print('  Inspect remaining work: ' + retry + ' --dry-run', file=sys.stderr)
    print('  Resume after resolving the condition: ' + retry, file=sys.stderr)


def cli(argv=None, *, source_root):
    progress = {}
    previous_umask = os.umask(0o077)
    try:
        return main(argv, source_root=source_root, progress=progress)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        report_failure(error, progress, source_root)
        return 2
    except KeyboardInterrupt as error:
        report_failure(error, progress, source_root)
        return 130
    finally:
        os.umask(previous_umask)
