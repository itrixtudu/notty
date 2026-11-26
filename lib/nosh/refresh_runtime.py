"""Read-only runtime inventory and explicitly selected refresh cleanup."""
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import subprocess

from nosh.diagnostics import LaunchDiagnostic
from nosh.setup import host


def command(argv, *, run=subprocess.run, capture=False):
    result = run(list(map(str, argv)), check=False, text=True, capture_output=capture, timeout=120 if capture else None)
    if result.returncode:
        raise LaunchDiagnostic('refresh runtime operation failed',
            found=[f'Operation: {argv[0]}; exit: {result.returncode}',
                   (getattr(result, 'stderr', '') or '') if capture else 'See operation output above.'],
            why='The operation did not complete; refresh will not assume cleanup succeeded.',
            next_steps=['Inspect docker ps -a and resume the recorded refresh after resolving the failure.'],
            expected='Only verified selected resources are changed.')
    return result.stdout if capture else result


def _selected(item, workspace):
    labels = (item.get('Config') or {}).get('Labels') or {}
    return (labels.get('io.notty.setup.workspace') == workspace
            or labels.get('io.notty.pair.workspace') == workspace
            or (labels.get('io.notty.guard.managed') == 'true' and
                any(m.get('Source') == workspace and m.get('Type') == 'bind' for m in item.get('Mounts', []))))


def _inspected(output, identities):
    documents = json.loads(output)
    if (not isinstance(documents, list) or len(documents) != len(identities)
            or any(not isinstance(item, dict) or not isinstance(item.get('Id'), str) for item in documents)
            or {item.get('Id') for item in documents} != set(identities)):
        raise ValueError('Docker inspection returned different or duplicate object identities')
    return documents


def active_image_builds(workspace):
    """Read trusted build records without creating state or probing processes."""
    from nosh.image_build.storage import state_root, read_json
    root = state_root()
    if not root.exists() and not root.is_symlink():
        return []
    host.private_path(root, directory=True)
    runs = root / 'runs'
    if not runs.exists() and not runs.is_symlink():
        return []
    host.private_path(runs, directory=True)
    active = []
    for directory in sorted(runs.iterdir()):
        if not re.fullmatch('[a-f0-9]{32}', directory.name):
            continue
        host.private_path(directory, directory=True)
        path = directory / 'manifest.json'
        if not path.exists() and not path.is_symlink():
            continue
        document = read_json(path)
        if (not isinstance(document, dict) or document.get('kind') != 'NoshContainerImageBuild'
                or document.get('schemaVersion') != 1 or document.get('buildId') != directory.name
                or not isinstance(document.get('workdir'), str)
                or not Path(document['workdir']).is_absolute()):
            raise ValueError(f'cannot establish image-build ownership from manifest: {path}')
        if document.get('status') in ('succeeded', 'failed', 'cancelled', 'timeout') and document.get('cleanup') == 'complete':
            continue
        active.append(dict(buildId=directory.name, workspace=document['workdir'],
                           selected=document['workdir'] == str(workspace), path=str(path),
                           backend=document.get('backend', 'unknown'),
                           status=document.get('status', 'unknown'), cleanup=document.get('cleanup', 'unknown')))
    return active


def assert_no_active_image_builds(inventory, *, all_workspaces=False):
    active = [item for item in inventory.get('activeImageBuilds', []) if all_workspaces or item['selected']]
    if not active:
        return
    steps = []
    for item in active:
        steps.append(shlex.join(['nosh', 'image', 'status', item['buildId']]))
        if item['status'] in ('preparing', 'running'):
            steps.append(shlex.join(['nosh', 'image', 'cancel', item['buildId']]))
    steps.append('Wait for build termination and completed cleanup before retrying refresh; retain its logs and artifacts.')
    raise LaunchDiagnostic('image builds must finish before refresh',
        found=[f'Build {item["buildId"]}; workspace {item["workspace"]}; backend {item["backend"]}; '
               f'status {item["status"]}; cleanup {item["cleanup"]}' for item in active],
        why='Active or incompletely cleaned image builds can still use the source installation, workspace settings, or runtime files.',
        next_steps=steps, expected='Each listed build has a terminal status and complete cleanup; refresh can then continue.')


def discover(workspace, *, run=subprocess.run):
    workspace = str(Path(workspace).resolve())
    result = run(['docker', 'ps', '-aq', '--no-trunc'], check=False, capture_output=True, text=True, timeout=30)
    if result.returncode:
        raise LaunchDiagnostic('cannot inventory Docker before refresh', found=[(result.stderr or '').strip()],
            why='Without container identities, refresh cannot establish which workloads or images are safe to replace.',
            next_steps=['docker context show', 'docker info'], expected='Docker responds before any uninstall occurs.')
    ids = result.stdout.split()
    if any(not re.fullmatch('[a-f0-9]{64}', value) for value in ids):
        raise ValueError('Docker returned an invalid container identity')
    if len(set(ids)) != len(ids):
        raise ValueError('Docker returned duplicate container identities')
    documents = _inspected(command(['docker', 'inspect', *ids], run=run, capture=True), ids) if ids else []
    containers, dependencies = [], []
    for item in documents:
        labels = (item.get('Config') or {}).get('Labels') or {}
        selected = _selected(item, workspace)
        if not selected and labels.get('io.notty.guard.managed') != 'true':
            continue
        record = dict(id=item['Id'], name=item.get('Name', '').lstrip('/'), image=item.get('Image'),
                      running=bool((item.get('State') or {}).get('Running')),
                      guardRun=labels.get('io.notty.guard.run-id'), pair=labels.get('io.notty.pair.id'),
                      workspace=labels.get('io.notty.setup.workspace') or labels.get('io.notty.pair.workspace'))
        (containers if selected else dependencies).append(record)
    identity = host.workspace_identity(workspace)
    config, state = host.locations(identity)
    roots = {Path(os.environ.get('XDG_STATE_HOME', Path.home() / '.local/state')) / 'nosh/qemu'}
    registry = state / 'qemu-roots.json'
    if registry.exists():
        roots.update(Path(value) for value in host.read_json(registry).get('roots', []))
    profile = config / 'profile.json'
    warnings = []
    if profile.exists() or profile.is_symlink():
        try:
            document = host.read_json(profile)
        except (json.JSONDecodeError, UnicodeError):
            document = None
        settings = document.get('profile', {}) if isinstance(document, dict) else None
        host_settings = settings.get('host', {}) if isinstance(settings, dict) else None
        if not isinstance(host_settings, dict):
            warnings.append(f'Cannot read a custom QEMU state root from malformed host profile {profile}; '
                            'only the default and registered QEMU roots were checked. Preserve any unregistered custom root.')
        value = host_settings.get('qemuStateDir') if isinstance(host_settings, dict) else None
        if value:
            if not isinstance(value, str):
                raise ValueError('saved QEMU state directory must be a path string')
            roots.add(Path(value))
    sessions = []
    for root in sorted(roots):
        if not root.is_absolute() or root.resolve() != root:
            raise ValueError('QEMU inventory root must be canonical and absolute')
        if not root.exists():
            continue
        for directory in root.iterdir():
            record = directory / 'session.json'
            if not record.exists():
                continue
            value = host.read_json(record)
            if value.get('workspace') != workspace:
                continue
            info = record.stat()
            sessions.append(dict(name=directory.name, root=str(root), path=str(record),
                                 dev=info.st_dev, ino=info.st_ino))
    # Images are only candidates when there is explicit workspace ownership.
    # ABI labels and a nosh-* tag alone do not establish exclusive ownership.
    images = []
    for image_id in sorted({x['image'] for x in containers if x['image']}):
        if not re.fullmatch(r'sha256:[a-f0-9]{64}', image_id):
            raise ValueError('Docker returned an invalid image identity')
        image = _inspected(command(['docker', 'image', 'inspect', image_id], run=run, capture=True), [image_id])[0]
        labels = (image.get('Config') or {}).get('Labels') or {}
        foreign = [x['Id'] for x in documents if x.get('Image') == image_id and not _selected(x, workspace)]
        tags = image.get('RepoTags') or []
        owned = labels.get('io.notty.setup.workspace') == workspace and not foreign
        images.append(dict(id=image_id, tags=tags, exclusive=owned, consumers=foreign,
                           retainedReason=None if owned else 'Shared or exclusive workspace ownership is unproven.'))
    return dict(containers=containers, guardDependencies=dependencies, qemu=sessions, images=images,
                activeImageBuilds=active_image_builds(workspace),
                warnings=warnings, qemuRoots=[str(root) for root in sorted(roots)],
                preserved=['Docker builder cache', 'QEMU disks and base caches', 'build outputs and evidence',
                           'original and composed Codex profiles'])


def stop_selected(inventory, workspace, source_root, guard, *, run=subprocess.run):
    for session in inventory['qemu']:
        path = Path(session['path'])
        if not path.exists():
            continue
        info = path.stat()
        if (info.st_dev, info.st_ino) != (session['dev'], session['ino']):
            raise ValueError('QEMU session identity changed since refresh review')
        command(['python3', '-I', '-S', str(Path(source_root) / 'scripts/qemu/session.py'), 'stop',
                 '--workdir', workspace, '--name', session['name'], '--state-dir', session['root']], run=run)
    stopped = set()
    for item in [*inventory['containers'], *inventory.get('selectedGuardDependencies', [])]:
        listing = command(['docker', 'ps', '-aq', '--no-trunc'], run=run, capture=True).split()
        if item['id'] not in listing:
            continue
        current = _inspected(command(['docker', 'inspect', item['id']], run=run, capture=True), [item['id']])[0]
        labels = (current.get('Config') or {}).get('Labels') or {}
        if (labels.get('io.notty.guard.run-id') != item.get('guardRun')
                or labels.get('io.notty.pair.id') != item.get('pair')
                or (item in inventory['containers'] and not _selected(current, str(workspace)))):
            raise ValueError('container lifecycle owner changed before stopping')
        if not (current.get('State') or {}).get('Running'):
            continue
        if item.get('guardRun'):
            key = ('pair', item['pair']) if item.get('pair') else ('run', item['guardRun'])
            if key not in stopped:
                command([*guard, 'run', '--action', 'stop', '--name', item['guardRun']], run=run)
                stopped.add(key)
        else:
            command(['docker', 'stop', item['id']], run=run)


def remove_containers(inventory, selected, workspace, *, guard=None, run=subprocess.run):
    allowed = {item['id']: item for item in inventory['containers']}
    selected = set(selected)
    for identity in selected:
        if identity not in allowed:
            raise ValueError('container removal was not in the reviewed inventory')
        pair = allowed[identity].get('pair')
        if pair and any(item.get('pair') == pair and key not in selected for key, item in allowed.items()):
            raise ValueError('paired container removal requires selecting both reviewed members')
    removed_pairs = set()
    for identity in selected:
        if identity not in allowed:
            raise ValueError('container removal was not in the reviewed inventory')
        listing = command(['docker', 'ps', '-aq', '--no-trunc'], run=run, capture=True).split()
        if identity not in listing:
            continue
        current = _inspected(command(['docker', 'inspect', identity], run=run, capture=True), [identity])[0]
        if not _selected(current, str(workspace)) or (current.get('State') or {}).get('Running'):
            raise ValueError('selected container changed or is still running; refresh removal stopped')
        labels = (current.get('Config') or {}).get('Labels') or {}
        if (labels.get('io.notty.guard.run-id') != allowed[identity].get('guardRun')
                or labels.get('io.notty.pair.id') != allowed[identity].get('pair')):
            raise ValueError('container lifecycle owner changed since refresh review')
        if allowed[identity].get('guardRun'):
            if not guard:
                raise ValueError('Guard-managed containers must be removed through their owning Guard installation')
            pair = allowed[identity].get('pair')
            if not pair or pair not in removed_pairs:
                command([*guard, 'run', '--action', 'rm', '--name', allowed[identity]['guardRun']], run=run)
                if pair:
                    removed_pairs.add(pair)
        elif allowed[identity].get('pair'):
            # A pair must be removed by its owner so no stale pair.json survives.
            from nosh.runtime_pair import load_pair, stop_pair
            label = (current.get('Config') or {}).get('Labels') or {}
            name = label.get('io.notty.pair.name')
            if not name:
                # Pair record lookup is read-only and verified by workspace/IDs.
                root = Path(os.environ.get('XDG_STATE_HOME', Path.home() / '.local/state')) / 'nosh/pairs'
                for path in root.glob('*/pair.json'):
                    record = host.read_json(path)
                    if record.get('workspace') == str(workspace) and identity in (record.get('workloadId'), record.get('serviceId')):
                        name = record['name']
                        break
            if not name:
                raise ValueError('cannot identify the owning Nosh pair; preserve it and inspect nosh detail')
            record = load_pair(workdir=workspace, name=name)
            if identity not in (record['workloadId'], record['serviceId']):
                raise ValueError('pair identity changed before refresh removal')
            stop_pair(name=name, workdir=workspace, remove=True, run=run)
        else:
            command(['docker', 'rm', identity], run=run)
