"""Interactive, resumable refresh of verified Nosh software and one workspace."""
import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import uuid

from nosh import maintenance, refresh_install, refresh_project, refresh_runtime
from nosh.diagnostics import LaunchDiagnostic, emit, safe
from nosh.setup import host, model, docker, state as source_state

ROOT = Path(__file__).resolve().parents[2]


def runs_root():
    root = Path(os.environ.get('XDG_STATE_HOME', Path.home() / '.local/state')) / 'nosh/refresh/runs'
    if not root.is_absolute() or root.resolve() != root:
        raise ValueError('refresh journal root must be absolute without symlinks')
    return root


def save(path, document):
    host.write_json(Path(path), document)


def prompt(question, *, ask=input, default=False):
    while True:
        answer = ask(question + (' [Y/n]: ' if default else ' [y/N]: ')).strip().lower()
        if not answer:
            return default
        if answer in ('y', 'yes', 'n', 'no'):
            return answer in ('y', 'yes')
        print('Choose yes or no.')


def guard_command(installation):
    executable = str(Path(installation['guardPrefix']) / 'bin/nosh-guard')
    return [executable] if os.geteuid() == 0 else ['sudo', '--', executable]


def call(argv, *, run=subprocess.run, capture=False):
    return refresh_runtime.command(argv, run=run, capture=capture)


def discover(workspace, source_root, *, project_only=False, run=subprocess.run):
    project = refresh_project.discover(workspace, source_root=source_root)
    installation = refresh_install.discover(source_root, run=run)
    if installation['packaged'] and Path(project['identity']['path']).is_relative_to(source_root):
        raise ValueError('choose a project workspace outside the package installation; package removal replaces that directory')
    runtime = refresh_runtime.discover(workspace, run=run)
    return dict(schemaVersion=1, workspace=project['identity']['path'], sourceRoot=str(source_root),
                installation=installation, project=project, runtime=runtime, projectOnly=project_only,
                flushProject=project_only, removeContainers=[], removeImages=[], replaceImages=[], allowPreparation=False)


def format_schema(status, jq, *, run=subprocess.run):
    formatted = '\n'.join(safe(line) for line in json.dumps(status, indent=2).splitlines())
    if jq:
        color = sys.stdout.isatty() and not os.environ.get('NO_COLOR') and os.environ.get('TERM') != 'dumb'
        try:
            result = run([jq, '--ascii-output', '-C' if color else '-M', '.'], input=formatted,
                         capture_output=True, text=True, check=False, timeout=5)
            if result.returncode == 0 and result.stdout.strip():
                return result.stdout.rstrip('\n')
        except (OSError, subprocess.SubprocessError):
            pass
    return formatted


def show(plan, *, dry_run=False, run=subprocess.run):
    print('Nosh refresh plan')
    print('  Installation: ' + safe(plan['sourceRoot']))
    print('  Lifecycle: ' + ('project only' if plan['projectOnly'] else
                              'Debian package' if plan['installation']['packaged'] else 'standalone Guard and user launchers'))
    print('  Workspace: ' + safe(plan['workspace']))
    print('  Workspace flush: ' + ('selected' if plan['flushProject'] else 'not selected'))
    if not plan['projectOnly']:
        print('  Guard launches pause during reinstall; existing sessions listed below require stop consent.')
    jq = shutil.which('jq') if dry_run else None
    for name, status in plan['project']['schemas'].items():
        if dry_run:
            print(f'  {name} schema:')
            for line in format_schema(status, jq, run=run).splitlines():
                print('    ' + line)
        else:
            print(f'  {name} schema: ' + safe(json.dumps(status, ensure_ascii=False)))
    for item in plan['runtime']['containers']:
        print(f'  Container: {safe(item["name"])} {item["id"]}; running={item["running"]}; '
              + ('remove writable layer' if item['id'] in plan['removeContainers'] else 'preserve writable layer'))
    for item in plan['runtime']['qemu']:
        print('  QEMU session: ' + safe(item['name']) + '; stop normally, preserve disk: ' + safe(item['path']))
    for warning in plan['runtime'].get('warnings', []):
        print('  Inventory note: ' + safe(warning))
    for build in plan['runtime'].get('activeImageBuilds', []):
        print('  Active image build: ' + safe(json.dumps(build)))
    for item in plan['runtime']['images']:
        action = 'remove after replacement verification, if unused' if item['id'] in plan.get('removeImages', []) else 'preserve'
        print('  Image: ' + safe(item['id']) + '; ' + action + '; ' + ('owned by this workspace' if item['exclusive'] else item['retainedReason']))
    for item in plan.get('replaceImages', []):
        print(f'  Rebuild {safe(item["phase"])} image: {safe(item["reference"])} (temporary replacement tag first)')
    for item in plan['runtime']['guardDependencies']:
        if item['running']:
            print('  Shared Guard dependency: ' + safe(item['name']) + ' ' + item['id'])
    print('  Preserve: source files; host agent login/config; Codex history/state; signing material; policy evidence; shared images/caches; VM disks.')
    print('  No global Docker prune, automatic policy approval, or credential refresh will run.')


def select(plan, *, ask=input):
    if not plan['projectOnly']:
        plan['flushProject'] = prompt('Also flush this workspace’s Nosh setup and active policy bindings?', ask=ask)
    else:
        if not prompt('Flush this workspace’s Nosh setup and active policy bindings, retaining evidence and Codex data?', ask=ask):
            return False
    if not plan['flushProject'] and any(
            item.get('exists') and item.get('schemaVersion') != expected for item, expected in
            [(plan['project']['targets']['setup'], model.SCHEMA_VERSION),
             (plan['project']['targets']['profile'], host.PROFILE_SCHEMA_VERSION)]):
        raise ValueError('saved settings use an unsupported schema; choose a workspace flush or leave them unchanged and cancel refresh')
    for item in plan['runtime']['containers']:
        if prompt(f'Remove container {item["name"]} ({item["id"][:12]})? Its writable layer will be lost; save needed files first.', ask=ask):
            plan['removeContainers'].append(item['id'])
    if not plan['projectOnly']:
        for item in plan['runtime']['images']:
            if item['exclusive'] and prompt(f'Remove unused workspace image {item["id"]} after reinstall verification?', ask=ask):
                plan['removeImages'].append(item['id'])
    # The same pair is one lifecycle unit. Never partly remove its writable layers.
    for pair in {x.get('pair') for x in plan['runtime']['containers']} - {None}:
        members = {x['id'] for x in plan['runtime']['containers'] if x.get('pair') == pair}
        chosen = members.intersection(plan['removeContainers'])
        if chosen and chosen != members:
            raise ValueError('both members of a service pair must be selected for replacement; no changes made')
    dependencies = [item for item in plan['runtime']['guardDependencies'] if item['running']]
    if dependencies and not plan['projectOnly']:
        if not prompt('Guard reinstall affects the other running sessions listed above. Stop those sessions normally too, preserving their data?', ask=ask):
            return False
        plan['runtime']['selectedGuardDependencies'] = dependencies
    if plan['runtime']['containers'] or plan['runtime']['qemu']:
        if not prompt('Stop the selected workspace sessions normally before cleanup?', ask=ask):
            return False
    if not plan['projectOnly']:
        if plan['installation']['packaged'] and not plan.get('guardArtifact'):
            plan['guardArtifact'] = ask('Local replacement notty-nosh .deb path: ').strip()
            if not plan['guardArtifact']:
                raise ValueError('provide a replacement .deb before uninstalling the package')
        if not plan['installation']['packaged'] and not plan.get('guardArtifact'):
            artifact = ask('Existing Guard bundle archive path (Enter to build from this source): ').strip()
            if artifact:
                plan['guardArtifact'] = artifact
            else:
                plan['allowPreparation'] = prompt('Build a replacement Guard bundle now, before uninstalling anything?', ask=ask)
                if not plan['allowPreparation']:
                    return False
        setup = Path(plan['project']['targets']['setup']['path'])
        if setup.exists() and plan['project']['targets']['setup'].get('schemaVersion') == model.SCHEMA_VERSION:
            document = model.load_document(plan['workspace'], create=False)
            for phase, workload in document['workloads'].items():
                image = workload['image']
                if image['source'] != 'existing' and image.get('reference') and prompt(
                        f'Prepare a fresh {phase.upper()} image for {image["reference"]}? (Old images stay until verification.)', ask=ask, default=True):
                    prior = next((item for item in plan['replaceImages'] if item['reference'] == image['reference']), None)
                    if prior and prior['workload']['image'] != image:
                        raise ValueError('workloads assign different build settings to the same image reference; give them separate references in setup')
                    if not prior:
                        plan['replaceImages'].append(dict(phase=phase, reference=image['reference'], workload=workload))
    return True


def stage_controller(source, destination):
    """Keep recovery code available even if package removal deletes its source."""
    destination = Path(destination)
    host.private_dir(destination)
    paths = list((Path(source) / 'lib/nosh').rglob('*.py'))
    paths += [Path(source) / 'scripts/nosh-refresh.py', Path(source) / 'scripts/uninstall-nosh.sh',
              Path(source) / 'scripts/install-nosh-launchers.sh']
    paths += list((Path(source) / 'config').glob('nosh*.json'))
    paths += [Path(source) / 'config/codex-resources.json']
    records = {}
    for source_file in paths:
        if source_file.is_symlink() or not source_file.is_file():
            raise ValueError('refresh controller source is missing or symlinked: ' + str(source_file))
        relative = source_file.relative_to(source)
        target = destination / relative
        target.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        content = source_file.read_bytes()
        target.write_bytes(content)
        target.chmod(0o600)
        records[str(relative)] = hashlib.sha256(content).hexdigest()
    return records


def verify_controller(directory, records):
    for relative, digest in records.items():
        path = Path(directory) / relative
        if path.is_symlink() or path.resolve() != path or hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            raise ValueError('staged recovery controller changed: ' + relative)


def prepare_images(plan, directory, *, run):
    records = []
    for item in plan['replaceImages']:
        workload = copy.deepcopy(item['workload'])
        reference = item['reference']
        # Do not replace references used by unrelated containers/workspaces.
        listing = call(['docker', 'ps', '-aq', '--no-trunc'], run=run, capture=True).split()
        existing = run(['docker', 'image', 'inspect', '--', reference], capture_output=True, text=True, check=False)
        old_id = json.loads(existing.stdout)[0]['Id'] if existing.returncode == 0 else None
        if old_id and listing:
            documents = json.loads(call(['docker', 'inspect', *listing], run=run, capture=True))
            if any(doc.get('Image') == old_id and not refresh_runtime._selected(doc, plan['workspace']) for doc in documents):
                raise ValueError(f'image {reference} is used by another workspace; preserve it and select a workspace-specific image reference in setup')
        staged = f'nosh-refresh:{directory.name}-{item["phase"]}'
        workload['image']['reference'] = staged
        argv = docker.build_image_argv(Path(plan['sourceRoot']), Path(plan['workspace']), item['phase'], workload)
        call(argv, run=run)
        image = json.loads(call(['docker', 'image', 'inspect', '--', staged], run=run, capture=True))[0]
        if (image.get('Config') or {}).get('Volumes') or (image.get('Config') or {}).get('Entrypoint'):
            raise ValueError('replacement image still declares implicit volumes or an entrypoint; old image retained')
        records.append(dict(reference=reference, staged=staged, id=image['Id'], oldId=old_id))
    return records


def verify_images(records, *, run):
    for image in records:
        actual = json.loads(call(['docker', 'image', 'inspect', image['staged']], run=run, capture=True))
        if len(actual) != 1 or actual[0].get('Id') != image['id']:
            raise ValueError('staged replacement image identity changed; existing installation retained')


def check_publication(plan, records, *, run):
    identities = call(['docker', 'ps', '-aq', '--no-trunc'], run=run, capture=True).split() if records else []
    containers = refresh_runtime._inspected(call(['docker', 'inspect', *identities], run=run, capture=True), identities) if identities else []
    for image in records:
        result = run(['docker', 'image', 'inspect', image['reference']], capture_output=True, text=True, check=False)
        actual = json.loads(result.stdout) if result.returncode == 0 else []
        actual_id = actual[0].get('Id') if len(actual) == 1 else None
        if actual_id not in (image['oldId'], image['id']):
            raise ValueError('image reference changed after review; recovery image retained: ' + image['reference'])
        if any(item.get('Image') in (image['oldId'], image['id']) and
               not refresh_runtime._selected(item, plan['workspace']) for item in containers):
            raise ValueError('image now has an unrelated container consumer; preserve its reference: ' + image['reference'])


def retire_images(plan, *, run):
    """Only remove reviewed, exclusively owned, unused image identities."""
    candidates = {item['id'] for item in plan['runtime']['images'] if item['exclusive']}
    removed, retained = [], []
    for identity in plan.get('removeImages', []):
        if identity not in candidates:
            raise ValueError('image removal was not in the reviewed ownership inventory')
        result = run(['docker', 'image', 'inspect', identity], capture_output=True, text=True, check=False)
        if result.returncode:
            # A missing image is an idempotent completion; daemon failures are not.
            listing = call(['docker', 'image', 'ls', '-aq', '--no-trunc'], run=run, capture=True).split()
            if identity in listing:
                raise ValueError('cannot verify selected image before removal')
            continue
        image = refresh_runtime._inspected(result.stdout, [identity])[0]
        if ((image.get('Config') or {}).get('Labels') or {}).get('io.notty.setup.workspace') != plan['workspace']:
            raise ValueError('selected image ownership changed')
        consumers = call(['docker', 'ps', '-aq', '--filter', 'ancestor=' + identity], run=run, capture=True).split()
        if consumers or len(image.get('RepoTags') or []) > 1:
            retained.append(identity)
            print('Retaining image still used by containers or multiple tags: ' + identity)
        else:
            # No force: Docker also refuses a container created after inspection.
            call(['docker', 'image', 'rm', identity], run=run)
            removed.append(identity)
    return dict(removed=removed, retained=retained)


def clean_staged_tags(records, *, run):
    for image in records:
        published = json.loads(call(['docker', 'image', 'inspect', image['reference']], run=run, capture=True))
        if len(published) != 1 or published[0].get('Id') != image['id']:
            raise ValueError('published replacement changed; recovery image tag retained')
        result = run(['docker', 'image', 'inspect', image['staged']], capture_output=True, text=True, check=False)
        if result.returncode:
            tags = call(['docker', 'image', 'ls', '--format', '{{.Repository}}:{{.Tag}}'], run=run, capture=True).split()
            if image['staged'] in tags:
                raise ValueError('cannot inspect staged replacement tag')
            continue
        if json.loads(result.stdout)[0].get('Id') != image['id']:
            raise ValueError('staged replacement tag changed; refusing cleanup')
        call(['docker', 'image', 'rm', image['staged']], run=run)


def revalidate(plan, directory, *, run):
    backup = directory / 'project-backup/project-flush.json'
    if not backup.exists() and 'rebind replacement source' not in host.read_json(directory / 'journal.json')['completed']:
        targets = refresh_project.discover(plan['workspace'], source_root=directory / 'controller')['targets']
        changed = {key for key in targets if targets[key] != plan['project']['targets'][key]}
        completed = host.read_json(directory / 'journal.json')['completed']
        rebound = (changed == {'sourceBinding'} and 'reinstall prepared software' in completed
                   and not plan['flushProject'] and source_state.source_binding_status(
                       plan['workspace'], plan['sourceRoot'])['status'] == 'bound')
        if changed and not rebound:
            raise ValueError('workspace settings changed since review; retain the current settings and review a new refresh')
    current = refresh_runtime.discover(plan['workspace'], run=run)
    refresh_runtime.assert_no_active_image_builds(current, all_workspaces=not plan['projectOnly'])
    reviewed = {item['id']: item for item in plan['runtime']['containers']}
    for item in current['containers']:
        previous = reviewed.get(item['id'])
        if previous is None or any(item[key] != previous[key] for key in ('image', 'guardRun', 'pair', 'workspace')):
            raise ValueError('workspace containers changed after review; no new container will be removed')
    sessions = {item['path']: item for item in plan['runtime']['qemu']}
    if any(sessions.get(item['path']) != item for item in current['qemu']):
        raise ValueError('QEMU sessions changed after review; no new session will be stopped')
    if not plan['projectOnly']:
        approved = {item['id'] for item in plan['runtime'].get('selectedGuardDependencies', [])}
        if any(item['running'] and item['id'] not in approved for item in current['guardDependencies']):
            raise ValueError('another Guard session started after review; preserve it and review its stop before reinstalling')


def execute(journal, directory, *, run=subprocess.run):
    path = directory / 'journal.json'
    plan = journal['plan']
    workspace = plan['workspace']
    if host.workspace_identity(workspace) != plan['project']['identity']:
        raise ValueError('workspace identity changed since the refresh was reviewed')
    verify_controller(directory / 'controller', journal['controller'])
    recovery = shlex.join(['python3', '-I', '-S', str(directory / 'controller/scripts/nosh-refresh.py'), '--resume', directory.name])

    def step(name, function):
        if name in journal['completed']:
            return
        journal['stage'] = name
        save(path, journal)
        print('nosh refresh installation: ' + name, flush=True)
        value = function()
        if value is not None:
            journal['results'][name] = value
        journal['completed'].append(name)
        save(path, journal)

    guard = guard_command(plan['installation'])
    if 'release Guard reservation' in journal['completed']:
        # All reviewed changes were verified and Guard already admitted launches
        # again; a crash before the final local checkpoint must not reopen work.
        with maintenance.reserve(workspace, directory.name, recovery, all_workspaces=not plan['projectOnly']):
            maintenance.complete(workspace, directory.name)
            journal['stage'] = 'complete'
            save(path, journal)
        return True
    revalidate(plan, directory, run=run)
    if not plan['projectOnly']:
        step('prepare replacement software', lambda: refresh_install.prepare(
            {**plan, 'controllerRoot': str(directory / 'controller')}, directory / ('replacement-' + uuid.uuid4().hex), run=run))
        step('prepare replacement images', lambda: prepare_images(plan, directory, run=run))
        refresh_install.verify_prepared(journal['results']['prepare replacement software'])
        if 'publish verified images' not in journal['completed']:
            verify_images(journal['results']['prepare replacement images'], run=run)
            check_publication(plan, journal['results']['prepare replacement images'], run=run)
    if not journal.get('approved'):
        # Read-only capability check: fail before removing anything if the host
        # Guard has not been installed with workspace maintenance support.
        try:
            call([*guard, 'workspace', 'flush' if plan['flushProject'] else 'status',
                  '--workdir', workspace, *(['--dry-run'] if plan['flushProject'] else [])], run=run, capture=True)
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            raise LaunchDiagnostic('cannot verify Guard refresh readiness', found=[str(error)],
                why='Refresh needs the installed Guard workspace-maintenance interface before it can pause launches or clear policy. Nothing has been uninstalled.',
                next_steps=['Run nosh status --no-prompt to inspect the installed Guard service.',
                            'If it lacks workspace maintenance support, install the current Guard host bundle or package using nosh install, then resume the prepared refresh.'],
                expected='Guard answers workspace status/flush checks before cleanup begins.') from error
        # Preparation may have taken time: final destructive approval remains separate.
        show(plan)
        print('  Recovery: ' + recovery)
        return False
    revalidate(plan, directory, run=run)
    with maintenance.reserve(workspace, directory.name, recovery, all_workspaces=not plan['projectOnly']):
        revalidate(plan, directory, run=run)
        if 'guardReservation' not in journal:
            journal['guardReservation'] = uuid.uuid4().hex
            save(path, journal)
        token = journal['guardReservation']
        step('reserve Guard launches', lambda: json.loads(call([*guard, 'workspace', 'reserve',
            '--workdir', workspace, '--reservation', token,
            *([] if plan['projectOnly'] else ['--all-workspaces'])], run=run, capture=True)))
        step('stop selected sessions', lambda: refresh_runtime.stop_selected(
            plan['runtime'], workspace, plan['sourceRoot'], guard, run=run))
        step('remove selected containers', lambda: refresh_runtime.remove_containers(
            plan['runtime'], plan['removeContainers'], workspace, guard=guard, run=run))
        if not plan['projectOnly']:
            prepared = journal['results']['prepare replacement software']
            # A full reservation blocks new Guard starts. Verify all reviewed
            # stops completed before taking down the shared installation.
            current = refresh_runtime.discover(workspace, run=run)
            if any(item['running'] and item.get('guardRun') for item in
                   [*current['containers'], *current['guardDependencies']]):
                raise ValueError('Guard containers remain running; inspect the stopped sessions before resuming')
            step('uninstall verified software', lambda: refresh_install.uninstall(prepared, run=run))
            step('reinstall prepared software', lambda: refresh_install.reinstall(prepared, run=run))
            def publish_images():
                verify_images(journal['results']['prepare replacement images'], run=run)
                check_publication(plan, journal['results']['prepare replacement images'], run=run)
                for image in journal['results']['prepare replacement images']:
                    call(['docker', 'tag', image['id'], image['reference']], run=run)
                return {'published': len(journal['results']['prepare replacement images'])}
            step('publish verified images', publish_images)
        if plan['flushProject']:
            def flush_guard():
                argv = [*guard, 'workspace', 'flush', '--workdir', workspace, '--reservation', token]
                return json.loads(call(argv, run=run, capture=True))
            step('clear workspace authority', flush_guard)
            step('flush workspace settings', lambda: refresh_project.flush(
                workspace, directory / 'project-backup', plan['sourceRoot'],
                expected_targets=plan['project']['targets']))
        elif not plan['projectOnly']:
            step('rebind replacement source', lambda: source_state.check_source_binding(workspace, plan['sourceRoot'], adopt=True))
        if not plan['projectOnly']:
            step('verify installation', lambda: call(['bash', str(Path(plan['sourceRoot']) / 'scripts/install-nosh-launchers.sh'),
                '--check', '--bin-dir', plan['installation']['binDir'], '--guard-prefix', plan['installation']['guardPrefix']], run=run) and None)
            step('retire selected images', lambda: retire_images(plan, run=run))
            step('clean replacement tags', lambda: clean_staged_tags(journal['results']['prepare replacement images'], run=run))
        step('release Guard reservation', lambda: json.loads(call([*guard, 'workspace', 'release',
            '--workdir', workspace, '--reservation', token], run=run, capture=True)))
        maintenance.complete(workspace, directory.name)
        journal['stage'] = 'complete'
        save(path, journal)
    return True


def continue_setup(plan, *, run, ask):
    launcher = str(Path(plan['sourceRoot']) / 'scripts/nosh.sh')
    workspace = plan['workspace']
    call([launcher, 'setup', '--workdir', workspace], run=run)
    document = model.load_document(workspace, create=False)
    if document is None:
        print('Setup closed without saved workloads. Continue with nosh setup --workdir ' + shlex.quote(workspace))
        return
    for phase in ('dev', 'run'):
        if document['workloads'][phase]['mode'] not in ('audit', 'enforce', 'observe'):
            continue
        print(f'{phase.upper()} uses managed policy. Capturing evidence does not approve or activate it.')
        if prompt(f'Capture fresh {phase.upper()} policy evidence now?', ask=ask):
            kind = ask('Evidence kind [net/tools/exec] (Enter for net): ').strip() or 'net'
            if kind not in ('net', 'tools', 'exec'):
                raise ValueError('choose net, tools, or exec when capturing policy evidence')
            call([launcher, 'setup', 'profile', phase, '--kind', kind, '--workdir', workspace], run=run)
            if kind == 'net' and prompt('Open review for the captured network revision?', ask=ask):
                revision = ask('Exact revision from the capture output: ').strip()
                if not revision:
                    raise ValueError('an exact captured revision is required for review')
                call([launcher, 'setup', 'review', phase, '--revision', revision, '--workdir', workspace], run=run)
        if plan['flushProject']:
            print('Active authority was cleared. Review and explicitly activate the policies required by the chosen mode before starting.')
    if prompt('Start Nosh in this workspace now?', ask=ask):
        call([launcher, 'start', '--workdir', workspace], run=run)


def main(argv=None, *, source_root=ROOT, run=subprocess.run, ask=input, interactive=None):
    parser = argparse.ArgumentParser(prog='nosh refresh installation', description=__doc__)
    parser.add_argument('--workdir', default=os.getcwd())
    parser.add_argument('--project-only', action='store_true', help='reset only this workspace setup and active policies; retain evidence and agent state')
    parser.add_argument('--dry-run', action='store_true', help='read-only inventory; do not stop, build, uninstall or remove anything')
    parser.add_argument('--resume', metavar='RUN_ID')
    parser.add_argument('--package', type=Path, help='local replacement notty-nosh .deb')
    args = parser.parse_args(argv)
    if any(os.environ.get(key) for key in ('SUDO_UID', 'SUDO_GID', 'SUDO_USER')):
        raise ValueError('run nosh refresh installation as your normal user; only privileged steps use sudo')
    if interactive is None:
        interactive = sys.stdin.isatty() and sys.stdout.isatty()
    if not interactive and not args.dry_run:
        raise ValueError('refresh requires an interactive terminal for cleanup choices; use --dry-run for read-only discovery')
    directory = None
    journal = {}
    try:
        if args.resume:
            if not re.fullmatch('[a-f0-9]{32}', args.resume):
                raise ValueError('invalid refresh run ID')
            directory = runs_root() / args.resume
            journal = host.read_json(directory / 'journal.json')
            plan = journal['plan']
            if journal.get('stage') == 'complete':
                print('Refresh already completed; run nosh setup --workdir ' + shlex.quote(plan['workspace']))
                return 0
            show(plan, dry_run=args.dry_run, run=run)
            if args.dry_run:
                print('Pending stage: ' + safe(journal['stage']))
                return 0
            if not prompt('Resume this exact refresh plan?', ask=ask):
                return 0
        else:
            workspace = str(Path(args.workdir).resolve(strict=True))
            for scope in (None, workspace):
                _, _, marker = maintenance.paths(scope)
                if marker.exists() or marker.is_symlink():
                    pending = host.read_json(marker)
                    raise ValueError('refresh is already pending; resume with: ' + pending['recovery'])
            plan = discover(workspace, Path(source_root).resolve(), project_only=args.project_only, run=run)
            if args.package:
                plan['guardArtifact'] = str(args.package.resolve(strict=True))
            show(plan, dry_run=args.dry_run, run=run)
            if args.dry_run:
                print('Read-only preview; no changes made. Interactive refresh will ask what to stop and replace.')
                return 0
            if not select(plan, ask=ask):
                print('Refresh cancelled; existing installation left unchanged.')
                return 0
            directory = runs_root() / uuid.uuid4().hex
            protected = []
            if plan['installation']['packaged']:
                protected.append(Path(plan['sourceRoot']))
            if any(directory.is_relative_to(target) for target in protected):
                raise ValueError('refresh recovery directory overlaps an uninstall target; choose XDG_STATE_HOME outside the installation directory')
            host.private_dir(directory)
            journal = dict(schemaVersion=1, plan=plan, stage='prepare', completed=[], results={}, approved=False,
                           controller=stage_controller(Path(source_root), directory / 'controller'))
            save(directory / 'journal.json', journal)
        if not execute(journal, directory, run=run):
            if not prompt('Apply this removal/reinstall plan now?', ask=ask):
                print('Preparation retained; no uninstall performed. Resume: nosh refresh installation --resume ' + directory.name)
                return 0
            journal['approved'] = True
            save(directory / 'journal.json', journal)
            execute(journal, directory, run=run)
        print('Refresh complete. Prior configuration and recovery material: ' + str(directory))
        continue_setup(plan, run=run, ask=ask)
        return 0
    except BaseException:
        if directory is not None and journal.get('stage') == 'complete':
            print('Refresh completed; setup or launch still needs attention. Continue with: nosh setup --workdir '
                  + shlex.quote(plan['workspace']), file=sys.stderr)
        elif directory is not None:
            print('Refresh has not been assumed complete. Recovery: ' + shlex.join([
                'python3', '-I', '-S', str(directory / 'controller/scripts/nosh-refresh.py'), '--resume', directory.name]), file=sys.stderr)
        raise


def cli(argv=None, *, source_root=ROOT):
    try:
        return main(argv, source_root=source_root)
    except KeyboardInterrupt:
        emit(LaunchDiagnostic('refresh interrupted', why='Completed steps remain recorded; installation state may be partial.',
             next_steps=['Use the printed recovery command to inspect and resume the exact plan.'],
             expected='Resume revalidates identities and skips completed steps.'))
        return 130
    except (OSError, ValueError, subprocess.SubprocessError, EOFError) as error:
        emit(error, operation='Nosh refresh', next_steps=['Resolve the reported prerequisite and use the printed recovery command, if present.'])
        return 2
