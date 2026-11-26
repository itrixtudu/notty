"""Shared setup action sequencing for the CLI and terminal editor."""

from __future__ import annotations

from contextlib import nullcontext
import hashlib
import copy
import json
import sys
import os
import re
import shlex
from pathlib import Path
import subprocess

import nosh.setup.docker as docker
from nosh import runtime_pair
from nosh import codex_launch
from nosh import inspection as http_inspection
from nosh.terminal import terminal_environment
from nosh.diagnostics import LaunchDiagnostic, emit, report_context, report_marker
from nosh.setup import aliases, defaults, mounts
from nosh.maintenance import launch_reservation, assert_available


def run_launch(argv, workspace, *, run=subprocess.run, operation='Container launch', **options):
    """Explain raw failures while retaining child diagnostics and real terminals."""
    context = nullcontext() if report_marker() is not None else report_context()
    with context, launch_reservation(workspace):
        before = report_marker()
        result = run(list(argv), cwd=workspace, check=False, **options)
        if result.returncode and report_marker() == before:
            emit(LaunchDiagnostic(f'{operation} ended unsuccessfully',
                                  found=(f'Exit status: {result.returncode}; executable: {Path(argv[0]).name!r}',
                                         f'Workspace: {str(workspace)!r}'),
                                  why='The child command returned a failure without a Nosh diagnostic. Its underlying cause and final container state have not been established.',
                                  next_steps=('Inspect the command output above for the immediate error.',
                                              'Run docker ps -a and nosh status --no-prompt in this workspace before retrying.'),
                                  expected='Identify the failed operation and any existing container before starting another session.'))
        return result


def configuration_conflict(name, summary, found):
    """Explain an observed mismatch without changing the existing container."""
    container = shlex.quote(name)
    return LaunchDiagnostic(
        summary, found=found,
        why='The existing container does not match the requested session configuration. It was left unchanged.',
        next_steps=(f'Inspect its settings: docker inspect {container}',
                    'Preserve any files needed from its writable layer before replacing the container.',
                    f'When ready to replace it: docker stop {container} && docker rm {container}',
                    'Run nosh start again in this workspace.'),
        expected='A new container will use the selected configuration; the old writable layer is removed only by docker rm.')


def initialize_agent_state(workload):
    """Create only explicitly selected DEV login directories after the UI action.

    Walk beneath the user's home using directory descriptors; never follow links
    or modify existing permissions or credentials.
    """
    home = Path.home()
    for _, path in docker.agent_state_paths(workload, "dev"):
        descriptor = os.open(home, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            for part in path.relative_to(home).parts:
                try:
                    os.mkdir(part, mode=0o700, dir_fd=descriptor)
                except FileExistsError:
                    pass
                child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=descriptor)
                os.close(descriptor)
                descriptor = child
                if os.fstat(descriptor).st_uid != os.getuid():
                    raise ValueError(f"selected agent state must be owned by the current user: {path}")
        finally:
            os.close(descriptor)


def plan_actions(repo, workspace, phase, workload, operation, *, shell=False, attach_only=False):
    """Validate the complete action before executing any of its steps."""
    if workload['image']['source'] == 'managed':
        from nosh.setup import image_graph, model
        graph = workload.get('_imageGraph')
        if graph is None:
            graph = (model.load_document(workspace, create=False) or {}).get('imageGraph', image_graph.empty())
        workload = image_graph.resolve_workload(workload, graph)
    if phase == 'dev' and operation not in ('build', 'compose'):
        workload = defaults.resolve_image(workload)
    inspection = http_inspection.normalize(workload.get('runtimeHttpInspection', {}))
    inspect_start = operation == 'start' and inspection['provider'] != 'none'
    if inspect_start and workload['mode'] in ('audit', 'enforce'):
        raise ValueError('HTTP inspection cannot currently audit or enforce the proxy-to-origin connection; '
                         'disable runtime HTTP inspection or select Unenforced before starting')
    if inspect_start and workload['mode'] == 'observe':
        raise ValueError('Use the HTTPS capture setting under Profile for a network learning run, '
                         'or select Unenforced to start with runtime HTTP inspection')
    inspection_option = ('--inspection-json', json.dumps(inspection)) if inspect_start else ()
    if operation == 'profile' and workload['mode'] == 'enforce':
        raise ValueError('Profiling with enforcement is not currently implemented.')
    mounts.selection(workload.get('hostMounts', []), phase,
                     'observe' if operation == 'profile' else workload['mode'])
    if shell and (phase != 'dev' or operation != 'start'):
        raise ValueError('--shell is available only for DEV start')
    if attach_only and (phase != 'dev' or operation != 'start' or workload['mode'] != 'unmanaged'):
        raise ValueError('attach requires an unmanaged DEV workload; use nosh start for managed workloads')
    if operation == 'compose':
        return (docker.build_image_argv(repo, workspace, phase, workload),)
    if phase == 'dev' and operation != 'build':
        selected, source = defaults.resolve(workload, shell=shell)
        session_aliases = aliases.effective(workspace)
        if attach_only and not selected:
            selected = ['/bin/bash']
        if not selected and workload['mode'] == 'unmanaged' and workload.get('agentState'):
            selected = ['/bin/bash']
        if selected or session_aliases:
            workload = copy.deepcopy(workload)
            session = defaults.session_command(selected, source, aliases=session_aliases)
            workload['command'] = session
            if workload['mode'] == 'unmanaged' and operation == 'start':
                # Services belong to the container, while the selected command
                # belongs to each terminal session. Restarting the keeper must
                # never rerun a captured personal command in the background.
                workload['command'] = ['/bin/bash', '-c',
                    'trap "exit 0" TERM INT; while :; do sleep 3600 & wait $!; done']
                launch = list(docker.action_argv(repo, workspace, phase, workload, operation))
                launch.insert(2, '--detach')
                launch.insert(3, '--init')
                if inspect_start:
                    launch[4:4] = ['--label', http_inspection.CONFIG_LABEL + '=' + http_inspection.fingerprint(inspection)]
                return ((sys.executable, '-I', '-S', str(Path(repo) / 'scripts/nosh-dev-session.py'),
                         '--workdir', str(workspace), '--run-json', json.dumps(launch),
                         '--session-json', json.dumps(session),
                         *inspection_option,
                         *(('--attach-only',) if attach_only else ())),)
    if phase == "build" and workload.get("containerImage", {}).get("enabled"):
        from nosh.image_build.contract import validate_config
        validate_config(workload["containerImage"])
        if operation != "build":
            raise ValueError("Container image output supports Build; use the ordinary BUILD workflow for observation")
        return ((sys.executable, "-I", "-S", str(Path(repo) / "scripts/nosh-image.py"),
                 "build", "--workdir", str(workspace),
                 "--config-json", json.dumps(workload["containerImage"])),)
    if phase == "build" and workload.get("command") and (
            operation == "profile" or (operation in ("build", "start") and workload["mode"] == "observe")):
        return ((sys.executable, str(Path(repo) / "scripts/nosh-setup-build-observe.py"),
                 "--repo", str(repo), "--workdir", str(workspace),
                 "--workload-json", json.dumps(workload)),)
    if operation != "build" and (workload["mode"] != "unmanaged" or operation == "profile") and workload.get("policyInputs"):
        import nosh.setup.policy_library as library
        workload = copy.deepcopy(workload)
        selection = library.snapshot(workload["policyInputs"])
        workload["_netInput"] = selection
        workload["_netInputDigest"] = selection.rsplit("@", 1)[1]
    if operation != "build":
        command = docker.action_argv(repo, workspace, phase, workload, operation)
        if inspect_start:
            argv = [*command[:2], '--label', http_inspection.CONFIG_LABEL + '=' + http_inspection.fingerprint(inspection),
                    *command[2:]]
            return ((sys.executable, '-I', '-S', str(Path(repo) / 'scripts/nosh-dev-session.py'),
                     '--run-json', json.dumps(argv), '--workdir', str(workspace), *inspection_option),)
        if operation == "start" and phase in ("dev", "run") and workload["mode"] == "enforce":
            return ((sys.executable, "-I", "-S", str(Path(repo) / "scripts/nosh-setup-start.py"),
                     "--workdir", str(workspace), "--phase", phase,
                     "--workload-json", json.dumps(workload)),)
        return (command,)
    if phase != "build":
        return (docker.build_image_argv(repo, workspace, phase, workload),)
    if workload["mode"] != "unmanaged":
        return (docker.action_argv(repo, workspace, phase, workload, "start"),)
    command = docker.build_argv(repo, workspace, phase, workload)
    if workload["command"] and workload["image"]["source"] != "existing":
        image = docker.build_image_argv(repo, workspace, phase, workload)
        return (image, command)
    return (command,)


def _assert_mounts_match(argv, container, name):
    expected = set()
    environment = {}
    index = 2
    value_options = {'--name', '--hostname', '--workdir', '--label', '--env', '--mount'}
    # Inspect Docker's options only; application arguments can also say --mount.
    while index < len(argv) and argv[index].startswith('-'):
        option = argv[index]
        if option == '--mount':
            fields = dict(part.partition('=')[::2] for part in argv[index + 1].split(','))
            if fields.get('type') == 'bind':
                expected.add((fields['source'], fields['target'], 'readonly' not in fields))
        elif option == '--env':
            key, _, value = argv[index + 1].partition('=')
            if key in ('HOME', 'CODEX_HOME'):
                environment[key] = value
        index += 2 if option in value_options else 1
    actual = {(mount.get('Source'), mount.get('Destination'), mount.get('RW'))
              for mount in container.get('Mounts', []) if mount.get('Type') == 'bind'}
    actual_environment = dict(entry.partition('=')[::2]
                              for entry in container.get('Config', {}).get('Env', []) or [])
    if actual != expected or any(actual_environment.get(key) != value for key, value in environment.items()):
        differences = [f'Requested bind: {source!r} -> {target!r} ({"rw" if writable else "ro"})'
                       for source, target, writable in sorted(expected - actual)]
        differences.extend(f'Existing bind: {source!r} -> {target!r} ({"rw" if writable else "ro"})'
                           for source, target, writable in sorted(actual - expected, key=repr))
        differences.extend(f'{key}: requested {value!r}; existing {actual_environment.get(key)!r}'
                           for key, value in environment.items() if actual_environment.get(key) != value)
        raise configuration_conflict(name, f'Container {name} has different mounts or home settings', differences)
    workspace = next((arg.partition('=')[2] for arg in argv
                      if arg.startswith('io.notty.setup.workspace=')), None)
    if workspace:
        codex_launch.verify_saved(argv, workspace, container)
        if codex_launch.labels(argv):
            codex_launch.verify_container(container, workspace)


def open_existing_shell(argv, workspace, *, run, session=None):
    """Open a separate shell in a matching container, starting it if necessary."""
    name = argv[argv.index('--name') + 1]
    listing = run(['docker', 'container', 'ls', '--all', '--no-trunc',
                   '--filter', f'name=^/{re.escape(name)}$', '--format', '{{.ID}}'],
                  capture_output=True, text=True, check=False)
    if listing.returncode:
        raise LaunchDiagnostic('Cannot check existing containers',
                               found=(f'Docker container listing exited {listing.returncode}', listing.stderr.strip()),
                               why='Nosh cannot decide whether to create or reuse a container without Docker state.',
                               next_steps=('Run docker context show to identify the selected Docker context.',
                                           'Run docker info to inspect daemon connectivity and permissions; resolve the reported error, then retry nosh.'),
                               expected='Docker info succeeds and Nosh can inspect existing containers.')
    identities = listing.stdout.split()
    if not identities:
        return None
    if len(identities) != 1 or not re.fullmatch(r'[a-f0-9]{64}', identities[0]):
        raise ValueError('Docker returned an ambiguous container identity')
    identity = identities[0]
    inspected = run(['docker', 'container', 'inspect', identity],
                    capture_output=True, text=True, check=False)
    if inspected.returncode:
        raise LaunchDiagnostic('Cannot inspect the existing container',
                               found=(f'Container {name!r}, ID {identity}', inspected.stderr.strip()),
                               why='Its current configuration could not be verified.',
                               next_steps=(f'Run docker inspect {shlex.quote(identity)} to check whether the container still exists.',
                                           'Run docker info if inspection cannot reach Docker, then retry nosh.'),
                               expected='Inspection identifies the container or confirms it was removed.')
    records = json.loads(inspected.stdout)
    if not isinstance(records, list) or len(records) != 1 or not isinstance(records[0], dict):
        raise ValueError('Docker returned invalid container details')
    container = records[0]
    if container.get('Id') != identity or container.get('Name') != '/' + name:
        raise ValueError('Container identity changed during startup; retry nosh')
    labels = container.get('Config', {}).get('Labels') or {}
    requested = dict(arg.split('=', 1) for index, arg in enumerate(argv)
                     if index and argv[index - 1] == '--label')
    phase = requested.get('io.notty.setup.workload')
    path = str(Path(workspace).resolve())
    # New setup containers identify their workspace and workload explicitly.
    # The unlabeled DEV containers created before this change can be identified
    # by their exact workspace bind mount. Never use that inference for RUN or
    # for Guard containers, whose admission belongs to Guard.
    tagged = any(key.startswith('io.notty.setup.') for key in labels)
    owns_workspace = (labels.get('io.notty.setup.workspace') == path
                      and labels.get('io.notty.setup.workload') == phase
                      and labels.get('io.notty.setup.mode') == 'unmanaged')
    if not tagged and phase == 'dev':
        owns_workspace = any(mount.get('Type') == 'bind' and mount.get('Source') == path
                             and mount.get('Destination') == path
                             for mount in container.get('Mounts', []))
    if not owns_workspace or any(key in labels for key in (
            'io.notty.guard.managed', 'io.notty.guard.component', 'io.notty.guard.workload')):
        raise LaunchDiagnostic(f'Container {name} belongs to another workspace, workload, or Guard session',
                               found=(f'Requested workspace: {path!r}; workload: {phase!r}',
                                      f'Existing workspace: {labels.get("io.notty.setup.workspace")!r}; workload: {labels.get("io.notty.setup.workload")!r}',
                                      'Guard ownership labels: ' + ', '.join(key for key in labels if key.startswith('io.notty.guard.'))),
                               why='A session cannot take ownership of a container from another launch. It was not reused or replaced.',
                               next_steps=(f'Inspect ownership: docker inspect {shlex.quote(name)}',
                                           'Return to the workspace that owns this container, or preserve its files and explicitly remove the conflicting container before retrying.'),
                               expected='The selected container name belongs to this workspace and workload.')
    devices = container.get('HostConfig', {}).get('Devices') or []
    dri = any(device.get('PathOnHost') == '/dev/dri'
              and device.get('PathInContainer') == '/dev/dri' for device in devices)
    required_groups = {arg.split('=', 1)[1] for arg in argv if arg.startswith('--group-add=')}
    actual_groups = {str(group) for group in (container.get('HostConfig', {}).get('GroupAdd') or [])}
    if dri != ('--device=/dev/dri' in argv) or (dri and not required_groups <= actual_groups):
        raise configuration_conflict(name, f'Container {name} has different DRI settings',
                                     (f'Requested DRI: {"--device=/dev/dri" in argv}; existing: {dri}',
                                      f'Requested supplementary groups: {sorted(required_groups)!r}; existing: {sorted(actual_groups)!r}'))
    host_ipc = container.get('HostConfig', {}).get('IpcMode') == 'host'
    if host_ipc != ('--ipc=host' in argv):
        raise configuration_conflict(name, f'Container {name} has different Host IPC settings',
                                     (f'Requested host IPC: {"--ipc=host" in argv}; existing: {host_ipc}',))
    if labels.get('io.notty.setup.x11') != requested.get('io.notty.setup.x11'):
        raise configuration_conflict(name, f'Container {name} has different X11 settings',
                                     (f'Requested X11: {requested.get("io.notty.setup.x11")!r}; existing: {labels.get("io.notty.setup.x11")!r}',))
    if labels.get(http_inspection.CONFIG_LABEL) != requested.get(http_inspection.CONFIG_LABEL):
        raise configuration_conflict(name, f'Container {name} uses different HTTP inspection settings',
                                     (f'Existing capture: {labels.get(http_inspection.CAPTURE_LABEL, "disabled")}',))
    if labels.get(http_inspection.CONFIG_LABEL):
        capture_id = labels.get(http_inspection.CAPTURE_LABEL)
        if not capture_id or container.get('State', {}).get('Status') != 'running':
            raise configuration_conflict(name, f'The inspected workload {name} must be recreated',
                                         (f'Previous capture: {capture_id}',))
        receipt = http_inspection.command(['status', '--id', capture_id], run=run)
        if receipt.get('containerId') != identity:
            raise ValueError('Guard inspection receipt does not belong to this container')
        check_argv = [*argv[:2], *http_inspection.docker_options(receipt), *argv[2:]]
    else:
        check_argv = argv
    _assert_mounts_match(check_argv, container, name)
    status = container.get('State', {}).get('Status')
    if status not in ('running', 'exited', 'created'):
        raise LaunchDiagnostic(f'Container {name} is {status}; cannot open a shell',
                               found=(f'Container ID: {identity}; observed state: {status!r}',),
                               why='Nosh opens sessions only in running containers or starts containers in created/exited state.',
                               next_steps=(f'Inspect current state: docker inspect --format "{{{{json .State}}}}" {shlex.quote(identity)}',
                                           'Resolve the state reported by Docker, then retry nosh.'),
                               expected='The container reaches running, exited, or created state.')
    if phase == 'dev':
        reference = requested.get('io.notty.setup.image')
        if not reference:
            raise ValueError('DEV launch is missing its selected image reference')
        inspected_image = run(['docker', 'image', 'inspect', '--format', '{{json .Id}}', '--', reference],
                              capture_output=True, text=True, check=False)
        if inspected_image.returncode:
            raise LaunchDiagnostic(f'Cannot inspect selected local image {reference}',
                                   found=(inspected_image.stderr.strip(),),
                                   why='Nosh must compare the selected image with the existing container before reusing it.',
                                   next_steps=(f'Inspect the selected image: docker image inspect {shlex.quote(reference)}',
                                               'If it is absent, provide that image or select an available image in nosh setup, then retry.'),
                                   expected='The selected image is available locally and can be inspected.')
        try:
            image_id = json.loads(inspected_image.stdout)
        except (TypeError, json.JSONDecodeError):
            image_id = None
        if not isinstance(image_id, str) or not re.fullmatch(r'sha256:[a-f0-9]{64}', image_id):
            raise ValueError('Docker returned an invalid selected image identity')
        if container.get('Image') != image_id:
            raise configuration_conflict(name, f'Container {name} uses an older or different image than {reference}',
                                         (f'Selected image {reference!r}: {image_id}',
                                          f'Existing container image: {container.get("Image")!r}'))
    if status != 'running':
        resource = codex_launch.manifest(argv, workspace)
        restart = ['docker', 'start', identity]
        if resource:
            prefix = codex_launch.launch_command(argv, workspace)
            restart = prefix[:prefix.index('--') + 1] + restart
        with launch_reservation(workspace):
            started = run_launch(restart, workspace, run=run, operation='Container restart')
        if started.returncode:
            return started
    print(f'Opening a new session in existing container {name}. '
          'Its current configuration is retained.', flush=True)
    return execute_session(identity, argv, workspace, session, run=run)


def execute_session(identity, argv, workspace, session, *, run):
    command = ['docker', 'exec', '-i']
    if sys.stdin.isatty() and sys.stdout.isatty():
        command.append('-t')
    terminal = terminal_environment()
    for key, value in terminal.items():
        command.extend(('--env', f'{key}={value}' if value is not None else key))
    if os.environ.get('OLLAMA_HOST'):
        command.extend(('--env', f"OLLAMA_HOST={os.environ['OLLAMA_HOST']}"))
    if session is not None and '--workdir' in argv:
        command.extend(('--workdir', argv[argv.index('--workdir') + 1]))
    command.extend((identity, *(session or ['/bin/bash'])))
    return run_launch(command, workspace, run=run, operation='Container session')


def run_dev_session(argv, workspace, session, *, run=subprocess.run, attach_only=False, inspection=None):
    assert_available(workspace)
    codex_launch.review_launch(argv, workspace)
    if runtime_pair.SERVICE_MARKER in argv:
        argv = list(argv)
        if runtime_pair.SESSION_LABEL not in argv:
            argv[2:2] = ['--label', runtime_pair.SESSION_LABEL]
        name = argv[argv.index('--name') + 1]
        created = False
        if attach_only:
            record = runtime_pair.load_pair(name=name, workdir=workspace)
            runtime_pair.check_launch(record, argv)
            record = runtime_pair.validate_pair(record, run=run)
        else:
            record = runtime_pair.start_pair(argv, workspace, run=run, **({'inspection': inspection} if inspection else {}))
            created = getattr(record, 'created', False)
        try:
            return execute_session(record['workloadId'], argv, workspace, session, run=run)
        finally:
            if created:
                runtime_pair.stop_pair(name=name, workdir=workspace, remove=True, run=run, expected_pair_id=record['pairId'],
                                       expected_activation_id=record.get('activationId'))
    existing = open_existing_shell(argv, workspace, run=run, session=session)
    if existing is not None:
        return existing
    if attach_only:
        raise ValueError('No matching DEV container exists; use nosh start to create one')
    print('Starting Nosh container; checking profile and launch configuration...',
          file=sys.stderr, flush=True)
    with launch_reservation(workspace):
        if inspection and not codex_launch.manifest(argv, workspace):
            created = http_inspection.launch_plain(argv, workspace, 'dev', inspection, run=run, detached=True)
        else:
            created = run_launch(codex_launch.launch_command(argv, workspace, inspection=inspection), workspace, run=run,
                                 stdout=subprocess.PIPE, text=True)
    if created.returncode:
        return created
    identity = created.stdout.strip()
    if not re.fullmatch(r'[a-f0-9]{64}', identity):
        raise ValueError('Docker did not return the created container identity')
    logs = None
    try:
        if run is subprocess.run and '/app/scripts/nosh-services.mjs' in argv:
            # Keep startup credentials and service diagnostics visible while
            # the foreground terminal belongs to the user's session.
            logs = subprocess.Popen(['docker', 'logs', '--follow', identity], cwd=workspace)
        return execute_session(identity, argv, workspace, session, run=run)
    finally:
        # Only the creating session owns cleanup; additional sessions never
        # stop or replace somebody else's container.
        stopped = run(['docker', 'stop', identity], cwd=workspace, check=False)
        if stopped.returncode:
            print(f'nosh: could not stop session container {identity}', file=sys.stderr)
        if logs is not None:
            logs.terminate()
            logs.wait()


def run_ordinary_inspected(argv, workspace, config, *, run=subprocess.run):
    codex_launch.review_launch(argv, workspace)
    if runtime_pair.SERVICE_MARKER in argv:
        record = runtime_pair.start_pair(argv, workspace, run=run, inspection=config)
        try:
            return run_launch(['docker', 'attach', record['workloadId']], workspace, run=run)
        finally:
            if getattr(record, 'created', False):
                runtime_pair.stop_pair(name=record['name'], workdir=workspace, remove=True, run=run,
                                       expected_pair_id=record['pairId'], expected_activation_id=record.get('activationId'))
    existing = open_existing_shell(argv, workspace, run=run)
    if existing is not None:
        return existing
    phase = next(arg.split('=', 1)[1] for arg in argv if arg.startswith('io.notty.setup.workload='))
    with launch_reservation(workspace):
        return http_inspection.launch_plain(argv, workspace, phase, config, run=run)


def run_actions(commands, workspace, *, run=subprocess.run):
    """Stop on the first failure; never retry through another execution mode."""
    for argv in commands:
        if (not isinstance(argv, (list, tuple)) or not argv
                or not isinstance(argv[0], str) or not argv[0]
                or any(not isinstance(value, str) or "\0" in value for value in argv)):
            raise ValueError("the Docker planner returned an invalid command")
        result = None
        if list(argv[:2]) == ['docker', 'run']:
            codex_launch.review_launch(argv, workspace)
        if runtime_pair.SERVICE_MARKER in argv and list(argv[:2]) == ['docker', 'run']:
            record = runtime_pair.start_pair(argv, workspace, run=run)
            created = getattr(record, 'created', False)
            try:
                result = run_launch(['docker', 'attach', record['workloadId']], workspace, run=run,
                                    operation='Container session')
            finally:
                if created:
                    runtime_pair.stop_pair(name=record['name'], workdir=workspace, remove=True, run=run,
                                           expected_pair_id=record['pairId'],
                                           expected_activation_id=record.get('activationId'))
        if (list(argv[:2]) == ['docker', 'run'] and '--name' in argv
                and 'io.notty.setup.mode=unmanaged' in argv and result is None):
            result = open_existing_shell(argv, workspace, run=run)
        if result is None:
            result = run_launch(argv, workspace, run=run, operation='Setup action')
        if result.returncode:
            return result.returncode if result.returncode > 0 else 128 - result.returncode
    return 0


def artifact_manifest(workspace, paths):
    """Hash explicitly declared build output files, without following symlinks.

    This is a report of outputs, not policy approval or signed build evidence.
    Directories are expanded to their regular files in stable order.
    """
    root = Path(workspace).resolve()
    files = set()
    for relative in paths:
        path = Path(relative)
        if path.is_absolute() or ".." in path.parts or not path.parts:
            raise ValueError(f"invalid artifact path: {relative}")
        candidate = root / path
        for parent in (candidate, *candidate.parents):
            if parent == root:
                break
            if parent.is_symlink():
                raise ValueError(f"artifact path contains a symlink: {relative}")
        if not candidate.exists():
            raise ValueError(f"declared build artifact is missing: {relative}")
        entries = sorted(candidate.rglob("*")) if candidate.is_dir() else [candidate]
        for entry in entries:
            if entry.is_symlink():
                raise ValueError(f"artifact path contains a symlink: {entry.relative_to(root)}")
            if entry.is_file():
                files.add(entry)
            elif not entry.is_dir():
                raise ValueError(f"artifact is not a regular file: {entry.relative_to(root)}")
    result = []
    for path in sorted(files):
        digest = hashlib.sha256()
        with path.open("rb") as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(chunk)
        result.append({"path": str(path.relative_to(root)), "digest": "sha256:" + digest.hexdigest()})
    return result
