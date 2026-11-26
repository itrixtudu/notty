"""Bind a Docker launch to its host-owned Codex resource generation."""

from pathlib import Path
import hashlib
import json
import os
import stat
import subprocess
import sys
import shlex

from nosh import codex_resources, codex_profile
from nosh.diagnostics import LaunchDiagnostic


PREFIX = 'io.notty.codex.'
VALUE_OPTIONS = {'--name', '--hostname', '--workdir', '-w', '--label', '--env', '-e',
                 '--mount', '--volume', '-v', '--network', '--publish', '-p', '--user', '-u',
                 '--group-add', '--entrypoint', '--security-opt', '--cap-add', '--cap-drop',
                 '--device', '--add-host', '--ulimit', '--tmpfs', '--dns', '--pid', '--ipc'}
GATE_LABEL = PREFIX + 'release-gate'
GATE_SCRIPT = 'while [ ! -f /run/nosh-tool-policy-ready ]; do /bin/sleep 0.1; done; exec "$@"'


def release_container(container, docker):
    docker('exec', '--user', '0:0', container, '/bin/sh', '-c',
           'umask 022; : > /run/nosh-tool-policy-ready')


def _gate_mount_destination(flag, value):
    if flag in ('-v', '--volume'):
        parts = value.split(':')
        return parts[1] if len(parts) > 1 else value
    if flag == '--tmpfs':
        return value.split(':', 1)[0]
    if flag == '--mount':
        fields = dict((part.split('=', 1) + [''])[:2] for part in value.split(','))
        return fields.get('target', fields.get('dst', fields.get('destination', '')))
    return None


def _gate_environment(entries):
    for entry in entries:
        name, _, value = entry.partition('=')
        if value and (name.startswith('LD_') or name in ('ENV', 'BASH_ENV')):
            raise ValueError('protected startup refuses loader or shell initialization hooks')


def _gate_sources(bindings, environment, options):
    projection = ()
    if 'NOSH_CODEX_QEMU_PROJECTION=/run/nosh-codex-projection.json' in environment:
        from nosh.runtime_pair import _qemu_projection
        projection = _qemu_projection(options)
    topology = codex_resources.mount_topology()
    for source, destination, mode in bindings:
        path = codex_resources.canonical(source)
        info = path.stat()
        projected = (str(path), destination, mode) in projection
        audit = (str(path) == str(Path.home() / '.nosh/audit.sock')
                 and destination == '/run/nosh-audit.sock' and mode == 'ro'
                 and 'io.notty.audit.transport=ssh-streamlocal-v1' in options
                 and stat.S_ISSOCK(info.st_mode) and info.st_uid == os.getuid()
                 and stat.S_IMODE(info.st_mode) == 0o600)
        if audit:
            continue
        if not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode)):
            raise ValueError('protected startup refuses unrelated socket, device, or IPC sources')
        if not projected and any(codex_resources.backing_overlap(path, Path(root), topology)
                                 for root in ('/proc', '/sys', '/dev', '/run', '/var/run',
                                              '/var/lib/docker', '/var/lib/containerd')):
            raise ValueError('protected startup refuses host administration and process sources')


def gated_launch(arguments, workspace, docker, inspection=None):
    """Release a resource-only workload after verifying the started mounts.

    Only the fixed shell gate runs before admission.  Its marker lives in a new
    root-owned /run tmpfs, so restarting an existing container cannot reuse an
    earlier release.  The application receives the original image argv.
    """
    if not arguments or arguments[0] != 'run':
        raise ValueError('protected startup expects Docker run arguments')
    boolean_options = {'--rm', '--init', '-i', '-t', '-it', '--interactive', '--tty',
                       '--read-only', '--no-healthcheck'}
    options = []
    environment = []
    bindings = []
    index = 1
    while index < len(arguments) and arguments[index].startswith('-'):
        raw = arguments[index]
        flag, separator, value = raw.partition('=')
        if flag in ('-d', '--detach'):
            index += 1
            continue
        if flag in boolean_options and not separator:
            options.append(flag)
            index += 1
            continue
        if flag not in VALUE_OPTIONS:
            raise ValueError('unsupported protected startup option: ' + flag)
        if not separator:
            index += 1
            if index >= len(arguments):
                raise ValueError('missing protected startup option value: ' + flag)
            value = arguments[index]
        index += 1
        if flag in ('--entrypoint', '--device', '--pid', '--ipc'):
            raise ValueError('protected startup refuses runtime privilege overrides: ' + flag)
        if flag == '--cap-add':
            raise ValueError('capability conflicts with Codex input protection')
        if flag == '--security-opt' and (value.endswith('=unconfined') or value in (
                'no-new-privileges=false', 'no-new-privileges: false')):
            raise ValueError('security option conflicts with protected startup')
        destination = _gate_mount_destination(flag, value)
        if destination:
            normalized = Path(os.path.normpath(destination))
            marker = Path('/run/nosh-tool-policy-ready')
            if normalized in (Path('/'), Path('/run'), Path('/var/run'), marker) or marker in normalized.parents:
                raise ValueError('protected startup reserves /run for its release gate')
            for reserved in ('/bin', '/sbin', '/lib', '/lib64', '/usr', '/proc', '/sys', '/dev',
                             '/etc/ld.so.preload', '/etc/ld.so.cache', '/etc/ld.so.conf'):
                protected = Path(reserved)
                if normalized == protected or normalized in protected.parents or protected in normalized.parents:
                    raise ValueError('a mount would replace protected startup executables or system paths')
        if flag in ('-v', '--volume'):
            parts = value.split(':')
            if len(parts) not in (2, 3):
                raise ValueError('protected startup requires explicit bind sources')
            bindings.append((parts[0], parts[1], parts[2] if len(parts) == 3 else 'rw'))
        elif flag == '--mount':
            fields = dict((part.split('=', 1) + [''])[:2] for part in value.split(','))
            if fields.get('type') != 'bind':
                raise ValueError('protected startup requires explicit bind mounts')
            bindings.append((fields.get('source', fields.get('src', '')), destination,
                             'ro' if 'readonly' in fields or 'ro' in fields else 'rw'))
        if flag in ('--env', '-e'):
            if '=' not in value:
                raise ValueError('protected startup requires explicit environment values')
            environment.append(value)
        if flag == '--label' and value.startswith(GATE_LABEL + '='):
            raise ValueError('the Codex release gate label is host-controlled')
        options.extend((flag, value))
    if index >= len(arguments):
        raise ValueError('missing protected startup image')
    image, command = arguments[index], arguments[index + 1:]
    images = json.loads(docker('image', 'inspect', image))
    if not isinstance(images, list) or len(images) != 1:
        raise ValueError('protected startup requires an inspected local image')
    config = images[0].get('Config') or {}
    if config.get('Volumes'):
        raise LaunchDiagnostic('protected startup refuses images with implicit volumes',
            found=[f'Image: {image}; implicit destinations: {list(config["Volumes"])}'],
            why='Docker-created anonymous volumes can replace paths outside the verified mount plan.',
            next_steps=[shlex.join(['docker', 'image', 'inspect', '--format', '{{json .Config.Volumes}}', image]),
                        'Remove VOLUME declarations from the selected image recipe and rebuild that image explicitly.'],
            expected='Image inspection reports no implicit volumes, then retry the protected launch.')
    _gate_environment([*(config.get('Env') or []), *environment])
    _gate_sources(bindings, environment, options)
    entrypoint = config.get('Entrypoint') or []
    application = [*entrypoint, *(command or config.get('Cmd') or [])]
    if (not isinstance(entrypoint, list) or not application
            or any(not isinstance(value, str) or '\0' in value for value in application)):
        raise ValueError('protected startup requires an explicit image command')
    create = ['create', *options, '--no-healthcheck', '--cap-drop', 'ALL',
              '--security-opt', 'no-new-privileges:true',
              '--tmpfs', '/run:rw,nosuid,nodev,noexec,size=67108864,mode=0755',
              '--label', GATE_LABEL + '=1', '--entrypoint', '/bin/sh',
              image, '-c', GATE_SCRIPT, 'nosh-resource-gate', *application]
    if inspection:
        from nosh import inspection as http_inspection
        container = http_inspection.create_bound(inspection, lambda options: docker('create', '--pull=never', *options, *create[1:]),
                                                 lambda cid: docker('rm', cid))
    else:
        container = docker(*create)
    if (not isinstance(container, str) or len(container) != 64
            or any(character not in '0123456789abcdef' for character in container)):
        raise ValueError('Docker returned an invalid created container identity')
    try:
        docker('start', container)
        inspected = json.loads(docker('inspect', container))[0]
        verify_container(inspected, workspace)
        release_container(container, docker)
    except BaseException:
        docker('rm', '--force', container)
        raise
    return container


def labels(argv):
    result = {}
    index = 2
    while index < len(argv) and argv[index].startswith('-'):
        option, separator, value = argv[index].partition('=')
        if option in VALUE_OPTIONS and not separator:
            if index + 1 >= len(argv):
                raise ValueError('incomplete Docker option')
            index += 1
            value = argv[index]
        if option == '--label' and value.startswith(PREFIX):
            key, separator, setting = value[len(PREFIX):].partition('=')
            if not separator or key in result:
                raise ValueError('invalid or duplicate Codex resource label')
            result[key] = setting
        index += 1
    return result


def manifest(argv, workspace, *, home=None, uid=None):
    values = labels(argv)
    values.pop('release-gate', None)
    if not values:
        return None
    if values.get('version') != '3' or not values.get('profile') or not values.get('target-home'):
        raise ValueError('obsolete Codex mount contract; preserve state and recreate the workload')
    modes = values.get('resources', '').split(',')
    if len(modes) != 3:
        raise ValueError('incomplete Codex resource modes')
    result = codex_profile.policy(home or values.get('host-home') or Path.home(), values['profile'], workspace,
                                   dict(zip(('skills', 'settings', 'plugins'), modes)),
                                   uid=uid, target_home=values['target-home'])
    if result['generation'] != values.get('generation'):
        raise ValueError('Codex mount identity or access changed; recreate the workload')
    return result


def launch_command(argv, workspace, inspection=None):
    result = manifest(argv, workspace)
    if not result:
        return list(argv)
    helper = Path(__file__).resolve().parents[2] / 'scripts/codex-state.py'
    execution = list(argv)
    if execution[:2] == ['docker', 'run']:
        tool_policy = helper.with_name('nosh-tool-policy.py')
        execution = [sys.executable, '-I', '-S', str(tool_policy), 'launch',
                     '--workdir', str(workspace),
                     *(['--inspection-json', json.dumps(inspection)] if inspection else []),
                     '--', *execution[1:]]
    return [sys.executable, '-I', '-S', str(helper), 'launch',
            '--home', result['home'], '--codex-home', result['codex'], '--workspace', str(workspace),
            '--target-home', result['target_home'], '--generation', result['generation'],
            *[value for key, mode in result['modes'].items() for value in ('--' + key, mode)],
            '--', *execution]


def review_launch(argv, workspace):
    """Validate mount identities; mutable profile contents need no baseline review."""
    return manifest(argv, workspace)


def verify_saved(argv, workspace, inspected):
    result = manifest(argv, workspace)
    if not result:
        return
    saved = (inspected.get('Config') or {}).get('Labels') or {}
    if any(saved.get(PREFIX + key) != value for key, value in labels(argv).items()):
        raise ValueError('Codex resource generation or home changed; preserve state and recreate the workload')


def verify_container(inspected, workspace, *, expected_profile=None, home=None, uid=None):
    saved = (inspected.get('Config') or {}).get('Labels') or {}
    values = {key[len(PREFIX):]: value for key, value in saved.items()
              if key.startswith(PREFIX) and key != GATE_LABEL}
    if not values:
        environment = dict(value.split('=', 1) for value in
                           (inspected.get('Config') or {}).get('Env', []) if '=' in value)
        codex_mounts = [entry for entry in inspected.get('Mounts', [])
                        if entry.get('Destination', '').endswith('/.codex')
                        or entry.get('Destination') == environment.get('CODEX_HOME')]
        if codex_mounts and environment.get('NOSH_CODEX_QEMU_PROJECTION'):
            # The host supervisor owns this profile's lease. The guest may only
            # replay the exact root-owned projection of its protected exports.
            from nosh.runtime_pair import _qemu_projection
            options = [value for key, setting in environment.items()
                       for value in ('--env', key + '=' + setting)]
            projection = _qemu_projection(options)
            actual = {(entry.get('Source'), entry.get('Destination'), 'rw' if entry.get('RW') else 'ro')
                      for entry in inspected.get('Mounts', []) if entry.get('Type') == 'bind'}
            if not projection or not set(projection).issubset(actual):
                raise ValueError('QEMU Codex mounts differ from the host projection')
            return None
        if expected_profile or codex_mounts:
            raise ValueError('container lacks mandatory Codex protection; preserve its state and recreate it')
        return None
    argv = ['docker', 'run']
    for key, value in values.items():
        argv.extend(('--label', PREFIX + key + '=' + value))
    result = manifest(argv, workspace, home=home, uid=uid)
    if expected_profile and result['codex'] != str(Path(expected_profile).resolve()):
        raise ValueError('container uses a different Codex profile; recreate it')
    from nosh.inspection import verified_workload_projection
    checked = verified_workload_projection(inspected)
    actual = {entry['Destination']: entry for entry in checked.get('Mounts', [])}
    binds = []
    for entry in actual.values():
        if entry.get('Type') == 'bind':
            binds.append(f"{entry['Source']}:{entry['Destination']}:" + ('rw' if entry['RW'] else 'ro'))
    codex_profile.validate_binds(result, binds)
    for resource in result['resources']:
        entry = actual.get(resource['target'], {})
        if (entry.get('Type') != 'bind' or entry.get('Source') != resource['source']
                or entry.get('RW') != (resource['mode'] == 'rw')):
            raise LaunchDiagnostic('Codex mount differs from its manifest',
                found=[f'Target: {resource["target"]}',
                       f'Required: source={resource["source"]}, mode={resource["mode"]}, type=bind',
                       f'Observed: source={entry.get("Source")}, writable={entry.get("RW")}, type={entry.get("Type")}'],
                why='The live container does not have the selected host profile mount.',
                next_steps=['Save any workload state before stopping this container.',
                            shlex.join(['docker', 'inspect', '--format', '{{json .Mounts}}', inspected['Id']]),
                            'Recreate the workload through the selected Nosh launcher using its current resource manifest.'],
                expected='Every declared source, destination and mode matches; the host Codex profile is read/write.')
        if (inspected.get('State') or {}).get('Running') and resource['mode'] == 'ro':
            pid = inspected['State'].get('Pid')
            if not isinstance(pid, int) or pid <= 0:
                raise ValueError('live Codex verification requires the local container PID')
            live = os.stat(f"/proc/{pid}/root{resource['target']}")
            source = os.stat(resource['source'])
            if (live.st_dev, live.st_ino) != (source.st_dev, source.st_ino):
                raise ValueError('live Codex resource mount is stale; recreate the workload')
    return argv
