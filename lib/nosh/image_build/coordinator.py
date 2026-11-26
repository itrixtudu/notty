"""Operator-owned image build state, backend selection, and resource scopes."""
import copy
from contextlib import ExitStack
from datetime import datetime, timezone
import fcntl
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import shutil
import signal
import stat
import subprocess
import sys
import threading
import time
from nosh.diagnostics import LaunchDiagnostic, emit
from nosh.maintenance import launch_reservation

from .artifacts import validate_archive
from .contract import BuildError, DEFAULT_POLICY, default_config, resolve_request
from .context import snapshot, detect
from .execution import (Execution, Cancelled, DeadlineExceeded, clean_environment,
                        node_binary, resource_doctor, scope_argv, verify_scope)
from .storage import private_directory, state_root, write_json, read_json, hash_file, digest_json, run_lock

ROOT = Path(__file__).resolve().parents[3]


def timestamp():
    return datetime.now(timezone.utc).isoformat()


def failure_diagnostic(error, directory, manifest):
    """Keep actionable build context through worker and status boundaries."""
    details = (error.to_dict() if isinstance(error, LaunchDiagnostic) else
               dict(summary=str(error) or ('Image build interrupted' if isinstance(error, KeyboardInterrupt)
                                           else 'Image build failed without an error message')))
    details['found'] = list(dict.fromkeys([*details.get('found', []),
                                         f'Build ID: {directory.name}; backend: {manifest.get("backend", "unknown")}',
                                         f'Cleanup: {manifest.get("cleanup", "unknown")}; artifacts: {directory}']))
    details['why'] = details.get('why') or 'The image build stopped before completing successfully. The underlying cause requires inspection of its recorded output.'
    if not details.get('next_steps'):
        details['next_steps'] = [shlex.join(['nosh', 'image', 'logs', directory.name]),
                                 shlex.join(['nosh', 'image', 'status', directory.name])]
    details['expected'] = details.get('expected') or 'Logs show the recorded build output; status reports whether cleanup completed. Resolve the reported failure before retrying the build.'
    return LaunchDiagnostic.from_dict(details)


def backend(name):
    if name == 'qemu':
        from . import qemu
        return qemu
    if name == 'rootless-buildkit':
        from . import rootless
        return rootless
    raise BuildError('unknown image build backend')


def workspace_path(value):
    root = Path(value).expanduser().resolve(strict=True)
    home = Path.home().resolve()
    state = state_root().resolve()
    if (not root.is_dir() or root == home or root == Path('/') or root in home.parents
            or root == state or root in state.parents or state in root.parents):
        raise BuildError('workspace must be a project directory separate from home and private image-build state')
    return root


def host_policy(workspace, create=False):
    from nosh.setup import host as module
    config_dir, state_dir = module.locations(module.workspace_identity(workspace))
    if not create and not config_dir.exists() and not state_dir.exists():
        return copy.deepcopy(DEFAULT_POLICY), None
    _, _, _, document = module.open_profile(workspace, create=create)
    selected = document['profile']['host']
    policy = copy.deepcopy(selected['containerBuildPolicy'])
    policy['qemuRuntimeDir'] = selected['qemuRuntimeDir']
    return policy, document['revision']


def capabilities(policy):
    resources = resource_doctor()
    backends = {}
    for name in ('rootless-buildkit', 'qemu'):
        try:
            backends[name] = backend(name).doctor(policy)
        except (ValueError, OSError, subprocess.SubprocessError) as error:
            backends[name] = dict(available=False, reasons=[str(error)])
    return dict(backends=backends, resources=resources)


def doctor(workspace):
    workspace = workspace_path(workspace)
    policy, revision = host_policy(workspace)
    return dict(**capabilities(policy), policyRevision=revision,
                minimumIsolation=policy['minIsolation'], detection=detect(workspace))


def run_directory(build_id):
    if not re.fullmatch(r'[a-f0-9]{32}', str(build_id)):
        raise BuildError('build ID must be the 32 hexadecimal characters printed by nosh image build')
    directory = state_root() / 'runs' / build_id
    if not directory.is_dir():
        raise BuildError('unknown image build ID')
    private_directory(directory)
    return directory


def audit(directory, event, payload):
    # AuditLedger serializes within one Node process. Operator and worker are
    # separate processes, so hold a private filesystem lock around each append.
    fd = os.open(directory / 'audit.lock', os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or info.st_uid != os.getuid() or info.st_mode & 0o077):
            raise BuildError('unsafe image-build audit lock')
        deadline = time.monotonic() + 15
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise BuildError('timed out waiting for image-build audit lock')
                time.sleep(0.02)
        result = subprocess.run([node_binary(), str(ROOT / 'scripts/nosh-image-audit.mjs'), str(directory),
                                 'image.build.' + event], input=json.dumps(payload), text=True,
                                stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                                env=clean_environment(), timeout=15)
        if result.returncode:
            raise BuildError('cannot append image-build audit record: ' + result.stderr.strip())
    finally:
        os.close(fd)


def _new_run(workspace, request, policy, revision, operation='build'):
    private_directory(state_root())
    runs = private_directory(state_root() / 'runs')
    build_id = secrets.token_hex(16)
    directory = private_directory(runs / build_id)
    info = workspace.stat()
    request = {**request, 'buildId': build_id, 'workdir': str(workspace), 'operation': operation,
               'monotonicDeadline': time.monotonic() + request['maxSeconds'],
               'qemuPreparedImage': policy['qemuPreparedImage'], 'qemuAccel': policy['qemuAccel'],
               'qemuRuntimeDir': policy['qemuRuntimeDir']}
    manifest = dict(schemaVersion=1, kind='NoshContainerImageBuild', buildId=build_id,
                    timestamp=timestamp(), workdir=str(workspace),
                    workspaceKey=hashlib.sha256(str(workspace).encode()).hexdigest(),
                    workspaceIdentity={'dev': str(info.st_dev), 'ino': str(info.st_ino)},
                    backend=request['backend'], requestedBackend=request.get('requestedBackend', request['backend']),
                    requestedPlatform=request['platform'], format=request['format'],
                    policyRevision=revision, policyDigest=digest_json(policy),
                    profileIdentifiers={'repository': str(workspace), 'revision': revision},
                    status='preparing', duration=0, artifacts=[], cleanup='pending', operation=operation)
    write_json(directory / 'manifest.json', manifest)
    (directory / 'build.log').touch(mode=0o600)
    audit(directory, 'requested', {'backend': request['backend'], 'policyDigest': manifest['policyDigest'],
                                   'network': request['network'], 'operation': operation})
    return directory, request, manifest


def _freeze(directory, request):
    write_json(directory / 'request.json', request)
    os.chmod(directory / 'request.json', 0o400)
    manifest = read_json(directory / 'manifest.json')
    manifest['requestDigest'] = digest_json(request)
    manifest['contextDigest'] = request.get('contextDigest')
    manifest['sourceRevision'] = request.get('sourceRevision')
    manifest['builderIdentity'] = request.get('builderIdentity')
    write_json(directory / 'manifest.json', manifest)


def _scope_run(directory, request):
    unit = f"nosh-image-{request['buildId']}"
    command = scope_argv(unit, request['limits'], [sys.executable, '-B', ROOT / 'scripts/nosh-image.py',
                                                   '_worker', request['buildId']])
    try:
        process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                   stderr=subprocess.PIPE, env=clean_environment(), start_new_session=True)
    except OSError:
        manifest = read_json(directory / 'manifest.json')
        manifest['cleanup'] = 'complete'
        write_json(directory / 'manifest.json', manifest)
        raise
    errors = bytearray()

    def drain():
        for chunk in iter(lambda: process.stderr.read(4096), b''):
            if len(errors) < 65536:
                errors.extend(chunk[:65536 - len(errors)])

    thread = threading.Thread(target=drain, daemon=True)
    thread.start()
    failure = None
    try:
        while process.poll() is None:
            if (directory / 'cancel').exists():
                raise Cancelled('image build cancelled by operator')
            if time.monotonic() >= request['monotonicDeadline']:
                raise DeadlineExceeded('image build deadline exceeded')
            time.sleep(0.05)
    except KeyboardInterrupt:
        (directory / 'cancel').touch(mode=0o600)
        failure = Cancelled('image build cancelled by operator')
    except BuildError as error:
        failure = error
    finally:
        # Scope cleanup also catches OOM-killed workers and orphan descendants.
        scope_stopped = False
        try:
            stopped = subprocess.run(['systemctl', '--user', 'stop', unit + '.scope'],
                                     env=clean_environment(), capture_output=True, timeout=10)
            if stopped.returncode == 0:
                scope_stopped = True
            else:
                current = subprocess.run(['systemctl', '--user', 'show', unit + '.scope',
                                          '--property=ActiveState', '--property=LoadState'],
                                         env=clean_environment(), capture_output=True, text=True, timeout=5)
                values = dict(line.split('=', 1) for line in current.stdout.splitlines() if '=' in line)
                scope_stopped = (current.returncode == 0 and (
                    values.get('ActiveState') in ('inactive', 'failed') or values.get('LoadState') == 'not-found'))
            if not scope_stopped:
                failure = BuildError('cannot verify the image-build resource scope stopped; recovery state retained')
        except (OSError, subprocess.SubprocessError) as error:
            failure = BuildError(f'cannot stop image-build resource scope: {error}')
        finally:
            if process.poll() is None:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            process.wait(timeout=5)
            thread.join(timeout=3)
            process.stderr.close()
            cleanup_failed = not scope_stopped
            if scope_stopped:
                module = backend(request['backend'])
                if hasattr(module, 'cleanup'):
                    try:
                        module.cleanup(directory)
                    except Exception as error:
                        cleanup_failed = True
                        failure = BuildError(f'backend cleanup failed: {error}')
            manifest = read_json(directory / 'manifest.json')
            if cleanup_failed:
                manifest.update(status='cleanup-failed', cleanup='failed')
            else:
                manifest['cleanup'] = 'complete'
            write_json(directory / 'manifest.json', manifest)
    if failure:
        raise failure
    if process.returncode:
        manifest = read_json(directory / 'manifest.json')
        error_type = {'cancelled': Cancelled, 'timeout': DeadlineExceeded}.get(manifest['status'], BuildError)
        if manifest.get('diagnostic'):
            raise error_type(**manifest['diagnostic'])
        raise error_type(manifest.get('error') or errors.decode(errors='replace').strip()
                         or f'image-build worker exited with status {process.returncode}')


def worker(build_id):
    directory = run_directory(build_id)
    request = read_json(directory / 'request.json')
    manifest = read_json(directory / 'manifest.json')
    if request['buildId'] != build_id or digest_json(request) != manifest['requestDigest']:
        raise BuildError('image-build request identity changed')
    verify_scope(request['limits'])
    execution = Execution(directory, request, request['monotonicDeadline'])
    started = time.monotonic()
    success = False
    try:
        manifest['status'] = 'running'
        write_json(directory / 'manifest.json', manifest)
        audit(directory, 'started', {'requestDigest': manifest['requestDigest']})
        if request['operation'] == 'prepare':
            manifest['prepared'] = backend('qemu').prepare(request, execution)
        else:
            # Dockerignore patterns and directory contents are untrusted too.
            # Capture under the same CPU, memory, and deadline ceilings.
            captured = snapshot(Path(request['workdir']), request, directory / 'context', execution.check_cancelled)
            request['contextDigest'] = captured['sha256']
            request['contextBytes'] = captured['bytes']
            _freeze(directory, request)
            manifest = read_json(directory / 'manifest.json')
            audit(directory, 'context-captured', {'contextDigest': captured['sha256'], 'bytes': captured['bytes'],
                                                 'requestDigest': manifest['requestDigest']})
            output = Path(backend(request['backend']).run(request, directory / 'context', directory, execution))
            if output.resolve() != output.absolute() or directory not in output.parents:
                raise BuildError('backend returned an unapproved output path')
            metadata = validate_archive(output, request['format'], request['limits']['artifactBytes'], execution.check_cancelled)
            if metadata['platforms'] != [request['platform']]:
                raise BuildError('exported image platform differs from requested native platform')
            accepted = directory / ('image.oci.tar' if request['format'] == 'oci' else 'image.docker.tar')
            os.replace(output, accepted)
            os.chmod(accepted, 0o400)
            metadata['name'] = accepted.name
            manifest['artifacts'] = [metadata]
        success = True
    except (Exception, KeyboardInterrupt) as error:
        manifest['status'] = ('cancelled' if isinstance(error, (Cancelled, KeyboardInterrupt)) else
                              'timeout' if isinstance(error, DeadlineExceeded) else 'failed')
        manifest['error'] = str(error)
        if isinstance(error, LaunchDiagnostic):
            manifest['diagnostic'] = error.to_dict()
    finally:
        try:
            execution.close()
            manifest['cleanup'] = 'complete'
        except Exception as error:
            success = False
            manifest.pop('diagnostic', None)
            if isinstance(error, LaunchDiagnostic):
                manifest['diagnostic'] = error.to_dict()
            if execution.cleanup_complete:
                manifest.update(status=('cancelled' if isinstance(error, Cancelled) else
                                        'timeout' if isinstance(error, DeadlineExceeded) else 'failed'),
                                cleanup='complete', error=str(error))
            else:
                manifest.update(status='cleanup-failed', cleanup='failed', error=str(error))
        if success:
            manifest['status'] = 'succeeded'
        elif manifest.get('error'):
            failure = (LaunchDiagnostic.from_dict(manifest['diagnostic']) if manifest.get('diagnostic')
                       else ValueError(manifest['error']))
            diagnostic = failure_diagnostic(failure, directory, manifest)
            manifest['diagnostic'] = diagnostic.to_dict()
            manifest['error'] = manifest['diagnostic']['summary']
        manifest['duration'] = round(time.monotonic() - started, 3)
        write_json(directory / 'manifest.json', manifest)
    return 0 if success else 1


def _record_failure(directory, error, started):
    manifest = read_json(directory / 'manifest.json')
    manifest['status'] = ('cleanup-failed' if manifest.get('cleanup') == 'failed' else
                          'cancelled' if isinstance(error, (Cancelled, KeyboardInterrupt)) else
                          'timeout' if isinstance(error, DeadlineExceeded) else
                          'failed')
    manifest['error'] = str(error)
    diagnostic = failure_diagnostic(error, directory, manifest)
    manifest['diagnostic'] = diagnostic.to_dict()
    manifest['error'] = manifest['diagnostic']['summary']
    manifest['duration'] = round(time.monotonic() - started, 3)
    write_json(directory / 'manifest.json', manifest)
    return manifest


def export_artifacts(directory, workspace):
    """Copy only fixed artifacts through pinned destination directory FDs."""
    root_fd = os.open(workspace, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    artifacts_fd = target_fd = None
    names = []
    try:
        try:
            os.mkdir('artifacts', mode=0o755, dir_fd=root_fd)
        except FileExistsError:
            pass
        artifacts_fd = os.open('artifacts', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=root_fd)
        name = 'build-' + directory.name
        os.mkdir(name, mode=0o700, dir_fd=artifacts_fd)
        target_fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=artifacts_fd)
        for source in [directory / 'image.oci.tar', directory / 'image.docker.tar',
                       directory / 'build.log', directory / 'manifest.json', directory / 'SHA256SUMS']:
            if not source.exists():
                continue
            destination = os.open(source.name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                                  0o600, dir_fd=target_fd)
            names.append(source.name)
            with os.fdopen(destination, 'wb') as output, source.open('rb') as input_file:
                shutil.copyfileobj(input_file, output, 1024 * 1024)
        return str(workspace / 'artifacts' / name)
    except OSError:
        if target_fd is not None:
            for name in names:
                os.unlink(name, dir_fd=target_fd)
        raise
    finally:
        for fd in (target_fd, artifacts_fd, root_fd):
            if fd is not None:
                os.close(fd)


def build(workspace, prepare=False, config_override=None):
    workspace = workspace_path(workspace)
    with ExitStack() as lifecycle:
        lifecycle.enter_context(launch_reservation(workspace))
        return _build(workspace, prepare, config_override, lifecycle)


def _build(workspace, prepare, config_override, lifecycle):
    workspace = workspace_path(workspace)
    policy, revision = host_policy(workspace, create=True)
    # The same private policy revision governs diagnostics and execution.
    checks = capabilities(policy)
    if not checks['resources']['available']:
        raise BuildError('Image-build host prerequisites are unavailable',
                         found=checks['resources']['reasons'],
                         why='The selected build must run inside the host resource limits before any build commands execute.',
                         next_steps=[shlex.join(['nosh', 'image', 'doctor', '--workdir', str(workspace)]),
                                     'Provide the listed prerequisites, then retry the image build.'],
                         expected='Doctor will report resource containment as available when the prerequisites are satisfied.')
    if prepare:
        config = {**default_config(), 'enabled': True, 'backend': 'qemu', 'network': 'unrestricted',
                  'maxSeconds': policy['maxSeconds'], 'limits': policy['limits'], 'platform': 'linux/amd64'}
        if 'qemu' not in policy['allowedBackends']:
            raise BuildError('QEMU preparation requires qemu authorized in nosh setup → Project → Settings')
        # This explicit operator action authorizes pinned provisioning downloads,
        # not networking for any project Dockerfile or build context.
        request = config
    else:
        import nosh.setup.model as setup
        if config_override is None:
            document = setup.load_document(workspace, create=False)
            config = document['workloads']['build'].get('containerImage') if document else None
        else:
            config = copy.deepcopy(config_override)
        request = resolve_request(config, policy, checks['backends'])
    started = time.monotonic()
    from nosh.setup import host
    identity = host.workspace_identity(workspace)
    config_dir, host_state = host.locations(identity)
    with host.profile_lock(config_dir):
        if (host.read_json(host_state / 'binding.json').get('workspace') != identity
                or (host_state / 'reset-pending.json').exists()
                or host.load_profile(config_dir)['revision'] != revision):
            raise BuildError('workspace settings changed before build registration; retry')
        directory, request, manifest = _new_run(workspace, request, policy, revision, 'prepare' if prepare else 'build')
        lifecycle.enter_context(run_lock(directory))
    request['builderIdentity'] = {key: checks['backends'][request['backend']][key]
                                 for key in ('tools', 'preparedSha256')
                                 if key in checks['backends'][request['backend']]}
    print(f"Build ID: {request['buildId']}\nBackend: {request['backend']}\nPrivate artifacts: {directory}", flush=True)
    try:
        if not prepare:
            try:
                revision_result = subprocess.run(['git', '-C', str(workspace), 'rev-parse', 'HEAD'],
                                                 capture_output=True, text=True, timeout=5, env=clean_environment())
                request['sourceRevision'] = revision_result.stdout.strip() if revision_result.returncode == 0 else None
            except (OSError, subprocess.SubprocessError):
                request['sourceRevision'] = None
        _freeze(directory, request)
        _scope_run(directory, request)
        manifest = read_json(directory / 'manifest.json')
        manifest['duration'] = round(time.monotonic() - started, 3)
        manifest['sourceRevision'] = request.get('sourceRevision')
        write_json(directory / 'manifest.json', manifest)
        audit(directory, 'finished', {'status': manifest['status'], 'artifacts': manifest['artifacts'],
                                      'duration': manifest['duration'], 'cleanup': manifest['cleanup']})
    except (Exception, KeyboardInterrupt) as error:
        manifest = _record_failure(directory, error, started)
        if not (directory / 'request.json').exists():
            # The resource scope and its worker have not started.
            manifest['cleanup'] = 'complete'
            manifest['diagnostic'] = failure_diagnostic(error, directory, manifest).to_dict()
            write_json(directory / 'manifest.json', manifest)
        audit(directory, 'failed', {'status': manifest['status'], 'error': str(error)})
    finally:
        if (directory / 'context').exists():
            shutil.rmtree(directory / 'context')
    names = [item.name for item in directory.iterdir()
             if item.name in ('image.oci.tar', 'image.docker.tar', 'build.log', 'manifest.json')]
    sums = ''.join(f'{hash_file(directory / name)}  {name}\n' for name in sorted(names))
    (directory / 'SHA256SUMS').write_text(sums)
    os.chmod(directory / 'SHA256SUMS', 0o600)
    try:
        exported = export_artifacts(directory, workspace)
        print(f'Artifacts: {exported}')
    except OSError as error:
        print(f'Workspace export failed; private artifacts retained at {directory}: {error}', file=sys.stderr)
    print(f"Status: {manifest['status']}")
    if manifest.get('error'):
        failure = (LaunchDiagnostic.from_dict(manifest['diagnostic']) if manifest.get('diagnostic')
                   else failure_diagnostic(ValueError(manifest['error']), directory, manifest))
        emit(failure, operation='image build')
    return 0 if manifest['status'] == 'succeeded' else 1
