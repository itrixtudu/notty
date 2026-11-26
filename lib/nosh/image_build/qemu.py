"""Disposable image builds using the existing QEMU transport, without host shares."""

from contextlib import contextmanager
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shlex
import socket
import stat
import subprocess
import tarfile
import time
from types import SimpleNamespace
import urllib.request

from nosh import qemu_paths, qemu_cache
from .contract import BuildError


ROOT = Path(__file__).resolve().parents[3]
_SPEC = importlib.util.spec_from_file_location('nosh_image_qemu_transport', ROOT / 'scripts/qemu/harness.py')
vm = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(vm)
GIB = 1024 ** 3
MIB = 1024 ** 2
PREPARED_DISK_BYTES = 8 * GIB
HEADROOM_BYTES = 512 * MIB
GUEST_ROOT = '/home/noshqemu/image-build'
BUILDER_NAME = 'nosh-image-builder'
PREPARE_STATE = 'qemu-prepare-state.json'
BUILD_STATE = 'qemu-build-state.json'
PUBLISH_STATE = 'qemu-publish-state.json'
SEAL_FREE_SPACE = '''import errno, os
path = '/var/lib/nosh-image-free-space'
fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_DSYNC, 0o600)
try:
    block = bytes(1024 * 1024)
    try:
        while True:
            os.write(fd, block)
    except OSError as error:
        if error.errno != errno.ENOSPC:
            raise
finally:
    os.close(fd)
    os.unlink(path)
    os.sync()
'''


def _settings(policy):
    state = Path(os.environ.get('XDG_STATE_HOME', str(Path.home() / '.local/state')))
    descriptor = Path(policy.get('qemuPreparedImage') or state / 'nosh/image-build/qemu/prepared.json')
    if not descriptor.is_absolute():
        raise ValueError('qemuPreparedImage must be an absolute prepared-descriptor path')
    accel = policy.get('qemuAccel', 'kvm')
    if accel not in ('kvm', 'tcg'):
        raise ValueError('qemuAccel must be kvm or tcg; acceleration never falls back silently')
    return descriptor, accel


def _pins():
    manifest = vm.validate_manifest(json.loads(vm.MANIFEST.read_text()))
    versions = json.loads((ROOT / 'config/nosh-build/versions.json').read_text())
    image = versions['buildkit']['image']
    if not re.fullmatch(r'[a-zA-Z0-9._/:+-]+@sha256:[a-f0-9]{64}', image):
        raise ValueError('the guest builder requires an immutable BuildKit image digest')
    digest = hashlib.sha256(json.dumps(manifest, sort_keys=True).encode()).hexdigest()
    return manifest, image, digest


def _private_file(path):
    path = Path(path)
    for ancestor in path.parents:
        if ancestor.is_symlink():
            raise ValueError(f'prepared image path has a symlink ancestor: {ancestor}')
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
            or info.st_nlink != 1 or info.st_mode & 0o022):
        raise ValueError(f'prepared image file must be caller-owned and not writable by others: {path}')
    return info


def _hash_file(path, execution=None):
    digest = hashlib.sha256()
    with Path(path).open('rb') as source:
        for chunk in iter(lambda: source.read(MIB), b''):
            if execution:
                execution.check_cancelled()
                execution.remaining()
            digest.update(chunk)
    return digest.hexdigest()


def _prepared(policy, verify_hash=False, execution=None):
    descriptor, _ = _settings(policy)
    try:
        size = _private_file(descriptor).st_size
    except FileNotFoundError as error:
        raise BuildError('QEMU guest is not prepared', found=[f'Missing prepared descriptor: {descriptor}'],
                         why='The QEMU builder requires a validated prepared guest before it can execute a project build.',
                         next_steps=['Provide the prepared guest configured in Project → Settings, or explicitly run nosh image prepare qemu in this workspace to provision it.',
                                     'Run nosh image doctor again after preparation.'],
                         expected='Doctor will validate the prepared guest. Preparation is a separate provisioning operation and may acquire dependencies.') from error
    if size > 16384:
        raise ValueError('prepared QEMU descriptor exceeds its size limit')
    value = json.loads(descriptor.read_text())
    _, image, manifest_digest = _pins()
    if (value.get('version') != 1 or value.get('buildkitImage') != image
            or value.get('sourceManifestSha256') != manifest_digest
            or not re.fullmatch(r'[a-f0-9]{64}', str(value.get('sha256', '')))
            or value.get('image') != value['sha256'] + '.qcow2'
            or type(value.get('bytes')) is not int or value['bytes'] < 1
            or type(value.get('virtualBytes')) is not int
            or value['virtualBytes'] != PREPARED_DISK_BYTES):
        raise ValueError('prepared QEMU image is stale or invalid; run nosh image prepare qemu')
    disk = descriptor.parent / value['image']
    actual_size = _private_file(disk).st_size
    if actual_size != value['bytes']:
        raise BuildError('prepared QEMU image size changed',
                         found=[f'Image: {disk}', f'Expected bytes: {value["bytes"]}; observed bytes: {actual_size}'],
                         why='This disk no longer matches the prepared descriptor and cannot be used as the approved guest.',
                         next_steps=['Provide a matching prepared guest or explicitly prepare a new one with nosh image prepare qemu; then rerun nosh image doctor.'],
                         expected='The prepared disk size and checksum must match its descriptor before a build can start.')
    if verify_hash:
        actual_hash = _hash_file(disk, execution)
        if actual_hash != value['sha256']:
            raise BuildError('prepared QEMU image checksum changed',
                             found=[f'Image: {disk}', f'Expected SHA-256: {value["sha256"]}', f'Observed SHA-256: {actual_hash}'],
                             why='The disk contents no longer match the approved prepared guest.',
                             next_steps=['Provide a matching prepared guest or explicitly prepare a new one with nosh image prepare qemu; then retry the build.'],
                             expected='The build will recheck the prepared guest before starting QEMU.')
    return disk, value


def _limits(request):
    limits = request.get('limits', {})
    values = {name: limits.get(name) for name in
              ('cpus', 'memoryBytes', 'pids', 'scratchBytes', 'contextBytes', 'artifactBytes', 'logBytes')}
    if any(type(value) is not int or value < 1 for value in values.values()):
        raise ValueError('QEMU requires positive integer resource limits')
    if values['memoryBytes'] < GIB:
        raise ValueError('QEMU image builds need at least 1 GiB memory including 512 MiB host overhead')
    if values['scratchBytes'] < PREPARED_DISK_BYTES:
        raise ValueError('QEMU image builds need at least 8 GiB scratch disk capacity')
    if values['pids'] < 64:
        raise ValueError('QEMU image builds need a process limit of at least 64')
    return values


def _host_checks(accel):
    result = vm.doctor(SimpleNamespace(accel=accel))
    result['hint'] = result.get('hint', '').replace(
        'use --accel tcg explicitly', 'set host.containerBuildPolicy.qemuAccel to tcg in nosh setup → Project → Settings')
    return result


def doctor(policy):
    reasons = []
    host_reasons = []
    checks = None
    try:
        _, accel = _settings(policy)
        checks = _host_checks(accel)
        if checks['status'] != 'ready':
            host_reasons.append(checks['hint'])
        _limits(policy)
        if policy.get('qemuRuntimeDir'):
            qemu_paths.runtime_parent(policy['qemuRuntimeDir'], None)
        if policy.get('platform') not in (None, '', 'linux/amd64'):
            reasons.append('QEMU image builds currently support only linux/amd64')
        disk, prepared = _prepared(policy)
    except (OSError, ValueError, KeyError, TypeError, vm.HarnessError) as error:
        reasons.append(str(error))
        disk, prepared = None, None
    return {'available': not reasons and not host_reasons, 'reasons': host_reasons + reasons, 'backend': 'qemu',
            'hostChecks': checks,
            'configuration': reasons,
            'isolation': 'guest-kernel', 'platforms': ['linux/amd64'],
            'preparedImage': str(disk) if disk else None,
            'preparedSha256': prepared['sha256'] if prepared else None}


class BuildGuest(vm.Guest):
    """Pinned SSH and QMP from Guest; the build supervisor owns every process."""

    def __init__(self, request, manifest, run_dir, runtime, execution, preparing=False):
        limits = _limits(request)
        _, accel = _settings(request)
        args = SimpleNamespace(accel=accel, cpus=limits['cpus'],
                               memory_mib=(limits['memoryBytes'] - HEADROOM_BYTES) // MIB,
                               disk_gib=limits['scratchBytes'] // GIB,
                               timeout=request['maxSeconds'], boot_timeout=request['maxSeconds'])
        super().__init__(args, manifest, run_dir, runtime)
        self.request, self.execution, self.preparing = request, execution, preparing
        self.limits = limits

    def cloud_config(self, public_key, private_key, host_key):
        if self.preparing:
            return super().cloud_config(public_key, private_key, host_key)
        # The prepared disk has packages and the pinned builder already. Builds
        # never run the package bootstrap, even when outbound access is allowed.
        data = {
            'users': [{'name': 'noshqemu', 'shell': '/bin/bash', 'lock_passwd': True,
                       'sudo': 'ALL=(ALL) NOPASSWD:ALL', 'groups': ['docker'],
                       'ssh_authorized_keys': [public_key]}],
            'ssh_pwauth': False, 'disable_root': True,
            'ssh_keys': {'ed25519_private': private_key, 'ed25519_public': host_key},
            'ssh': {'emit_keys_to_console': False},
            'ssh_publish_hostkeys': {'enabled': False},
            'package_update': False, 'package_upgrade': False,
            'runcmd': [['systemctl', 'start', 'docker'],
                       ['touch', '/var/lib/nosh-image-build-ready']],
        }
        return '#cloud-config\n' + json.dumps(data) + '\n'

    def initialize(self, image):
        size = PREPARED_DISK_BYTES if self.preparing else self.limits['scratchBytes']
        self.execution.run(['qemu-img', 'create', '-f', 'qcow2', '-F', 'qcow2',
                            '-b', str(image), str(self.paths['disk']), str(size)])
        for key in ('identity', 'guest-host'):
            self.execution.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '',
                                '-f', str(self.runtime / key)])
        config = self.cloud_config((self.runtime / 'identity.pub').read_text().strip(),
                                   (self.runtime / 'guest-host').read_text(),
                                   (self.runtime / 'guest-host.pub').read_text().strip())
        (self.runtime / 'user-data').write_text(config)
        (self.runtime / 'meta-data').write_text(json.dumps({
            'instance-id': 'nosh-image-' + self.runtime.name, 'local-hostname': 'nosh-image-build'}))
        (self.runtime / 'network-config').write_text(json.dumps({'version': 2, 'ethernets': {
            'eth0': {'match': {'macaddress': vm.GUEST_MAC}, 'set-name': 'eth0',
                     'dhcp4': True, 'dhcp6': False, 'accept-ra': True}}}))
        self.execution.run(['cloud-localds', '--network-config', str(self.runtime / 'network-config'),
                            str(self.paths['seed']), str(self.runtime / 'user-data'),
                            str(self.runtime / 'meta-data')])

    def qemu_command(self):
        command = super().qemu_command()
        if not self.preparing and self.request['network'] == 'none':
            index = command.index('-netdev') + 1
            command[index] += ',restrict=on'
        # Serial output is untrusted and the inherited harness file sink has no
        # quota. Send it to the same bounded supervisor log stream as QEMU.
        command[command.index('-serial') + 1] = 'stdio'
        return command

    def ssh_command(self, argv):
        return ['ssh', *self.ssh_options(), '-p', str(self.port),
                'noshqemu@127.0.0.1', shlex.join([str(item) for item in argv])]

    def ssh(self, argv, input_path=None, output_path=None):
        return self.execution.run(self.ssh_command(argv), input_path=input_path, output_path=output_path)

    def boot(self):
        with socket.socket() as reservation:
            reservation.bind(('127.0.0.1', 0))
            self.port = reservation.getsockname()[1]
        key = (self.runtime / 'guest-host.pub').read_text().split()
        (self.runtime / 'known_hosts').write_text(f'[127.0.0.1]:{self.port} {" ".join(key[:2])}\n')
        self.paths['qmp'].unlink(missing_ok=True)
        # Execution.start must drain this pipe and enforce the shared log limit.
        self.proc = self.execution.start(self.qemu_command(), stdin=subprocess.DEVNULL,
                                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        marker = '/var/lib/nosh-qemu-ready' if self.preparing else '/var/lib/nosh-image-build-ready'
        while True:
            self.execution.check_cancelled()
            self.execution.remaining()
            if self.proc.poll() is not None:
                raise BuildError('QEMU exited before guest readiness',
                                 found=[f'Process exit status: {self.proc.returncode}',
                                        f'Required guest readiness marker: {marker}'],
                                 why='The guest must signal readiness before build commands can run.',
                                 next_steps=[shlex.join(['nosh', 'image', 'logs', self.execution.run_dir.name])],
                                 expected='The build log shows QEMU startup output; correct its reported failure before retrying.', stage='guest boot')
            try:
                self.ssh(['test', '-f', marker])
            except (ValueError, RuntimeError, OSError, subprocess.SubprocessError):
                self.execution.check_cancelled()
                time.sleep(min(0.25, self.execution.remaining()))
                continue
            actual = 'kvm' if self.qmp('query-kvm').get('enabled') else 'tcg'
            if actual != self.args.accel:
                raise RuntimeError('QEMU accelerator differs from the selected accelerator')
            return

    def close(self):
        if self.proc is not None:
            self.execution.stop(self.proc)
            self.proc = None


def _capture(guest, argv, name):
    destination = guest.runtime / name
    guest.ssh(argv, output_path=destination)
    if destination.stat().st_size > 16384:
        raise ValueError('guest metadata exceeded its size limit')
    return destination.read_text()


def _context_tar(context, output, limit):
    """The coordinator has filtered the snapshot; transfer no extra directories."""
    total = 0
    with tarfile.open(output, 'w', format=tarfile.PAX_FORMAT) as archive:
        for entry in sorted(context.rglob('*')):
            relative = entry.relative_to(context).as_posix()
            info = entry.lstat()
            if stat.S_ISDIR(info.st_mode):
                continue
            if stat.S_ISLNK(info.st_mode):
                target = Path(os.readlink(entry))
                if target.is_absolute() or not (entry.parent / target).resolve().is_relative_to(context.resolve()):
                    raise ValueError('QEMU context symlink escapes the approved snapshot')
            elif not stat.S_ISREG(info.st_mode):
                raise ValueError('QEMU context snapshot contains an unsupported special file')
            total += info.st_size
            if total > limit:
                raise ValueError('QEMU context exceeds its byte limit')
            archive.add(entry, arcname=relative, recursive=False)
    if output.stat().st_size > limit + 16 * MIB:
        raise ValueError('QEMU context archive metadata exceeds its byte limit')


def _build_command(request, output):
    exporter = 'type=' + request['format'] + ',dest=/output/' + output
    if request['format'] == 'docker':
        exporter += ',compression=uncompressed,force-compression=true'
    if request.get('tag'):
        exporter += ',name=' + request['tag']
    command = ['docker', 'exec', BUILDER_NAME, 'buildctl', 'build', '--progress', 'plain',
               '--frontend', 'dockerfile.v0', '--local', 'context=/context',
               '--local', 'dockerfile=/context', '--opt', 'filename=' + request['dockerfile'],
               '--opt', 'platform=linux/amd64', '--output', exporter]
    if request.get('target'):
        command += ['--opt', 'target=' + request['target']]
    if request['network'] == 'none':
        command += ['--opt', 'force-network-mode=none']
    return command


def run(request, context, run_dir, execution):
    if request.get('platform') not in (None, '', 'linux/amd64'):
        raise ValueError('QEMU supports only linux/amd64; no implicit emulation is installed')
    if request.get('network') not in ('none', 'unrestricted'):
        raise ValueError('QEMU cannot enforce the requested network policy')
    limits = _limits(request)
    disk, metadata = _prepared(request, verify_hash=True, execution=execution)
    manifest, builder_image, _ = _pins()
    name = 'image.' + request['format'] + '.tar'
    destination = Path(run_dir) / ('backend-' + name)
    parent = qemu_paths.runtime_parent(request.get('qemuRuntimeDir'), run_dir)
    vm.require_storage([(parent, limits['scratchBytes'] + limits['contextBytes'] + 64 * MIB),
                        (Path(run_dir), limits['artifactBytes'])])
    with qemu_cache.lease(disk.parent), _runtime(parent, Path(run_dir), '.qemu-', BUILD_STATE) as runtime:
        guest = BuildGuest(request, manifest, Path(run_dir), runtime, execution)
        try:
            guest.initialize(disk)
            guest.boot()
            guest.ssh(['mkdir', '-p', GUEST_ROOT + '/context', GUEST_ROOT + '/output'])
            context_tar = runtime / 'context.tar'
            _context_tar(Path(context), context_tar, limits['contextBytes'])
            guest.ssh(['tar', '--extract', '--file=-', '--no-same-owner', '--no-same-permissions',
                       '--directory=' + GUEST_ROOT + '/context'], input_path=context_tar)
            context_tar.unlink()
            # This daemon and all its privileges exist only inside the disposable
            # guest. The host has no Docker connection or filesystem shares.
            guest.ssh(['docker', 'run', '--detach', '--rm', '--pull=never', '--privileged',
                       '--name', BUILDER_NAME, '--pids-limit', str(limits['pids']),
                       '--memory', str(limits['memoryBytes'] - HEADROOM_BYTES),
                       '--memory-swap', str(limits['memoryBytes'] - HEADROOM_BYTES),
                       '--cpus', str(limits['cpus']),
                       '--network', 'none' if request['network'] == 'none' else 'bridge',
                       '--mount', 'type=bind,src=' + GUEST_ROOT + '/context,dst=/context,readonly',
                       '--mount', 'type=bind,src=' + GUEST_ROOT + '/output,dst=/output',
                       builder_image, '--oci-worker-snapshotter=native'])
            # Readiness and all retry attempts share the original build deadline.
            while True:
                try:
                    guest.ssh(['docker', 'exec', BUILDER_NAME, 'buildctl', 'debug', 'workers'])
                    break
                except (ValueError, RuntimeError, OSError, subprocess.SubprocessError):
                    execution.check_cancelled()
                    time.sleep(min(0.25, execution.remaining()))
            guest.ssh(_build_command(request, name))
            guest.ssh(['docker', 'stop', '--time', '5', BUILDER_NAME])
            remote = GUEST_ROOT + '/output/' + name
            # Only regular files with the expected fixed name can leave the VM.
            code = ('import hashlib,json,os,stat,sys; p=sys.argv[1]; '
                    'fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW); s=os.fstat(fd); '
                    'assert stat.S_ISREG(s.st_mode) and s.st_nlink==1; '
                    'assert 0<s.st_size<=int(sys.argv[2]); h=hashlib.sha256(); '
                    'f=os.fdopen(fd,"rb"); '
                    '[h.update(b) for b in iter(lambda:f.read(1048576),b"")]; '
                    'print(json.dumps({"bytes":s.st_size,"sha256":h.hexdigest()}))')
            identity = json.loads(_capture(guest, ['python3', '-c', code, remote,
                                                  str(limits['artifactBytes'])], 'artifact.json'))
            if (type(identity.get('bytes')) is not int or not 0 < identity['bytes'] <= limits['artifactBytes']
                    or not re.fullmatch('[a-f0-9]{64}', str(identity.get('sha256', '')))):
                raise ValueError('guest returned invalid artifact metadata')
            guest.ssh(['cat', '--', remote], output_path=destination)
            if (destination.stat().st_size != identity['bytes']
                    or _hash_file(destination, execution) != identity['sha256']):
                destination.unlink(missing_ok=True)
                raise ValueError('QEMU artifact transfer checksum mismatch')
            return destination
        finally:
            guest.close()


def cleanup(run_dir):
    """After the resource scope exits, remove only this backend's private state."""
    external_bytes = 0
    for filename, prefix in ((PREPARE_STATE, '.prepare-'), (BUILD_STATE, '.qemu-'),
                             (PUBLISH_STATE, '.publish-')):
        state = Path(run_dir) / filename
        if not state.exists() and not state.is_symlink():
            continue
        if _private_file(state).st_size > 8192:
            raise ValueError('unsafe QEMU runtime recovery state')
        record = json.loads(state.read_text())
        removed = qemu_paths.cleanup_runtime(record, (prefix,))
        if not Path(record['runtime']).is_relative_to(Path(run_dir)):
            external_bytes += removed
        state.unlink()
    return external_bytes


@contextmanager
def _runtime(directory, run_dir, prefix, state_name, *, sockets=True):
    runtime, record = qemu_paths.new_runtime(directory, prefix, sockets=sockets)
    state = Path(run_dir) / state_name
    created = False
    try:
        fd = os.open(state, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        created = True
        with os.fdopen(fd, 'w') as output:
            json.dump(record, output)
            output.flush()
            os.fsync(output.fileno())
        yield runtime
    finally:
        qemu_paths.cleanup_runtime(record, (prefix,))
        if created:
            state.unlink(missing_ok=True)


def _prepare_runtime(directory, execution):
    return _runtime(directory, Path(execution.log_path).parent, '.prepare-', PREPARE_STATE)


def _publish_file(source, destination, mode, execution):
    """Stage beside the destination so publication also works across filesystems."""
    with _runtime(destination.parent, Path(execution.log_path).parent,
                  '.publish-', PUBLISH_STATE, sockets=False) as staging:
        temporary = staging / destination.name
        with temporary.open('xb') as output, source.open('rb') as input_file:
            for chunk in iter(lambda: input_file.read(MIB), b''):
                execution.check_cancelled()
                execution.remaining()
                output.write(chunk)
            output.flush()
            os.fchmod(output.fileno(), mode)
            os.fsync(output.fileno())
        temporary.replace(destination)
        parent_fd = os.open(destination.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(parent_fd)
        finally:
            os.close(parent_fd)


def _download_base(manifest, destination, execution):
    digest = hashlib.sha256()
    total = 0
    with urllib.request.urlopen(manifest['image']['url'], timeout=min(30, execution.remaining())) as response:
        if not response.geturl().startswith('https://'):
            raise ValueError('QEMU image download redirected away from HTTPS')
        with destination.open('xb') as target:
            while True:
                execution.check_cancelled()
                execution.remaining()
                block = response.read(MIB)
                if not block:
                    break
                total += len(block)
                if total > PREPARED_DISK_BYTES:
                    raise ValueError('QEMU base download exceeds the preparation disk limit')
                digest.update(block)
                target.write(block)
    if digest.hexdigest() != manifest['image']['sha256']:
        raise ValueError('QEMU base download checksum mismatch')


def prepare(policy, execution):
    """Explicit networked operator action; publishes a self-contained clean base."""
    descriptor, accel = _settings(policy)
    checked = _host_checks(accel)
    if checked['status'] != 'ready':
        raise ValueError(checked['hint'])
    _limits(policy)
    manifest, builder_image, manifest_digest = _pins()
    directory = vm.secure_directory(descriptor.parent)
    parent = qemu_paths.runtime_parent(policy.get('qemuRuntimeDir'), directory)
    vm.require_storage([(parent, PREPARED_DISK_BYTES * 3),
                        (directory, PREPARED_DISK_BYTES + 64 * MIB)])
    # No overwrite of a descriptor symlink, even when preparing for the first time.
    if descriptor.exists() or descriptor.is_symlink():
        _private_file(descriptor)
    with qemu_cache.lease(directory, exclusive=True), _prepare_runtime(parent, execution) as runtime:
        base = runtime / 'base.qcow2'
        _download_base(manifest, base, execution)
        info_path = runtime / 'base-info.json'
        execution.run(['qemu-img', 'info', '--output=json', str(base)], output_path=info_path)
        info = json.loads(info_path.read_text())
        if (info.get('format') != 'qcow2' or info.get('backing-filename')
                or info.get('virtual-size', PREPARED_DISK_BYTES + 1) > PREPARED_DISK_BYTES):
            raise ValueError('pinned Ubuntu image is not a standalone qcow2 fitting the preparation disk')
        guest = BuildGuest(policy, manifest, directory, runtime, execution, preparing=True)
        try:
            guest.initialize(base)
            guest.boot()
            guest.ssh(['docker', 'pull', builder_image])
            guest.ssh(['docker', 'run', '--rm', '--pull=never', '--entrypoint=buildctl', builder_image, '--version'])
            # Remove provisioning keys and cloud-init data before sealing the disk.
            # The current SSH session survives removal until the command returns.
            cleanup = ('set -eu; sudo systemctl stop docker docker.socket containerd; '
                       'sudo rm -f /var/lib/nosh-qemu-ready /var/lib/nosh-image-build-ready; '
                       'sudo cloud-init clean --logs --machine-id --seed; '
                       'sudo rm -rf /var/lib/cloud/*; '
                       'sudo rm -f /home/noshqemu/.ssh/authorized_keys /etc/ssh/ssh_host_*; '
                       'sudo rm -f /usr/local/sbin/nosh-qemu-bootstrap; '
                       'sudo python3 -c ' + shlex.quote(SEAL_FREE_SPACE) + '; sync')
            guest.ssh(['bash', '-c', cleanup])
            guest.qmp('system_powerdown')
            while guest.proc.poll() is None:
                execution.check_cancelled()
                time.sleep(min(0.25, execution.remaining()))
            if guest.proc.returncode != 0:
                raise RuntimeError('QEMU failed while sealing the prepared disk')
        finally:
            guest.close()
        sealed = runtime / 'sealed.qcow2'
        execution.run(['qemu-img', 'convert', '-f', 'qcow2', '-O', 'qcow2',
                       str(guest.paths['disk']), str(sealed)])
        digest = _hash_file(sealed, execution)
        final = directory / (digest + '.qcow2')
        sealed.chmod(0o400)
        if final.exists() or final.is_symlink():
            _private_file(final)
            if _hash_file(final, execution) != digest:
                raise ValueError('prepared disk identity collision')
        else:
            _publish_file(sealed, final, 0o400, execution)
        result = {'version': 1, 'image': final.name, 'sha256': digest,
                  'bytes': final.stat().st_size, 'virtualBytes': PREPARED_DISK_BYTES,
                  'sourceManifestSha256': manifest_digest, 'buildkitImage': builder_image}
        staged = runtime / 'prepared.json'
        staged.write_text(json.dumps(result, sort_keys=True, indent=2) + '\n')
        staged.chmod(0o600)
        _publish_file(staged, descriptor, 0o600, execution)
        return {**result, 'descriptor': str(descriptor), 'backend': 'qemu'}
