#!/usr/bin/env python3
"""Deterministic QEMU build boundary checks; run inside the test container."""

import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import tarfile
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'lib'))
import nosh.image_build.qemu as QEMU
from nosh.image_build.contract import BuildError
from nosh.image_build.execution import Execution as RealExecution


def request():
    return {'backend': 'qemu', 'format': 'oci', 'platform': 'linux/amd64',
            'dockerfile': 'Dockerfile', 'target': None, 'tag': None,
            'maxSeconds': 1800, 'network': 'none', 'buildId': 'fixture',
            'qemuAccel': 'tcg', 'limits': {'cpus': 2, 'memoryBytes': 2 * QEMU.GIB,
            'pids': 128, 'scratchBytes': 8 * QEMU.GIB, 'contextBytes': QEMU.MIB,
            'artifactBytes': QEMU.MIB, 'logBytes': QEMU.MIB}}


class Execution:
    def remaining(self):
        return 60

    def check_cancelled(self):
        pass


class QemuBuildTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='nosh-build-qemu-test-')
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.context = self.root / 'context'
        self.context.mkdir()
        (self.context / 'Dockerfile').write_text('FROM scratch\nCOPY marker /marker\n')
        (self.context / 'marker').write_text('bounded image build\n')
        self.output = self.root / 'output'
        self.output.mkdir()

    def guest(self, policy=None):
        manifest, _, _ = QEMU._pins()
        return QEMU.BuildGuest(policy or request(), manifest, self.output, self.root, Execution())

    def test_offline_qemu_has_no_filesystem_shares_and_cannot_egress(self):
        guest = self.guest()
        guest.port = 42000
        argv = guest.qemu_command()
        self.assertIn('restrict=on', argv[argv.index('-netdev') + 1])
        self.assertIn('hostfwd=tcp:127.0.0.1:42000-:22', argv[argv.index('-netdev') + 1])
        self.assertEqual(argv[argv.index('-m') + 1], '1536')
        self.assertEqual(argv[argv.index('-serial') + 1], 'stdio')
        self.assertNotIn('virtiofs', ' '.join(argv))
        self.assertNotIn('docker.sock', ' '.join(argv))
        self.assertNotIn('-virtfs', argv)
        self.assertNotIn('-fsdev', argv)

    def test_unrestricted_network_requires_explicit_policy(self):
        policy = request()
        policy['network'] = 'unrestricted'
        guest = self.guest(policy)
        guest.port = 42000
        self.assertNotIn('restrict=on', ' '.join(guest.qemu_command()))
        for network in ('allowlist', None, ''):
            with self.subTest(network=network), self.assertRaisesRegex(ValueError, 'network policy'):
                QEMU.run({**policy, 'network': network}, self.context, self.output, Execution())

    def test_prepared_guest_never_provisions_packages_at_build_time(self):
        config = self.guest().cloud_config('client-key', 'guest-private', 'guest-public')
        self.assertNotIn('apt-get', config)
        self.assertNotIn('nosh-qemu-bootstrap', config)
        self.assertIn('nosh-image-build-ready', config)
        self.assertFalse(json.loads(config.split('\n', 1)[1])['package_update'])

    def test_boot_retries_expected_execution_errors_without_escaping_deadline(self):
        execution = RealExecution(self.output, request())
        self.addCleanup(execution.close)
        guest = self.guest()
        guest.execution = execution
        (self.root / 'guest-host.pub').write_text('ssh-ed25519 fixture-key fixture\n')
        process = SimpleNamespace(poll=lambda: None)
        with patch.object(execution, 'start', return_value=process), \
                patch.object(guest, 'ssh', side_effect=[BuildError('SSH not ready'), None]) as ssh, \
                patch.object(guest, 'qmp', return_value={'enabled': False}), \
                patch.object(QEMU.time, 'sleep'):
            guest.boot()
        self.assertEqual(ssh.call_count, 2)

    def test_context_transfer_copies_only_snapshot_and_rejects_escapes(self):
        output = self.root / 'context.tar'
        (self.context / 'alias').symlink_to('marker')
        QEMU._context_tar(self.context, output, QEMU.MIB)
        with tarfile.open(output) as archive:
            self.assertEqual(set(archive.getnames()), {'Dockerfile', 'marker', 'alias'})
        (self.context / 'escape').symlink_to('../private')
        with self.assertRaisesRegex(ValueError, 'symlink escapes'):
            QEMU._context_tar(self.context, output, QEMU.MIB)

    def test_context_size_and_special_files_are_rejected(self):
        with self.assertRaisesRegex(ValueError, 'byte limit'):
            QEMU._context_tar(self.context, self.root / 'limited.tar', 1)
        os.mkfifo(self.context / 'fifo')
        with self.assertRaisesRegex(ValueError, 'special file'):
            QEMU._context_tar(self.context, self.root / 'fifo.tar', QEMU.MIB)

    def test_build_exporter_tag_target_and_offline_are_separate(self):
        policy = {**request(), 'tag': 'example:latest', 'target': 'release'}
        argv = QEMU._build_command(policy, 'image.oci.tar')
        self.assertEqual(argv[argv.index('--output') + 1],
                         'type=oci,dest=/output/image.oci.tar,name=example:latest')
        self.assertIn('target=release', argv)
        self.assertIn('force-network-mode=none', argv)
        self.assertNotIn('--allow', argv)
        self.assertNotIn('--oci-worker-no-process-sandbox', argv)
        docker = QEMU._build_command({**policy, 'format': 'docker'}, 'image.docker.tar')
        self.assertEqual(docker[docker.index('--output') + 1],
                         'type=docker,dest=/output/image.docker.tar,compression=uncompressed,'
                         'force-compression=true,name=example:latest')

    def test_prerequisite_diagnostic_uses_the_image_policy_interface(self):
        with patch.object(QEMU.vm, 'doctor', return_value={
                'status': 'blocked', 'hint': 'KVM requires /dev/kvm access; use --accel tcg explicitly for software emulation.'}):
            result = QEMU._host_checks('kvm')
        self.assertIn('host.containerBuildPolicy.qemuAccel', result['hint'])
        self.assertNotIn('--accel', result['hint'])

    def test_resource_floor_and_platform_fail_before_boot(self):
        for name, value in [('memoryBytes', QEMU.GIB - 1), ('scratchBytes', 8 * QEMU.GIB - 1), ('pids', 63)]:
            policy = request()
            policy['limits'][name] = value
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.guest(policy)
        with self.assertRaisesRegex(ValueError, 'only linux/amd64'):
            QEMU.run({**request(), 'platform': 'linux/arm64'}, self.context, self.output, Execution())

    def test_prepared_descriptor_is_digest_bound_and_rejects_symlinks(self):
        _, builder, manifest_digest = QEMU._pins()
        content = b'fixture qcow2 content'
        digest = hashlib.sha256(content).hexdigest()
        disk = self.root / (digest + '.qcow2')
        disk.write_bytes(content)
        descriptor = self.root / 'prepared.json'
        descriptor.write_text(json.dumps({'version': 1, 'image': disk.name, 'sha256': digest,
            'bytes': len(content), 'virtualBytes': 8 * QEMU.GIB,
            'sourceManifestSha256': manifest_digest, 'buildkitImage': builder}))
        policy = {**request(), 'qemuPreparedImage': str(descriptor)}
        self.assertEqual(QEMU._prepared(policy, verify_hash=True)[0], disk)
        disk.write_bytes(b'x' * len(content))
        with self.assertRaisesRegex(ValueError, 'checksum changed'):
            QEMU._prepared(policy, verify_hash=True)
        disk.unlink()
        disk.symlink_to(descriptor)
        with self.assertRaises(ValueError):
            QEMU._prepared(policy)

    def run_fake_build(self, failure=None, digest=None, artifact_size=None, runtime_parent=None):
        image = b'exported archive fixture'
        calls, guests = [], []

        class Guest:
            def __init__(self, policy, manifest, run_dir, runtime, execution):
                self.runtime = runtime
                self.closed = False
                guests.append(self)

            def initialize(self, disk):
                calls.append(['initialize'])

            def boot(self):
                calls.append(['boot'])

            def ssh(self, argv, input_path=None, output_path=None):
                calls.append(argv)
                if 'buildctl' in argv and 'build' in argv and failure:
                    raise RuntimeError(failure)
                if output_path:
                    if output_path.name == 'artifact.json':
                        output_path.write_text(json.dumps({'bytes': artifact_size or len(image),
                            'sha256': digest or hashlib.sha256(image).hexdigest()}))
                    else:
                        output_path.write_bytes(image)

            def close(self):
                self.closed = True

        with patch.object(QEMU, 'BuildGuest', Guest), \
                patch.object(QEMU, '_prepared', return_value=(self.root / 'sealed.qcow2', {})), \
                patch.object(QEMU.vm, 'require_storage'):
            try:
                policy = {**request(), 'qemuRuntimeDir': str(runtime_parent) if runtime_parent else ''}
                result = QEMU.run(policy, self.context, self.output, Execution())
            finally:
                self.assertTrue(guests[0].closed)
                self.assertFalse(list(self.output.glob('.qemu-*')))
                self.assertFalse((self.output / QEMU.BUILD_STATE).exists())
                self.assertEqual(guests[0].runtime.parent, runtime_parent or self.output)
                self.assertFalse(guests[0].runtime.exists())
        return result, calls

    def test_guest_builder_and_transfer_stay_in_guest_and_cleanup(self):
        result, calls = self.run_fake_build()
        self.assertEqual(result.name, 'backend-image.oci.tar')
        run = next(argv for argv in calls if argv[:2] == ['docker', 'run'])
        self.assertIn('--pull=never', run)
        self.assertIn('--pids-limit', run)
        self.assertEqual(run[run.index('--network') + 1], 'none')
        self.assertNotIn('/var/run/docker.sock', ' '.join(run))
        self.assertTrue(all(str(self.context) not in item for item in run))
        self.assertFalse(any(argv[0] == 'scp' for argv in calls))

    def test_builder_failure_and_corrupt_transfer_dispose_guest(self):
        with self.assertRaisesRegex(RuntimeError, 'builder crashed'):
            self.run_fake_build(failure='builder crashed')
        with self.assertRaisesRegex(ValueError, 'checksum mismatch'):
            self.run_fake_build(digest='0' * 64)
        self.assertFalse((self.output / 'backend-image.oci.tar').exists())

    def test_oversized_guest_artifact_rejected_before_copy(self):
        with self.assertRaisesRegex(ValueError, 'invalid artifact metadata'):
            self.run_fake_build(artifact_size=QEMU.MIB + 1)
        self.assertFalse((self.output / 'backend-image.oci.tar').exists())

    def test_outer_cleanup_removes_only_private_owned_runtime(self):
        runtime = self.root / '.qemu-interrupted'
        runtime.mkdir(mode=0o700)
        (runtime / 'identity').write_text('private key fixture')
        info = runtime.stat()
        record = {'runtime': str(runtime), 'device': info.st_dev, 'inode': info.st_ino}
        marker = self.output / QEMU.BUILD_STATE
        marker.write_text(json.dumps(record))
        retained = self.output / 'build.log'
        retained.write_text('failure evidence')
        QEMU.cleanup(self.output)
        self.assertFalse(runtime.exists())
        self.assertEqual(retained.read_text(), 'failure evidence')
        runtime.symlink_to(self.context, target_is_directory=True)
        marker.write_text(json.dumps(record))
        with self.assertRaisesRegex(ValueError, 'unsafe QEMU runtime'):
            QEMU.cleanup(self.output)
        self.assertTrue((self.context / 'Dockerfile').exists())

    def test_selected_runtime_parent_is_used_and_preserved_on_success_and_failure(self):
        scratch = self.root / 'scratch'
        scratch.mkdir(mode=0o700)
        (scratch / 'keep').write_text('unrelated')
        self.run_fake_build(runtime_parent=scratch)
        with self.assertRaisesRegex(RuntimeError, 'builder crashed'):
            self.run_fake_build(runtime_parent=scratch, failure='builder crashed')
        self.assertEqual(list(scratch.iterdir()), [scratch / 'keep'])

    def test_runtime_parent_rejects_symlinks_and_unsafe_permissions(self):
        scratch = self.root / 'scratch'
        scratch.mkdir(mode=0o700)
        alias = self.root / 'alias'
        alias.symlink_to(scratch, target_is_directory=True)
        with self.assertRaisesRegex(ValueError, 'symlinks'):
            QEMU.qemu_paths.runtime_parent(alias, self.output)
        scratch.chmod(0o777)
        with self.assertRaisesRegex(ValueError, 'caller-owned'):
            QEMU.qemu_paths.runtime_parent(scratch, self.output)

    def prepare_fake(self, failure=False, runtime_parent=None):
        calls, guests = [], []
        descriptor = self.root / 'prepared/prepared.json'
        policy = {**request(), 'qemuPreparedImage': str(descriptor),
                  'qemuRuntimeDir': str(runtime_parent) if runtime_parent else ''}

        class PrepareExecution(Execution):
            log_path = self.output / 'build.log'

            def run(self, argv, output_path=None):
                calls.append(argv)
                if argv[:2] == ['qemu-img', 'info']:
                    output_path.write_text(json.dumps({'format': 'qcow2', 'virtual-size': 8 * QEMU.GIB}))
                elif argv[:2] == ['qemu-img', 'convert']:
                    Path(argv[-1]).write_bytes(b'self contained prepared guest')

        class Guest:
            def __init__(self, policy, manifest, run_dir, runtime, execution, preparing):
                self.paths = {'disk': runtime / 'disk.qcow2'}
                self.runtime = runtime
                self.proc = SimpleNamespace(returncode=0, poll=lambda: 0)
                self.closed = False
                guests.append(self)

            def initialize(self, base):
                self.paths['disk'].write_bytes(b'prepared disk')

            def boot(self):
                pass

            def ssh(self, argv):
                calls.append(argv)
                if failure and argv[:2] == ['docker', 'pull']:
                    raise RuntimeError('preparation failed')

            def qmp(self, command):
                calls.append([command])

            def close(self):
                self.closed = True

        with patch.object(QEMU, 'BuildGuest', Guest), \
                patch.object(QEMU.vm, 'require_storage'), \
                patch.object(QEMU.vm, 'doctor', return_value={'status': 'ready'}), \
                patch.object(QEMU, '_download_base', side_effect=lambda manifest, path, execution: path.write_bytes(b'base')):
            try:
                result = QEMU.prepare(policy, PrepareExecution())
            finally:
                self.assertTrue(guests[0].closed)
                self.assertFalse(list(descriptor.parent.glob('.prepare-*')))
                self.assertEqual(guests[0].runtime.parent, runtime_parent or descriptor.parent)
                self.assertFalse(guests[0].runtime.exists())
                self.assertFalse(list(descriptor.parent.glob('.publish-*')))
        return result, calls, policy

    def test_prepare_publishes_a_pinned_readonly_disk_after_scrubbing(self):
        result, calls, policy = self.prepare_fake()
        disk, manifest = QEMU._prepared(policy, verify_hash=True)
        self.assertEqual(disk.stat().st_mode & 0o777, 0o400)
        self.assertEqual(result['sha256'], manifest['sha256'])
        cleanup = next(argv for argv in calls if argv[:2] == ['bash', '-c'])[2]
        self.assertIn('cloud-init clean --logs --machine-id --seed', cleanup)
        self.assertIn('authorized_keys', cleanup)
        self.assertIn('/etc/ssh/ssh_host_*', cleanup)
        self.assertIn('nosh-image-free-space', cleanup)
        self.assertIn(['system_powerdown'], calls)
        self.assertTrue(any(argv[:2] == ['docker', 'pull'] for argv in calls))

    def test_failed_prepare_retains_the_previous_descriptor(self):
        result, _, policy = self.prepare_fake()
        original = Path(result['descriptor']).read_bytes()
        with self.assertRaisesRegex(RuntimeError, 'preparation failed'):
            self.prepare_fake(failure=True)
        self.assertEqual(Path(result['descriptor']).read_bytes(), original)
        QEMU._prepared(policy, verify_hash=True)

    def test_prepare_publishes_from_another_runtime_filesystem(self):
        scratch = self.root / 'scratch'
        scratch.mkdir(mode=0o700)
        replace = Path.replace
        def same_filesystem_replace(source, target):
            if source.is_relative_to(scratch) and not Path(target).is_relative_to(scratch):
                raise OSError(18, 'Invalid cross-device link')
            return replace(source, target)
        with patch.object(Path, 'replace', same_filesystem_replace):
            result, _, policy = self.prepare_fake(runtime_parent=scratch)
        disk, _ = QEMU._prepared(policy, verify_hash=True)
        self.assertEqual(disk.parent, Path(result['descriptor']).parent)
        self.assertEqual(list(scratch.iterdir()), [])

    def test_interrupted_publication_recovers_only_its_recorded_staging_directory(self):
        staging = self.root / '.publish-interrupted'
        staging.mkdir(mode=0o700)
        (staging / 'partial.qcow2').write_bytes(b'incomplete')
        info = staging.stat()
        (self.output / QEMU.PUBLISH_STATE).write_text(json.dumps({
            'runtime': str(staging), 'device': info.st_dev, 'inode': info.st_ino}))
        (self.root / 'existing.qcow2').write_bytes(b'retain')
        QEMU.cleanup(self.output)
        self.assertFalse(staging.exists())
        self.assertEqual((self.root / 'existing.qcow2').read_bytes(), b'retain')

    def test_prepare_recovery_requires_exact_directory_identity(self):
        runtime = self.root / '.prepare-interrupted'
        runtime.mkdir(mode=0o700)
        (runtime / 'identity').write_text('temporary key')
        info = runtime.stat()
        state = self.output / QEMU.PREPARE_STATE
        record = {'runtime': str(runtime), 'device': info.st_dev, 'inode': info.st_ino + 1}
        state.write_text(json.dumps(record))
        with self.assertRaisesRegex(ValueError, 'identity changed'):
            QEMU.cleanup(self.output)
        self.assertTrue(runtime.exists())
        record['inode'] = info.st_ino
        state.write_text(json.dumps(record))
        QEMU.cleanup(self.output)
        self.assertFalse(runtime.exists())
        self.assertFalse(state.exists())

    def test_prepare_does_not_replace_existing_recovery_state(self):
        state = self.output / QEMU.PREPARE_STATE
        state.write_text('existing recovery')
        execution = SimpleNamespace(log_path=self.output / 'build.log')
        with self.assertRaises(FileExistsError):
            with QEMU._prepare_runtime(self.root, execution):
                self.fail('existing recovery marker was ignored')
        self.assertEqual(state.read_text(), 'existing recovery')


if __name__ == '__main__':
    unittest.main()
