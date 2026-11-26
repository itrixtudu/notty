"""Offline adversarial tests for image-build authority and artifact handling."""
import copy
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, redirect_stdout
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'lib'))
from nosh.image_build import artifacts, context, contract, coordinator, execution, storage
from nosh import maintenance


def oci_files():
    result = {'oci-layout': json.dumps({'imageLayoutVersion': '1.0.0'}).encode()}

    def blob(value, media):
        data = json.dumps(value).encode()
        digest = hashlib.sha256(data).hexdigest()
        result['blobs/sha256/' + digest] = data
        return dict(mediaType=media, digest='sha256:' + digest, size=len(data))

    config = blob({'os': 'linux', 'architecture': 'amd64', 'rootfs': {'type': 'layers', 'diff_ids': []}},
                  'application/vnd.oci.image.config.v1+json')
    manifest = blob({'schemaVersion': 2, 'config': config, 'layers': []},
                    'application/vnd.oci.image.manifest.v1+json')
    result['index.json'] = json.dumps({'schemaVersion': 2, 'manifests': [manifest]}).encode()
    return result


def write_tar(path, files, extra=None):
    with tarfile.open(path, 'w') as archive:
        for name, data in files.items():
            member = tarfile.TarInfo(name)
            member.size = len(data)
            archive.addfile(member, io.BytesIO(data))
        if extra:
            archive.addfile(extra)


class CoreTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.work = self.root / 'work'
        self.work.mkdir()
        (self.work / 'Dockerfile').write_text('FROM scratch\nCOPY . /\n')
        self.config = {**contract.default_config(), 'enabled': True}

    def test_build_and_prepare_hold_workspace_reservation_for_their_lifetime(self):
        with patch.dict(os.environ, {'XDG_STATE_HOME': str(self.root / 'host-state')}):
            for prepare in (False, True):
                def running(*args):
                    with self.assertRaisesRegex(ValueError, 'startup is still in progress'):
                        with maintenance.reserve(self.work, 'fixture-refresh', 'resume fixture'):
                            self.fail('refresh entered during the image build')
                    return 0
                with self.subTest(prepare=prepare), patch.object(coordinator, '_build', side_effect=running):
                    self.assertEqual(coordinator.build(self.work, prepare=prepare), 0)
            with maintenance.reserve(self.work, 'fixture-refresh', 'resume fixture'):
                with patch.object(coordinator, '_build') as build:
                    for prepare in (False, True):
                        with self.assertRaisesRegex(ValueError, 'refresh is in progress'):
                            coordinator.build(self.work, prepare=prepare)
                    build.assert_not_called()
            with patch.object(coordinator, '_build') as build:
                with self.assertRaisesRegex(ValueError, 'workspace refresh is pending'):
                    coordinator.build(self.work)
                build.assert_not_called()

    def test_strict_proposal_and_policy(self):
        for value in ({'socket': '/run/docker.sock'}, {'backend': 'docker'}, {'network': 'allowlist'},
                      {'context': '../outside'}, {'dockerfile': '/etc/passwd'}, {'maxSeconds': True}):
            with self.subTest(value=value), self.assertRaises(contract.BuildError):
                contract.validate_config(value)
        capabilities = {name: dict(available=True) for name in ('qemu', 'rootless-buildkit')}
        policy = copy.deepcopy(contract.DEFAULT_POLICY)
        with patch.object(contract, 'native_platform', return_value='linux/amd64'):
            self.assertEqual(contract.resolve_request(self.config, policy, capabilities)['backend'], 'rootless-buildkit')
            policy['minIsolation'] = 'qemu'
            self.assertEqual(contract.resolve_request(self.config, policy, capabilities)['backend'], 'qemu')
            capabilities['qemu']['available'] = False
            with self.assertRaisesRegex(ValueError, 'guest kernel|qemu'):
                contract.resolve_request(self.config, policy, capabilities)
            policy['minIsolation'] = 'shared-kernel'
            with self.assertRaisesRegex(ValueError, 'authorization'):
                contract.resolve_request({**self.config, 'network': 'unrestricted'}, policy, capabilities)
            with self.assertRaisesRegex(ValueError, 'ceiling'):
                contract.resolve_request({**self.config, 'maxSeconds': 1801}, policy, capabilities)

    def test_context_uses_ignore_and_uncommitted_source_and_keeps_internal_links(self):
        (self.work / '.dockerignore').write_text('*.secret\ncache\n!cache/keep.txt\n')
        (self.work / 'private.secret').write_text('do not send')
        (self.work / 'new.txt').write_text('uncommitted')
        (self.work / 'cache').mkdir()
        (self.work / 'cache/drop.txt').write_text('drop')
        (self.work / 'cache/keep.txt').write_text('keep')
        (self.work / 'link').symlink_to('new.txt')
        target = self.root / 'snapshot'
        result = context.snapshot(self.work, self.config, target)
        self.assertFalse((target / 'private.secret').exists())
        self.assertFalse((target / 'cache/drop.txt').exists())
        self.assertEqual((target / 'cache/keep.txt').read_text(), 'keep')
        self.assertEqual((target / 'link').read_text(), 'uncommitted')
        self.assertRegex(result['sha256'], r'^[a-f0-9]{64}$')

    def test_specific_ignore_takes_precedence_and_dockerfile_is_included(self):
        (self.work / '.dockerignore').write_text('*\n')
        (self.work / 'Dockerfile.dockerignore').write_text('Dockerfile\n*.secret\n')
        (self.work / 'source').write_text('present')
        target = self.root / 'snapshot'
        context.snapshot(self.work, self.config, target)
        self.assertTrue((target / 'source').is_file())
        self.assertTrue((target / 'Dockerfile').is_file())

    def test_context_escapes_special_files_and_quotas_fail(self):
        (self.work / 'escape').symlink_to('../outside')
        with self.assertRaisesRegex(ValueError, 'escapes'):
            context.snapshot(self.work, self.config, self.root / 'one')
        (self.work / 'escape').unlink()
        os.mkfifo(self.work / 'pipe')
        with self.assertRaisesRegex(ValueError, 'special'):
            context.snapshot(self.work, self.config, self.root / 'two')
        (self.work / 'pipe').unlink()
        self.config['limits']['contextBytes'] = 1
        with self.assertRaisesRegex(ValueError, 'quota'):
            context.snapshot(self.work, self.config, self.root / 'three')

    def test_context_detects_source_modification_during_capture(self):
        triggered = False

        def mutate():
            nonlocal triggered
            if not triggered:
                triggered = True
                (self.work / 'added').write_text('raced')

        with self.assertRaisesRegex(ValueError, 'changed'):
            context.snapshot(self.work, self.config, self.root / 'snapshot', mutate)

    def test_oci_validation_checks_real_image_and_digests_without_extracting(self):
        archive = self.root / 'image.oci.tar'
        files = oci_files()
        write_tar(archive, files)
        result = artifacts.validate_archive(archive, 'oci', 1024 ** 2)
        self.assertEqual(result['sha256'], storage.hash_file(archive))
        self.assertEqual(result['platforms'], ['linux/amd64'])
        blob = next(name for name in files if name.startswith('blobs/'))
        files[blob] += b'corrupt'
        write_tar(archive, files)
        with self.assertRaisesRegex(ValueError, 'digest'):
            artifacts.validate_archive(archive, 'oci', 1024 ** 2)

    def test_layer_only_oci_index_is_not_an_image(self):
        payload = b'not an image'
        digest = hashlib.sha256(payload).hexdigest()
        files = {'oci-layout': b'{"imageLayoutVersion":"1.0.0"}',
                 'blobs/sha256/' + digest: payload,
                 'index.json': json.dumps({'schemaVersion': 2, 'manifests': [dict(
                     mediaType='application/vnd.oci.image.layer.v1.tar', digest='sha256:' + digest,
                     size=len(payload))]}).encode()}
        archive = self.root / 'bad.tar'
        write_tar(archive, files)
        with self.assertRaisesRegex(ValueError, 'image media type'):
            artifacts.validate_archive(archive, 'oci', 1024 ** 2)

    def test_malicious_outer_archive_members_rejected(self):
        archive = self.root / 'image.tar'
        for name, kind in [('../escape', tarfile.REGTYPE), ('/absolute', tarfile.REGTYPE),
                           ('link', tarfile.SYMTYPE), ('hard', tarfile.LNKTYPE),
                           ('device', tarfile.CHRTYPE), ('index.json', tarfile.REGTYPE)]:
            member = tarfile.TarInfo(name)
            member.type = kind
            member.linkname = '../../outside'
            write_tar(archive, oci_files(), member)
            with self.subTest(name=name), self.assertRaises(ValueError):
                artifacts.validate_archive(archive, 'oci', 1024 ** 2)
        with self.assertRaisesRegex(ValueError, 'bounded'):
            artifacts.validate_archive(archive, 'oci', 1)

    def test_pax_header_allocation_is_bounded(self):
        member = tarfile.TarInfo('pax')
        member.type = tarfile.XHDTYPE
        member.size = 2 * 1024 ** 2
        archive = self.root / 'pax.tar'
        archive.write_bytes(member.tobuf() + b'\0' * member.size)
        with self.assertRaisesRegex(ValueError, 'metadata exceeds'):
            artifacts.validate_archive(archive, 'oci', 4 * 1024 ** 2)

    def test_docker_archive_layer_digests(self):
        layer = b'opaque layer tar bytes'
        config = json.dumps({'os': 'linux', 'architecture': 'amd64', 'rootfs': {
            'type': 'layers', 'diff_ids': ['sha256:' + hashlib.sha256(layer).hexdigest()]}}).encode()
        files = {'config.json': config, 'layer.tar': layer,
                 'manifest.json': b'[{"Config":"config.json","RepoTags":["fixture:test"],"Layers":["layer.tar"]}]'}
        archive = self.root / 'docker.tar'
        write_tar(archive, files)
        self.assertEqual(artifacts.validate_archive(archive, 'docker', 1024 ** 2)['tags'], ['fixture:test'])
        files['layer.tar'] = b'changed'
        write_tar(archive, files)
        with self.assertRaisesRegex(ValueError, 'layer digest'):
            artifacts.validate_archive(archive, 'docker', 1024 ** 2)

    def test_execution_timeout_cancellation_and_output_quotas(self):
        limits = {**contract.DEFAULT_LIMITS, 'logBytes': 1024, 'artifactBytes': 4}
        request = dict(maxSeconds=10, limits=limits)
        runner = execution.Execution(self.root, request)
        try:
            with self.assertRaisesRegex(ValueError, 'artifact quota'):
                runner.run([sys.executable, '-c', 'print("too large")'], output_path=self.root / 'output')
        finally:
            runner.close()
        runner = execution.Execution(self.root, request, time.monotonic() + 0.1)
        try:
            with self.assertRaises(execution.DeadlineExceeded):
                runner.run([sys.executable, '-c', 'import time; time.sleep(60)'])
            self.assertTrue(all(proc.poll() is not None for proc in runner.processes))
        finally:
            runner.close()
        (self.root / 'cancel').touch()
        runner = execution.Execution(self.root, request)
        try:
            with self.assertRaises(execution.Cancelled):
                runner.run(['false'])
        finally:
            runner.close()

    def test_import_requires_approval_and_rejects_workspace_artifacts(self):
        spec = importlib.util.spec_from_file_location('nosh_image_cli_test', ROOT / 'scripts/nosh-image.py')
        cli = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cli)
        archive = self.root / 'image.oci.tar'
        write_tar(archive, oci_files())
        metadata = artifacts.validate_archive(archive, 'oci', 1024 ** 2)
        storage.write_json(self.root / 'manifest.json', dict(status='succeeded', cleanup='complete',
                                                           format='oci', artifacts=[metadata]))
        with patch.object(coordinator, 'run_directory', return_value=self.root), \
                patch.object(coordinator, 'audit') as logged, patch.object(cli.shutil, 'which', return_value='/usr/bin/tool'), \
                patch.object(cli.subprocess, 'run', return_value=subprocess.CompletedProcess([], 0, '"unix:///run/docker.sock"', '')) as invoked:
            self.assertEqual(cli.import_image('a' * 32, 'fixture:test', confirm=lambda _: 'no'), 1)
            self.assertEqual(invoked.call_count, 1)  # context lookup only; no import
            self.assertEqual(logged.call_args.args[1], 'import-declined')
            archive.write_bytes(b'tampered')
            with self.assertRaises(ValueError):
                cli.import_image('a' * 32, 'fixture:test', confirm=lambda _: 'import')

    def test_export_refuses_workspace_symlink(self):
        (self.work / 'artifacts').symlink_to(self.root)
        with self.assertRaises(OSError):
            coordinator.export_artifacts(self.root, self.work)

    def test_import_uses_pinned_descriptor_only_after_confirmation(self):
        spec = importlib.util.spec_from_file_location('nosh_image_import_test', ROOT / 'scripts/nosh-image.py')
        cli = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cli)
        archive = self.root / 'image.oci.tar'
        write_tar(archive, oci_files())
        metadata = artifacts.validate_archive(archive, 'oci', 1024 ** 2)
        storage.write_json(self.root / 'manifest.json', dict(status='succeeded', cleanup='complete',
                                                           format='oci', artifacts=[metadata]))
        approved = False

        def confirm(_):
            nonlocal approved
            approved = True
            return 'import'

        def invoke(command, **kwargs):
            if command[1] == 'context':
                return subprocess.CompletedProcess(command, 0, '"unix:///run/docker.sock"', '')
            self.assertTrue(approved)
            self.assertEqual(command[:4], ['skopeo', 'copy', '--dest-daemon-host', 'unix:///run/docker.sock'])
            descriptor = kwargs['pass_fds'][0]
            self.assertEqual(command[4], f'oci-archive:/proc/self/fd/{descriptor}')
            self.assertEqual(os.fstat(descriptor).st_size, metadata['size'])
            self.assertEqual(command[5], 'docker-daemon:fixture:test')
            return subprocess.CompletedProcess(command, 0)

        with patch.object(coordinator, 'run_directory', return_value=self.root), \
                patch.object(coordinator, 'audit'), patch.object(cli.shutil, 'which', return_value='/usr/bin/tool'), \
                patch.object(cli.subprocess, 'run', side_effect=invoke) as invoked, redirect_stdout(io.StringIO()):
            self.assertEqual(cli.import_image('a' * 32, 'fixture:test', confirm=confirm), 0)
            self.assertEqual(invoked.call_count, 2)

            def tamper(_):
                archive.write_bytes(b'x' * metadata['size'])
                return 'import'

            with self.assertRaisesRegex(ValueError, 'content changed'):
                cli.import_image('a' * 32, 'fixture:test', confirm=tamper)
            self.assertEqual(invoked.call_count, 3)  # Only the second context lookup.

    def test_audit_records_use_existing_ledger(self):
        storage.write_json(self.root / 'manifest.json', dict(buildId='a' * 32, workdir=str(self.work),
                           workspaceKey='b' * 64, workspaceIdentity={'dev': '1', 'ino': '2'}, timestamp=coordinator.timestamp()))
        with ThreadPoolExecutor(max_workers=4) as pool:
            list(pool.map(lambda number: coordinator.audit(self.root, 'requested', {'number': number}), range(4)))
        self.assertTrue((self.root / 'audit').is_dir())
        records = [json.loads(line) for file in (self.root / 'audit').rglob('*.events.jsonl')
                   for line in file.read_text().splitlines()]
        self.assertEqual(len(records), 4)
        self.assertEqual(len({record['recordHash'] for record in records}), 4)

    def make_run(self):
        request = {**self.config, 'backend': 'rootless-buildkit', 'platform': 'linux/amd64',
                   'buildId': 'a' * 32, 'operation': 'build', 'workdir': str(self.work),
                   'monotonicDeadline': time.monotonic() + 30}
        storage.write_json(self.root / 'request.json', request)
        storage.write_json(self.root / 'manifest.json', dict(status='preparing', cleanup='pending',
                           requestDigest=storage.digest_json(request), artifacts=[]))
        return request

    def test_worker_captures_context_and_validates_before_success(self):
        self.make_run()

        def produce(request, captured, directory, runner):
            self.assertEqual((captured / 'Dockerfile').read_text(), (self.work / 'Dockerfile').read_text())
            self.assertRegex(request['contextDigest'], r'^[a-f0-9]{64}$')
            output = directory / 'backend-image.oci.tar'
            write_tar(output, oci_files())
            return output

        with patch.object(coordinator, 'run_directory', return_value=self.root), \
                patch.object(coordinator, 'verify_scope') as scope, patch.object(coordinator, 'audit'), \
                patch.object(coordinator, 'backend', return_value=SimpleNamespace(run=produce)):
            self.assertEqual(coordinator.worker('a' * 32), 0)
        manifest = storage.read_json(self.root / 'manifest.json')
        scope.assert_called_once()
        self.assertEqual(manifest['status'], 'succeeded')
        self.assertEqual(manifest['cleanup'], 'complete')
        self.assertEqual(manifest['artifacts'][0]['name'], 'image.oci.tar')
        self.assertRegex(manifest['contextDigest'], r'^[a-f0-9]{64}$')
        self.assertEqual(manifest['requestDigest'], storage.digest_json(storage.read_json(self.root / 'request.json')))

    def test_resource_scope_preserves_worker_cancel_and_timeout(self):
        for status, error_type in [('cancelled', execution.Cancelled), ('timeout', execution.DeadlineExceeded)]:
            with self.subTest(status=status):
                request = self.make_run()
                manifest = storage.read_json(self.root / 'manifest.json')
                manifest.update(status=status, error='worker ended')
                storage.write_json(self.root / 'manifest.json', manifest)
                process = Mock(returncode=1, stderr=io.BytesIO())
                process.poll.return_value = 1
                module = SimpleNamespace(cleanup=Mock())
                with patch.object(coordinator.subprocess, 'Popen', return_value=process), \
                        patch.object(coordinator.subprocess, 'run', return_value=subprocess.CompletedProcess([], 0)), \
                        patch.object(coordinator, 'backend', return_value=module):
                    with self.assertRaises(error_type) as caught:
                        coordinator._scope_run(self.root, request)
                module.cleanup.assert_called_once_with(self.root)
                result = coordinator._record_failure(self.root, caught.exception, time.monotonic())
                self.assertEqual(result['status'], status)
                self.assertEqual(result['cleanup'], 'complete')

    def test_late_output_failures_keep_complete_cleanup_and_correct_status(self):
        for status, error_type in [('cancelled', execution.Cancelled), ('timeout', execution.DeadlineExceeded),
                                  ('failed', contract.BuildError)]:
            with self.subTest(status=status):
                request = self.make_run()
                request['operation'] = 'prepare'
                coordinator._freeze(self.root, request)
                runner = Mock(cleanup_complete=True)
                runner.close.side_effect = error_type('late output failure')
                with patch.object(coordinator, 'run_directory', return_value=self.root), \
                        patch.object(coordinator, 'verify_scope'), patch.object(coordinator, 'audit'), \
                        patch.object(coordinator, 'Execution', return_value=runner), \
                        patch.object(coordinator, 'backend', return_value=SimpleNamespace(prepare=lambda *_: {})):
                    self.assertEqual(coordinator.worker('a' * 32), 1)
                manifest = storage.read_json(self.root / 'manifest.json')
                self.assertEqual(manifest['status'], status)
                self.assertEqual(manifest['cleanup'], 'complete')

    def test_failed_scope_stop_keeps_recovery_state_and_blocks_cleanup(self):
        request = self.make_run()
        process = Mock(returncode=1, stderr=io.BytesIO())
        process.poll.return_value = 1
        module = SimpleNamespace(cleanup=Mock())
        with patch.object(coordinator.subprocess, 'Popen', return_value=process), \
                patch.object(coordinator.subprocess, 'run', side_effect=subprocess.TimeoutExpired('systemctl', 10)), \
                patch.object(coordinator, 'backend', return_value=module):
            with self.assertRaisesRegex(ValueError, 'cannot stop'):
                coordinator._scope_run(self.root, request)
        module.cleanup.assert_not_called()
        result = coordinator._record_failure(self.root, execution.Cancelled('cancelled'), time.monotonic())
        self.assertEqual(result['status'], 'cleanup-failed')
        self.assertEqual(result['cleanup'], 'failed')

    def test_build_never_retries_another_backend_after_worker_failure(self):
        import nosh.setup.model as nosh_setup_model
        from nosh.setup import host
        checks = dict(resources=dict(available=True), backends={
            'rootless-buildkit': dict(available=True), 'qemu': dict(available=True)})
        with ExitStack() as stack:
            stack.enter_context(patch.dict(os.environ, {'XDG_CONFIG_HOME': str(self.root / 'config'),
                'XDG_STATE_HOME': str(self.root / 'host-state')}))
            host.open_profile(self.work, create=True)
            stack.enter_context(patch.object(coordinator, 'host_policy', return_value=(copy.deepcopy(contract.DEFAULT_POLICY), 1)))
            stack.enter_context(patch.object(coordinator, 'capabilities', return_value=checks))
            stack.enter_context(patch.object(coordinator, 'state_root', return_value=self.root / 'state'))
            stack.enter_context(patch.object(coordinator, 'audit'))
            stack.enter_context(patch.object(nosh_setup_model, 'load_document', return_value={
                'workloads': {'build': {'containerImage': self.config}}}))
            run = stack.enter_context(patch.object(coordinator, '_scope_run', side_effect=contract.BuildError('builder crashed')))
            stack.enter_context(redirect_stdout(io.StringIO()))
            self.assertEqual(coordinator.build(self.work), 1)
            self.assertEqual(run.call_count, 1)
            self.assertEqual(run.call_args.args[1]['backend'], 'rootless-buildkit')

    def test_explicit_prepare_does_not_enable_project_networking(self):
        from nosh.setup import host
        environment = patch.dict(os.environ, {'XDG_CONFIG_HOME': str(self.root / 'config'),
            'XDG_STATE_HOME': str(self.root / 'host-state')})
        environment.start()
        self.addCleanup(environment.stop)
        host.open_profile(self.work, create=True)
        policy = copy.deepcopy(contract.DEFAULT_POLICY)
        checks = dict(resources=dict(available=True), backends={'qemu': dict(available=False)})

        def complete(directory, request):
            self.assertEqual(request['operation'], 'prepare')
            self.assertEqual(request['network'], 'unrestricted')
            manifest = storage.read_json(directory / 'manifest.json')
            manifest.update(status='succeeded', cleanup='complete')
            storage.write_json(directory / 'manifest.json', manifest)

        with patch.object(coordinator, 'host_policy', return_value=(policy, 1)) as profile, \
                patch.object(coordinator, 'capabilities', return_value=checks), \
                patch.object(coordinator, 'state_root', return_value=self.root / 'state'), \
                patch.object(coordinator, 'audit'), patch.object(coordinator, '_scope_run', side_effect=complete), \
                redirect_stdout(io.StringIO()):
            self.assertEqual(coordinator.build(self.work, prepare=True), 0)
        profile.assert_called_once_with(self.work, create=True)
        self.assertFalse(policy['allowUnrestrictedNetwork'])

    def test_qemu_runtime_directory_is_frozen_with_host_policy(self):
        policy = copy.deepcopy(contract.DEFAULT_POLICY)
        policy['qemuRuntimeDir'] = str(self.root / 'scratch')
        request = {**self.config, 'backend': 'qemu'}
        with patch.object(coordinator, 'state_root', return_value=self.root / 'state'), \
                patch.object(coordinator, 'audit'):
            directory, resolved, manifest = coordinator._new_run(self.work, request, policy, 12)
        self.assertEqual(resolved['qemuRuntimeDir'], str(self.root / 'scratch'))
        self.assertEqual(manifest['policyDigest'], storage.digest_json(policy))
        coordinator._freeze(directory, resolved)
        policy['qemuRuntimeDir'] = str(self.root / 'changed')
        self.assertEqual(storage.read_json(directory / 'request.json')['qemuRuntimeDir'],
                         str(self.root / 'scratch'))


if __name__ == '__main__':
    unittest.main()
