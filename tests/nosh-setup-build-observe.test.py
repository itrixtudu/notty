#!/usr/bin/env python3
import copy
import csv
import errno
import importlib.util
import io
import json
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('build_observe', ROOT / 'scripts/nosh-setup-build-observe.py')
MODULE = importlib.util.module_from_spec(spec)
spec.loader.exec_module(MODULE)
IMAGE_ID = 'sha256:' + 'a' * 64
REFERENCE = 'example.test/nosh-build@sha256:' + 'b' * 64


class BuildObserveTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.workspace = self.root / 'source with spaces'
        self.workspace.mkdir()
        (self.workspace / 'source.c').write_text('source')
        self.state = self.root / 'private state'
        self.environment = patch.dict(os.environ, {'XDG_STATE_HOME': str(self.state)})
        self.environment.start()
        self.addCleanup(self.environment.stop)
        self.workload = {'mode': 'observe', 'image': {'reference': 'build-env'},
                         'command': ['builder', 'argument with spaces', 'literal;touch nope'],
                         'artifactPaths': ['dist'], 'agentState': [], 'policyInputs': []}
        self.calls = []
        self.failure = 0
        self.captures = []
        self.export_symlink = False
        self.extra_export = False
        self.inspect_id = IMAGE_ID
        self.repo_digests = [REFERENCE]
        self.inspected = {'Id': IMAGE_ID, 'RepoDigests': self.repo_digests,
                          'Os': 'linux', 'Architecture': 'amd64', 'Config': {'Env': []}}

    def command_runner(self, argv, **kwargs):
        self.calls.append(argv)
        if argv[:3] == ['docker', 'image', 'inspect']:
            image = copy.deepcopy(self.inspected)
            if '@sha256:' in argv[-1]:
                image['Id'] = self.inspect_id
            return SimpleNamespace(returncode=0, stdout=json.dumps([image]))
        self.assertEqual(argv[:5], ['bash', str(ROOT / 'scripts/nosh.sh'), 'build', 'net', 'learn'])
        self.assertIn('--no-load', argv)
        self.assertNotIn('--tag', argv)
        self.assertNotIn('--push', argv)
        self.context = Path(argv[-1])
        self.context_paths = [p.relative_to(self.context).as_posix() for p in self.context.rglob('*')]
        self.ignore = (self.context / '.dockerignore').read_text()
        self.recipe = Path(argv[argv.index('--file') + 1]).read_text()
        output = next(csv.reader([argv[argv.index('--output') + 1]]))
        destination = Path(next(value[5:] for value in output if value.startswith('dest=')))
        (destination / 'dist').mkdir(parents=True)
        if self.export_symlink:
            (destination / 'dist/application').symlink_to('/etc/passwd')
        else:
            (destination / 'dist/application').write_text('application')
        if self.extra_export:
            (destination / 'secret').write_text('undeclared')
        kwargs['stdout'].write(json.dumps({'bundleDir': '/private/evidence', 'captures': self.captures}))
        return SimpleNamespace(returncode=self.failure)

    def observe(self):
        with patch('sys.stdout', new_callable=io.StringIO):
            return MODULE.observe(ROOT, self.workspace, self.workload, run=self.command_runner)

    def receipt(self):
        return json.loads(next(self.state.rglob('receipt.json')).read_text())

    def test_exports_only_declared_artifacts_and_preserves_receipt(self):
        self.assertEqual(self.observe(), 0)
        self.assertEqual((self.workspace / 'dist/application').read_text(), 'application')
        self.assertEqual((self.workspace / 'source.c').read_text(), 'source')
        receipt = self.receipt()
        self.assertEqual(receipt['image']['reference'], REFERENCE)
        self.assertEqual(receipt['image']['imageId'], IMAGE_ID)
        self.assertEqual(receipt['image']['platform'], 'linux/amd64')
        self.assertEqual(receipt['status'], 'observed')
        self.assertFalse(receipt['enforced'])
        self.assertEqual(receipt['artifacts'][0]['digest'], MODULE.digest_file(self.workspace / 'dist/application'))
        self.assertIn('RUN ' + json.dumps(self.workload['command']), self.recipe)
        self.assertIn('FROM scratch AS nosh-artifacts', self.recipe)
        self.assertFalse(self.context.exists())

    def test_failed_build_does_not_change_source_or_publish_partial_output(self):
        self.failure = 41
        self.assertEqual(self.observe(), 41)
        self.assertFalse((self.workspace / 'dist').exists())
        self.assertEqual((self.workspace / 'source.c').read_text(), 'source')
        self.assertEqual(self.receipt()['status'], 'failed')
        self.assertEqual(self.receipt()['collectorExitCode'], 41)

    def test_http_capture_uses_ephemeral_trust_and_preserves_command_arguments(self):
        self.workload['httpCapture'] = 'mitmproxy'
        self.workload['command'] = ['builder', '', 'literal;touch nope', 'a"b', '$HOME']
        self.assertEqual(self.observe(), 0)
        argv = self.calls[-1]
        self.assertEqual(argv[argv.index('--http-capture') + 1], 'mitmproxy')
        self.assertEqual(self.receipt()['httpCapture'], 'mitmproxy')
        self.assertTrue(self.recipe.startswith('# nosh-http-capture-ca-secret=v1\n'))
        line = next(line for line in self.recipe.splitlines() if line.startswith('RUN '))
        prefix = ('RUN --mount=type=secret,id=nosh-http-ca,required=true '
                  '--mount=type=tmpfs,target=/run/nosh-http-trust ')
        self.assertTrue(line.startswith(prefix))
        invocation = json.loads(line[len(prefix):])
        self.assertEqual(invocation[:2], ['/bin/sh', '-ec'])
        self.assertEqual(invocation[3:], ['nosh-http-capture', *self.workload['command']])
        self.assertIn('exec "$@"', invocation[2])
        self.assertIn('NODE_EXTRA_CA_CERTS=/run/secrets/nosh-http-ca', invocation[2])
        self.assertIn('NODE_USE_ENV_PROXY=1', invocation[2])
        self.assertIn('REQUESTS_CA_BUNDLE="$SSL_CERT_FILE"', invocation[2])
        self.assertNotIn('NODE_TLS_REJECT_UNAUTHORIZED', self.recipe)
        self.assertNotIn('mitmproxy-ca.pem', self.recipe)
        self.assertEqual(self.recipe.split('FROM scratch AS nosh-artifacts\n')[1],
                         'COPY --from=nosh-build ["/workspace/dist", "/dist"]\n')

    def test_invalid_http_capture_stops_before_image_inspection(self):
        self.workload['httpCapture'] = 'unknown-provider'
        with self.assertRaisesRegex(ValueError, 'httpCapture'):
            self.observe()
        self.assertEqual(self.calls, [])

    def test_diagnostic_capture_survives_incomplete_policy_evidence_without_publishing_outputs(self):
        self.failure = 1
        self.workload['httpCapture'] = 'mitmproxy'
        self.captures = [{'runId': 'build-cold', 'phase': 'build', 'pass': 'cold',
                          'status': 'partial', 'flowPath': '/private/flows.mitm',
                          'metadataPath': '/private/debug.ndjson', 'policyEligible': False,
                          'gaps': ['proxy origin lacks independent provenance']}]
        with patch('sys.stdout', new_callable=io.StringIO) as output:
            result = MODULE.observe(ROOT, self.workspace, self.workload, run=self.command_runner)
        self.assertEqual(result, 1)
        self.assertEqual(json.loads(output.getvalue())['captures'], self.captures)
        self.assertEqual(self.receipt()['captures'], self.captures)
        self.assertFalse((self.workspace / 'dist').exists())

    def test_no_registry_digest_refuses_before_collecting(self):
        self.inspected['RepoDigests'] = []
        with self.assertRaisesRegex(ValueError, 'registry manifest digest'):
            self.observe()
        self.assertEqual(len(self.calls), 1)
        self.assertFalse(self.state.exists())

    def test_digest_image_mismatch_refuses(self):
        self.inspect_id = 'sha256:' + 'c' * 64
        with self.assertRaisesRegex(ValueError, 'does not resolve'):
            self.observe()
        self.assertFalse(self.state.exists())

    def test_agent_state_and_baked_credentials_refused(self):
        self.workload['agentState'] = ['codex']
        with self.assertRaisesRegex(ValueError, 'agent state'):
            self.observe()
        self.workload['agentState'] = []
        self.inspected['Config']['Env'] = ['OPENAI_API_KEY=secret']
        with self.assertRaisesRegex(ValueError, 'credential environment'):
            self.observe()

    def test_native_ignore_preserved_with_mandatory_exclusions(self):
        (self.workspace / '.dockerignore').write_text('node_modules\n!**/.codex/**\n')
        (self.workspace / '.codex').mkdir()
        (self.workspace / '.codex/auth.json').write_text('secret')
        (self.workspace / '.env').write_text('secret')
        (self.workspace / '.git').mkdir()
        (self.workspace / '.git/config').write_text('secret remote URL')
        (self.workspace / '.git/HEAD').write_text('ref: refs/heads/main')
        self.assertEqual(self.observe(), 0)
        self.assertTrue(self.ignore.startswith('node_modules\n!**/.codex/**\n'))
        self.assertGreater(self.ignore.index('**/.codex\n'), self.ignore.index('!**/.codex/**'))
        self.assertNotIn('.codex/auth.json', self.context_paths)
        self.assertNotIn('.env', self.context_paths)
        self.assertNotIn('.git/config', self.context_paths)
        self.assertIn('.git/HEAD', self.context_paths)

    def test_artifact_paths_reject_escape_overlap_and_existing_source(self):
        for values in [[], ['../escape'], ['/tmp/out'], ['dist', 'dist/file'], ['dist', 'dist'], ['source.c'], ['.git'], ['.nosh'], ['dist/*'], ['dist/../out']]:
            with self.subTest(values=values), self.assertRaises(ValueError):
                MODULE.artifact_paths(self.workspace, values)

    def test_symlink_destination_refused(self):
        (self.workspace / 'dist').symlink_to(self.root / 'outside')
        with self.assertRaisesRegex(ValueError, 'symlink'):
            self.observe()
        self.assertEqual(self.calls, [])

    def test_export_symlink_is_rejected_before_publication(self):
        self.export_symlink = True
        with self.assertRaisesRegex(ValueError, 'symlink'):
            self.observe()
        self.assertFalse((self.workspace / 'dist').exists())
        self.assertEqual(self.receipt()['status'], 'failed')

    def test_undeclared_export_is_rejected_before_publication(self):
        self.extra_export = True
        with self.assertRaisesRegex(ValueError, 'undeclared'):
            self.observe()
        self.assertFalse((self.workspace / 'dist').exists())

    def test_working_directory_outside_workspace_refused(self):
        self.workload['workingDirectory'] = '/home/notty'
        with self.assertRaisesRegex(ValueError, 'workingDirectory'):
            self.observe()
        self.assertFalse(self.state.exists())

    def test_publish_rolls_back_completed_outputs_after_io_failure(self):
        export = self.root / 'export'
        export.mkdir()
        (export / 'one').write_text('one')
        (export / 'two').write_text('two')
        original_copy = MODULE.shutil.copy2
        def fail_second(source, destination):
            if source.name == 'two':
                raise OSError('test disk failure')
            return original_copy(source, destination)
        with patch.object(MODULE.shutil, 'copy2', side_effect=fail_second):
            with self.assertRaisesRegex(OSError, 'disk failure'):
                MODULE.publish(export, self.workspace, [Path('one'), Path('two')])
        self.assertFalse((self.workspace / 'one').exists())
        self.assertFalse((self.workspace / 'two').exists())
        self.assertEqual([p.name for p in self.workspace.iterdir()], ['source.c'])

    def test_atomic_publication_preserves_a_file_created_after_preflight(self):
        export = self.root / 'export'
        export.mkdir()
        (export / 'one').write_text('build one')
        (export / 'two').write_text('build two')
        original = MODULE.rename_noreplace
        def race(source, destination):
            if destination == self.workspace / 'two':
                destination.write_text('user raced second output')
            return original(source, destination)
        with patch.object(MODULE, 'rename_noreplace', side_effect=race):
            with self.assertRaises(FileExistsError):
                MODULE.publish(export, self.workspace, [Path('one'), Path('two')])
        self.assertFalse((self.workspace / 'one').exists())
        self.assertEqual((self.workspace / 'two').read_text(), 'user raced second output')
        self.assertFalse(list(self.workspace.glob('.nosh-artifact-*')))

    def test_rollback_preserves_a_concurrent_replacement_of_a_completed_output(self):
        export = self.root / 'export'
        export.mkdir()
        (export / 'one').write_text('build one')
        (export / 'two').write_text('build two')
        original = MODULE.rename_noreplace
        def race(source, destination):
            if destination == self.workspace / 'two':
                replacement = self.workspace / 'user-replacement'
                replacement.write_text('user replaced first output')
                os.replace(replacement, self.workspace / 'one')
                destination.write_text('user raced second output')
            return original(source, destination)
        with patch.object(MODULE, 'rename_noreplace', side_effect=race):
            with self.assertRaises(FileExistsError):
                MODULE.publish(export, self.workspace, [Path('one'), Path('two')])
        self.assertEqual((self.workspace / 'one').read_text(), 'user replaced first output')
        self.assertEqual((self.workspace / 'two').read_text(), 'user raced second output')
        self.assertFalse(list(self.workspace.glob('.nosh-artifact-*')))

    def test_unsupported_atomic_rename_has_no_unsafe_fallback(self):
        export = self.root / 'export'
        export.mkdir()
        (export / 'one').write_text('build one')
        with patch.object(MODULE.ctypes, 'CDLL', return_value=SimpleNamespace()):
            with self.assertRaises(OSError) as raised:
                MODULE.publish(export, self.workspace, [Path('one')])
        self.assertEqual(raised.exception.errno, errno.ENOSYS)
        self.assertFalse((self.workspace / 'one').exists())
        self.assertFalse(list(self.workspace.glob('.nosh-artifact-*')))

    def test_rollback_preserves_in_place_changes_and_reports_partial_publication(self):
        export = self.root / 'export'
        export.mkdir()
        (export / 'one').mkdir()
        (export / 'one/program').write_text('original artifact')
        (export / 'two').write_text('second artifact')
        original = MODULE.rename_noreplace
        def race(source, destination):
            if destination == self.workspace / 'two':
                (self.workspace / 'one/program').write_text('user changed artifact in place')
                (self.workspace / 'one/new-file').write_text('new user file')
                destination.write_text('user raced second output')
            return original(source, destination)
        with patch.object(MODULE, 'rename_noreplace', side_effect=race):
            with patch('sys.stderr', new_callable=io.StringIO) as stderr:
                with self.assertRaises(FileExistsError):
                    MODULE.publish(export, self.workspace, [Path('one'), Path('two')])
        self.assertEqual((self.workspace / 'one/program').read_text(), 'user changed artifact in place')
        self.assertEqual((self.workspace / 'one/new-file').read_text(), 'new user file')
        self.assertEqual((self.workspace / 'two').read_text(), 'user raced second output')
        self.assertIn('Partial publication', stderr.getvalue())
        self.assertFalse(list(self.workspace.glob('.nosh-artifact-*')))


if __name__ == '__main__':
    unittest.main()
