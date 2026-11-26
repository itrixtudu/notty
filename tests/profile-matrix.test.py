"""Deterministic checks; run only through the repository's container test suite."""
import contextlib
import copy
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts/profile-matrix'))
import common
import diagnostics
import gateway
import matrix
import worker

COMMIT = 'a' * 40


def complete_report(manifest):
    checks = []
    for case in manifest['cases']:
        for suffix in ['build', *manifest['toolModes'], 'gateway']:
            checks.append({'name': case['id'] + '-' + suffix, 'status': 'passed'})
    return {'manifest': manifest, 'status': 'passed', 'checks': checks}


class ManifestTests(unittest.TestCase):
    def test_expanded_catalog_preserves_the_reviewed_matrix_and_requires_its_features(self):
        catalog = json.loads((ROOT / 'config/nosh-capabilities.json').read_text())
        features = [item['id'] for item in catalog['capabilities']]
        expected = common.make_manifest(COMMIT, 42, 1, ['zig', 'durdraw'])
        self.assertEqual(common.make_manifest(COMMIT, 42, 1, features), expected)
        self.assertEqual(common.make_manifest(COMMIT, 42, 1, list(reversed(features))), expected)
        for invalid in (['zig'], ['durdraw'], ['zig', 'durdraw', 'zig']):
            with self.subTest(features=invalid), self.assertRaises(common.Error):
                common.make_manifest(COMMIT, 42, 1, invalid)

    def test_replay_covers_every_combination_and_build_each_round(self):
        manifest = common.make_manifest(COMMIT, 42, 3, ['zig', 'durdraw'])
        self.assertEqual(manifest, common.make_manifest(COMMIT, 42, 3, ['zig', 'durdraw']))
        self.assertEqual(common.validate_manifest(manifest), manifest)
        self.assertEqual(len({case['id'] for case in manifest['cases']}), 24)
        for iteration in range(1, 4):
            actual = {(tuple(case['capabilities']), case['build']) for case in manifest['cases'] if case['round'] == iteration}
            self.assertEqual(actual, {(features, build) for features in [(), ('zig',), ('durdraw',), ('zig', 'durdraw')]
                                     for build in ('ordinary', 'net-learn')})

    def test_changed_manifest_cannot_silently_reduce_coverage(self):
        original = common.make_manifest(COMMIT, 42, 1, ['zig', 'durdraw'])
        for field, value in [('seed', -1), ('rounds', 0), ('commit', '../HEAD'),
                             ('cases', original['cases'][:-1]), ('toolModes', ['unapplied']),
                             ('networkModes', ['learn'])]:
            changed = {**original, field: value}
            with self.subTest(field=field), self.assertRaises(common.Error):
                common.validate_manifest(changed)

    def test_report_requires_exact_manifest_and_every_case(self):
        manifest = common.make_manifest(COMMIT, 42, 1, ['zig', 'durdraw'])
        original = complete_report(manifest)
        self.assertEqual(common.validate_worker_report(original, manifest), original)
        mutations = [lambda r: r['checks'].pop(),
                     lambda r: r['checks'].append(r['checks'][0]),
                     lambda r: r['checks'][0].update(status='blocked'),
                     lambda r: r['manifest'].update(seed=43),
                     lambda r: r.update(status='running')]
        for change in mutations:
            value = copy.deepcopy(original)
            change(value)
            with self.assertRaises(common.Error):
                common.validate_worker_report(value, manifest)

    def test_status_never_turns_blocked_or_unfinished_into_pass(self):
        for statuses, expected in [([], ('blocked', 2)), (['passed'], ('passed', 0)),
                                   (['passed', 'blocked'], ('blocked', 2)),
                                   (['blocked', 'failed'], ('failed', 1)),
                                   (['running'], ('failed', 1)), (['skipped'], ('blocked', 2))]:
            self.assertEqual(common.outcome(statuses), expected)


class ProbeTests(unittest.TestCase):
    def test_timeout_requires_drop_and_destination_evidence(self):
        gateway.assert_probe('deny', 28, '', '198.18.0.2', 1, 1, 10, 12)
        for code, before, after, drops in [(0, 1, 1, 12), (127, 1, 1, 12), (28, 1, 2, 12), (28, 1, 1, 10)]:
            with self.assertRaises(common.Error):
                gateway.assert_probe('deny', code, '', '198.18.0.2', before, after, 10, drops)

    def test_allowed_request_requires_correct_body_and_counter(self):
        gateway.assert_probe('allow', 0, '198.18.0.1\n', '198.18.0.1', 1, 2)
        for body, count in [('wrong', 2), ('198.18.0.1', 1)]:
            with self.assertRaises(common.Error):
                gateway.assert_probe('allow', 0, body, '198.18.0.1', 1, count)

    def test_only_actual_drop_counters_count(self):
        saved = '[100:1000] -A NG_1 -j ACCEPT\n[3:180] -A NG_1 -j DROP\n[2:120] -A NQ_1 -j REJECT\n'
        self.assertEqual(gateway.drop_count(saved), 5)
        self.assertEqual(gateway.drop_count('*filter\nCOMMIT\n'), 0)

    def test_successful_build_without_complete_evidence_fails(self):
        value = {'mode': 'build-net-learn', 'status': 0, 'manifest': {'complete': True},
                 'passes': [{'status': 0, 'evidenceComplete': True, 'buildSucceeded': True}]}
        self.assertTrue(worker.build_complete(value))
        for field in ('evidenceComplete', 'buildSucceeded', 'status'):
            changed = copy.deepcopy(value)
            changed['passes'][0][field] = 1 if field == 'status' else False
            self.assertFalse(worker.build_complete(changed))
        self.assertFalse(worker.build_complete({**value, 'passes': []}))
        self.assertFalse(worker.build_complete({**value, 'manifest': {'complete': False}}))


class OrchestrationTests(unittest.TestCase):
    def test_gateway_actuator_uses_installed_prefix_inside_disposable_namespace(self):
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            fixture = gateway.Gateway(ROOT, directory, directory, 'fixture-image')
            with patch.object(fixture, 'run') as run:
                fixture.actuator('apply')
            command = run.call_args.args[0]
            self.assertEqual(command[:6], ['ip', 'netns', 'exec', fixture.gateway,
                                           '/opt/notty/bin/nosh-gateway', 'apply'])
            self.assertTrue(run.call_args.kwargs['root'])
            self.assertEqual(command[-1], '--yes')

    def test_gateway_cleanup_continues_after_diagnostic_timeout_and_removes_keys(self):
        calls = []

        def execute(argv, **kwargs):
            calls.append(argv)
            if 'journalctl' in argv:
                raise subprocess.TimeoutExpired(argv, 120)
            return subprocess.CompletedProcess(argv, 1 if 'test' in argv else 0, '', '')

        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            fixture = gateway.Gateway(ROOT, directory, directory, 'fixture-image')
            for role in ('review-key', 'deployment-key'):
                (fixture.policy / role).mkdir()
                (fixture.policy / role / 'private.pem').write_text('fixture')
            with patch.object(gateway.subprocess, 'run', side_effect=execute), \
                    self.assertRaisesRegex(common.Error, 'cleanup failed'):
                fixture.cleanup()
            self.assertTrue(any('systemctl' in argv and 'stop' in argv for argv in calls))
            self.assertTrue(any('docker' in argv and 'rm' in argv for argv in calls))
            self.assertFalse((fixture.policy / 'review-key').exists())
            self.assertFalse((fixture.policy / 'deployment-key').exists())
            self.assertFalse(json.loads((fixture.output / 'cleanup.json').read_text())['complete'])

    def test_native_interruption_still_removes_owned_resources(self):
        manifest = common.make_manifest(COMMIT, 42, 1, ['zig', 'durdraw'])
        calls, owner = [], {}

        def execute(argv, *args, **kwargs):
            calls.append(list(map(str, argv)))
            if '--label' in argv:
                owner['label'] = argv[argv.index('--label') + 1].split('=', 1)[1]
            if argv[:2] == ['docker', 'cp'] and ':/home/noshqemu/results' in str(argv[2]):
                raise OSError(28, 'No space left on device')
            if argv[:3] == ['docker', 'exec', '--user'] and 'install' in argv:
                raise KeyboardInterrupt()
            if argv[0] == 'docker' and len(argv) > 2 and argv[2] == 'inspect':
                return subprocess.CompletedProcess(argv, 0, json.dumps([{
                    'Config': {'Labels': {'io.notty.profile-matrix.run': owner['label']}},
                    'Labels': {'io.notty.profile-matrix.run': owner['label']}}]).encode(), b'')
            return subprocess.CompletedProcess(argv, 0, b'', b'')

        with tempfile.TemporaryDirectory() as directory, \
                patch.object(matrix.qemu, 'prepare_git_bundle'), \
                patch.object(matrix.qemu, 'git', return_value=(ROOT / 'config/qemu-test.json').read_text()), \
                patch.object(matrix.qemu, 'run_command', side_effect=execute), \
                patch.object(matrix.subprocess, 'run', return_value=subprocess.CompletedProcess([], 0)), \
                contextlib.redirect_stdout(io.StringIO()):
            args = matrix.arguments(['run', '--backend', 'docker'])
            with self.assertRaises(KeyboardInterrupt):
                matrix.docker_pass(args, manifest, Path(directory) / 'docker')
        removals = [call[1] for call in calls if len(call) > 2 and call[0] == 'docker' and call[2] == 'rm']
        self.assertEqual(removals, ['container', 'network', 'volume', 'volume', 'image'])
        launch = next(call for call in calls if call[:2] == ['docker', 'run'])
        self.assertIn('--cgroupns', launch)
        self.assertEqual(launch[launch.index('--memory') + 1], '4g')
        self.assertNotIn('/sys/fs/cgroup', ' '.join(launch))
        self.assertNotIn('/var/run/docker.sock', ' '.join(launch))
        mounts = [launch[index + 1] for index, value in enumerate(launch) if value == '--mount']
        self.assertEqual({mount.split('dst=')[1] for mount in mounts},
                         {'/var/lib/docker', '/var/lib/containerd'})
        volume_names = [mount.split('src=')[1].split(',')[0] for mount in mounts]
        self.assertEqual(len(set(volume_names)), 2)
        removed_volumes = [call[-1] for call in calls if call[:3] == ['docker', 'volume', 'rm']]
        self.assertEqual(set(removed_volumes), set(volume_names))

    def test_native_cleanup_refuses_foreign_labels(self):
        manifest = common.make_manifest(COMMIT, 42, 1, ['zig', 'durdraw'])
        calls = []

        def execute(argv, *args, **kwargs):
            calls.append(argv)
            if argv[:2] == ['docker', 'build']:
                raise matrix.Error('build failed')
            if len(argv) > 2 and argv[2] == 'inspect':
                return subprocess.CompletedProcess(argv, 0, b'[{"Labels":{"io.notty.profile-matrix.run":"foreign"}}]', b'')
            return subprocess.CompletedProcess(argv, 0, b'', b'')

        with tempfile.TemporaryDirectory() as directory, patch.object(matrix.qemu, 'prepare_git_bundle'), \
                patch.object(matrix.qemu, 'git', return_value=(ROOT / 'config/qemu-test.json').read_text()), \
                patch.object(matrix.qemu, 'run_command', side_effect=execute), contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaisesRegex(matrix.Error, 'build failed'):
                matrix.docker_pass(matrix.arguments(['run']), manifest, Path(directory) / 'docker')
            receipt = json.loads((Path(directory) / 'docker/cleanup.json').read_text())
            self.assertTrue(all('refused unowned' in error for error in receipt['errors']))
            self.assertEqual(len(receipt['errors']), 5)
        self.assertFalse(any(len(call) > 2 and call[2] == 'rm' for call in calls))

    def test_native_export_failure_keeps_failure_exit_code_and_diagnostics(self):
        manifest = common.make_manifest(COMMIT, 42, 1, ['zig', 'durdraw'])
        owner = {}

        def execute(argv, *args, **kwargs):
            if '--label' in argv:
                owner['label'] = argv[argv.index('--label') + 1].split('=', 1)[1]
            if argv[:2] == ['docker', 'cp'] and ':/home/noshqemu/results' in str(argv[2]):
                raise matrix.Error('export exited 2', 2, kwargs['log_path'], 2)
            if len(argv) > 2 and argv[2] == 'inspect':
                return subprocess.CompletedProcess(argv, 0, json.dumps([{
                    'Labels': {'io.notty.profile-matrix.run': owner['label']}}]).encode(), b'')
            return subprocess.CompletedProcess(argv, 0, b'', b'')

        with tempfile.TemporaryDirectory() as directory, \
                patch.object(matrix.qemu, 'prepare_git_bundle'), \
                patch.object(matrix.qemu, 'git', return_value=(ROOT / 'config/qemu-test.json').read_text()), \
                patch.object(matrix.qemu, 'run_command', side_effect=execute), \
                patch.object(matrix.subprocess, 'run', return_value=subprocess.CompletedProcess([], 0)), \
                contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaises(matrix.Error) as raised:
                matrix.docker_pass(matrix.arguments(['run']), manifest, Path(directory) / 'docker')
            self.assertEqual(raised.exception.status, 1)
            self.assertEqual(raised.exception.exit_code, 2)
            self.assertEqual(raised.exception.stage, 'export')
            receipt = json.loads((Path(directory) / 'docker/cleanup.json').read_text())
            self.assertEqual(receipt, {'errors': [], 'exportErrors': ['export exited 2']})

    def test_real_synthetic_history_review_is_accepted_by_authority_without_execution(self):
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            history, work, report = directory / 'history', directory / 'work', directory / 'report'
            (history / 'sessions').mkdir(parents=True)
            work.mkdir()
            marker = work / 'MUST_NOT_EXECUTE'
            events = [{'type': 'session_meta', 'payload': {'id': 'fixture', 'cwd': str(work)}},
                      {'type': 'response_item', 'payload': {'type': 'function_call', 'call_id': 'fixture',
                       'name': 'exec_command', 'arguments': json.dumps({'cmd': f'touch {marker}', 'workdir': str(work)})}}]
            (history / 'sessions/fixture.jsonl').write_text(''.join(json.dumps(event) + '\n' for event in events))
            scan = subprocess.run(['python3', '-B', str(ROOT / 'scripts/audit-codex-tools.py'), '--init',
                                   '--scope', 'directory', '--codex-home', str(history), '--output-dir', str(report),
                                   '--workdir', str(work), '--request-details', 'none', '--no-prompt'],
                                  capture_output=True, text=True, timeout=10)
            self.assertEqual(scan.returncode, 0, scan.stderr)
            reviewed = subprocess.run(['node', str(ROOT / 'scripts/profile-matrix/tool-review.mjs'),
                                       str(report), str(work), 'implementation'], capture_output=True, text=True,
                                      env={**os.environ, 'NOSH_MATRIX_APP_ROOT': str(ROOT)}, timeout=10)
            self.assertEqual(reviewed.returncode, 0, reviewed.stderr)
            digest = json.loads(reviewed.stdout)['policyDigest']
            checked = subprocess.run(['python3', '-B', str(ROOT / 'scripts/nosh-tool-policy.py'), 'check',
                                      '--workdir', str(work), '--review', str(report), '--policy-digest', digest],
                                     capture_output=True, text=True, timeout=10)
            self.assertEqual(checked.returncode, 0, checked.stderr)
            self.assertFalse(marker.exists())

    def test_qemu_matrix_requires_manifest_but_not_upgrade_baseline(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            matrix.qemu.parse_args(['run', '--suite', 'matrix'])
        args = matrix.qemu.parse_args(['run', '--suite', 'matrix', '--matrix-manifest', '/tmp/cases.json'])
        self.assertIsNone(args.baseline_ref)
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            matrix.qemu.parse_args(['run', '--suite', 'smoke', '--matrix-manifest', '/tmp/cases.json'])

    def test_qemu_storage_options_reach_the_vm_harness(self):
        manifest = common.make_manifest(COMMIT, 42, 1, ['zig', 'durdraw'])
        self.assertEqual(matrix.arguments(['run']).qemu_memory_mib, 4096)
        self.assertEqual(matrix.qemu.parse_args(['run']).memory_mib, 4096)
        args = matrix.arguments(['run', '--qemu-runtime-dir', '/large/vms', '--qemu-disk-gib', '96',
                                 '--qemu-memory-mib', '3072', '--accel', 'tcg', '--timeout', '123'])
        with patch.object(matrix.qemu, 'run_command', side_effect=matrix.Error('fixture stop')) as run, \
                self.assertRaisesRegex(matrix.Error, 'fixture stop'):
            matrix.qemu_pass(args, manifest, Path('/reports/qemu'))
        command = run.call_args.args[0]
        self.assertEqual(command[command.index('--runtime-dir') + 1], '/large/vms')
        self.assertEqual(command[command.index('--disk-gib') + 1], '96')
        self.assertEqual(command[command.index('--memory-mib') + 1], '3072')
        # Exercise the receiving parser, rather than only matching string flags.
        received = matrix.qemu.parse_args(command[2:])
        self.assertEqual(received.runtime_dir, Path('/large/vms'))
        self.assertEqual((received.disk_gib, received.memory_mib, received.timeout), (96, 3072, 123))
        self.assertEqual(received.accel, 'tcg')
        self.assertEqual(received.suite, 'matrix')
        self.assertEqual(received.ref, COMMIT)

    def test_guest_action_passes_case_timeout_and_scales_whole_matrix_deadline(self):
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            manifest = common.make_manifest(COMMIT, 42, 1, ['zig', 'durdraw'])
            common.write_json(directory / 'manifest.json', manifest)
            args = matrix.qemu.parse_args(['run', '--suite', 'matrix', '--timeout', '123',
                                           '--matrix-manifest', str(directory / 'manifest.json')])
            guest = matrix.qemu.Guest(args, {}, directory, directory)
            with patch.object(guest, 'ssh') as ssh, contextlib.redirect_stdout(io.StringIO()):
                guest.action('matrix')
            self.assertIn('NOSH_MATRIX_TIMEOUT=123', ssh.call_args.args[0])
            self.assertEqual(ssh.call_args.kwargs['timeout'], 123 * (8 * 6 + 1))

    def test_blocked_docker_does_not_skip_qemu_or_report_success(self):
        with tempfile.TemporaryDirectory() as directory, \
                patch.object(matrix.qemu, 'git', side_effect=[COMMIT, json.dumps({'capabilities': [{'id': 'zig'}, {'id': 'durdraw'}]})]), \
                patch.object(matrix, 'doctor', side_effect=[{'status': 'blocked', 'checks': {'docker': False}},
                                                          {'status': 'ready', 'checks': {'qemu': True}}]), \
                patch.object(matrix, 'docker_pass') as docker, patch.object(matrix, 'qemu_pass') as vm, \
                contextlib.redirect_stdout(io.StringIO()):
            code = matrix.main(['run', '--seed', '42', '--output-dir', directory])
            self.assertEqual(code, 2)
            docker.assert_not_called()
            vm.assert_called_once()
            report = json.loads(next(Path(directory).glob('*/report.json')).read_text())
            self.assertEqual([item['status'] for item in report['backends']], ['blocked', 'passed'])

    def test_worker_timeout_terminates_its_process_group(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(worker.subprocess, 'Popen') as popen, \
                patch.object(worker.os, 'killpg') as kill:
            process = popen.return_value
            process.pid = 12345
            process.wait.side_effect = [subprocess.TimeoutExpired('fixture', 1), 0, 0]
            with self.assertRaises(subprocess.TimeoutExpired):
                worker.run_command(['fixture'], 1, Path(directory) / 'log')
            self.assertEqual([call.args[0] for call in kill.call_args_list], [12345, 12345])
            self.assertTrue(popen.call_args.kwargs['start_new_session'])


class DiagnosticTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='matrix reports with spaces ')
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.manifest = common.make_manifest(COMMIT, 42, 1, ['zig', 'durdraw'])

    def export(self, backend='qemu', layout='guest-failure', checks=None):
        parent = self.root / backend
        if backend == 'qemu':
            parent /= 'fixture-run'
            parent.mkdir(parents=True, exist_ok=True)
            common.write_json(parent / 'report.json', {'stages': [
                {'name': 'matrix', 'status': 'failed', 'error': 'ssh exited 1'}]})
        path = parent / layout / COMMIT / 'matrix'
        path.mkdir(parents=True, exist_ok=True)
        common.write_json(path / 'report.json', {'manifest': self.manifest,
                                                'checks': checks or [], 'status': 'failed'})
        return path

    def entry(self, backend='qemu'):
        return {'backend': backend, 'status': 'failed', 'error': 'wrapper exited 1',
                'prerequisites': {'status': 'ready'}}

    def test_four_failures_survive_both_backends_and_duplicate_qemu_exports(self):
        first, second = self.manifest['cases'][:2]
        checks = [{'name': first['id'] + '-build', 'status': 'passed'}]
        messages = ['nosh-egress exited during startup: status 1',
                    "Cannot find package 'acorn'", "Cannot find package 'acorn'",
                    '/usr/bin/env: node: No such file or directory']
        names = [first['id'] + '-' + mode for mode in self.manifest['toolModes']]
        names.append(second['id'] + '-build')
        for name, code in zip(names, (137, 1, 1, 127)):
            # Old report entries have no explicit exitCode/log fields.
            checks.append({'name': name, 'status': 'failed', 'error': f'exit {code}; see {name}.log'})
        for backend, layout in [('docker', 'guest'), ('qemu', 'guest'), ('qemu', 'guest-failure')]:
            with self.subTest(backend=backend, layout=layout):
                path = self.export(backend, layout, checks)
                for name, message in zip(names, messages):
                    (path / (name + '.log')).write_text(message + '\n')
                entry = self.entry(backend)
                diagnostics.collect(entry, self.manifest, self.root)
                self.assertEqual([f['name'] for f in entry['failures']], names)
                self.assertEqual(entry['counts']['failed'], 4)
                self.assertEqual(entry['counts']['passed'], 1)
                self.assertEqual(entry['counts']['notRun'], 35)
                for failure, message in zip(entry['failures'], messages):
                    self.assertEqual(failure['excerpt'], message)
                    self.assertTrue(Path(failure['log']).is_file())
                    self.assertTrue(Path(failure['log']).is_relative_to(path))
                summary = diagnostics.summary({'manifest': self.manifest, 'status': 'failed',
                                               'backends': [entry]}, self.root)
                for name, message in zip(names, messages):
                    self.assertIn(name + ': failed', summary)
                    self.assertIn(message, summary)

    def test_main_prints_and_saves_same_diagnostics_without_changing_exit_status(self):
        name = self.manifest['cases'][0]['id'] + '-build'

        def failed_pass(args, manifest, directory):
            self.root = directory.parent
            path = self.export(checks=[{'name': name, 'status': 'failed', 'exitCode': 127,
                                       'error': 'exit 127', 'log': name + '.log'}])
            (path / (name + '.log')).write_text('node: No such file or directory\n')
            raise matrix.Error('bash exited 1', exit_code=1)

        output = io.StringIO()
        with patch.object(matrix.qemu, 'git', side_effect=[COMMIT, json.dumps({
                'capabilities': [{'id': 'zig'}, {'id': 'durdraw'}]})]), \
                patch.object(matrix, 'doctor', return_value={'status': 'ready'}), \
                patch.object(matrix, 'qemu_pass', side_effect=failed_pass), contextlib.redirect_stdout(output):
            code = matrix.main(['run', '--backend', 'qemu', '--seed', '42', '--output-dir', str(self.root)])
        self.assertEqual(code, 1)
        saved = (self.root / 'summary.txt').read_text()
        self.assertTrue(output.getvalue().endswith(saved))
        self.assertIn('node: No such file or directory', saved)
        self.assertIn('(exit 127)', saved)
        report = json.loads((self.root / 'report.json').read_text())
        self.assertEqual(report['backends'][0]['failures'][0]['name'], name)
        self.assertEqual(report['backends'][0]['error'], 'bash exited 1')

    def test_missing_malformed_or_wrong_manifest_worker_report_uses_stage_log(self):
        for kind in ('missing', 'malformed', 'mismatch', 'invalid-checks'):
            with self.subTest(kind=kind):
                path = self.export()
                report = path / 'report.json'
                if kind == 'missing':
                    report.unlink()
                elif kind == 'malformed':
                    report.write_text('{')
                else:
                    common.write_json(report, {'manifest': {} if kind == 'mismatch' else self.manifest,
                                               'checks': None})
                stage_log = self.root / 'qemu/fixture-run/matrix-candidate.log'
                stage_log.write_text('worker failed before it could write results\n')
                entry = self.entry()
                diagnostics.collect(entry, self.manifest, self.root)
                self.assertEqual(entry['failures'][0]['name'], 'matrix')
                self.assertIn('worker failed', entry['failures'][0]['excerpt'])
                self.assertTrue(entry['diagnosticErrors'])

    def test_early_failure_retains_wrapper_diagnostics_and_missing_log_notice(self):
        entry = self.entry()
        diagnostics.collect(entry, self.manifest, self.root)
        self.assertEqual(entry['failures'][0]['error'], 'wrapper exited 1')
        self.assertIn('unavailable', entry['failures'][0]['logError'])
        (self.root / 'qemu.log').write_text('host prerequisites missing\n')
        diagnostics.collect(entry, self.manifest, self.root)
        self.assertEqual(entry['failures'][0]['excerpt'], 'host prerequisites missing')

    def test_excerpt_is_bounded_sanitized_and_handles_empty_missing_logs(self):
        path = self.root / 'failure.log'
        path.write_bytes(b'prefix' * 2000 + b'\n' + b'line\n' * 30
                         + b'\x1b[31mERROR\x1b[0m\x1b]0;title\x07\x00\n')
        result = diagnostics.log_excerpt(path)
        self.assertTrue(result['truncated'])
        self.assertLessEqual(len(result['excerpt'].splitlines()), 20)
        self.assertLessEqual(len(result['excerpt'].encode()), 4096)
        self.assertTrue(result['excerpt'].endswith('ERROR'))
        self.assertNotIn('\x1b', result['excerpt'])
        self.assertNotIn('title', result['excerpt'])
        path.write_bytes(b'\xff' * 5000)
        self.assertLessEqual(len(diagnostics.log_excerpt(path)['excerpt'].encode()), 4096)
        path.write_bytes(b'')
        self.assertEqual(diagnostics.log_excerpt(path)['logError'], 'log is empty')
        path.unlink()
        self.assertIn('unavailable', diagnostics.log_excerpt(path)['logError'])

    def test_log_paths_cannot_escape_evidence_directory(self):
        path = self.export()
        (self.root / 'private.log').write_text('must not be displayed')
        (path / 'link.log').symlink_to(self.root / 'private.log')
        for name in ('../../../../private.log', str(self.root / 'private.log'), 'link.log'):
            failure = diagnostics.failure_detail({'name': 'fixture', 'status': 'failed', 'log': name}, path)
            self.assertNotIn('excerpt', failure)
            self.assertIn('escapes', failure['logError'])

    def test_export_and_cleanup_errors_do_not_replace_failed_check(self):
        name = self.manifest['cases'][0]['id'] + '-build'
        self.export(checks=[{'name': name, 'status': 'failed', 'error': 'original failure'}])
        common.write_json(self.root / 'qemu/fixture-run/report.json', {
            'stages': [], 'exportError': 'copy failed', 'cleanupError': 'close failed'})
        entry = self.entry()
        diagnostics.collect(entry, self.manifest, self.root)
        self.assertEqual(entry['failures'][0]['error'], 'original failure')
        self.assertEqual(entry['diagnosticErrors'], ['exportError: copy failed', 'cleanupError: close failed'])

    def test_worker_records_command_metadata_and_emits_completion(self):
        harness = self.root / 'harness'
        harness.mkdir()
        common.write_json(harness / 'matrix-manifest.json', self.manifest)
        original_is_file = Path.is_file

        def is_file(path):
            return str(path) == '/etc/nosh-profile-matrix/disposable' or original_is_file(path)

        output = io.StringIO()
        with patch.object(worker, '__file__', str(harness / 'profile-matrix/worker.py')), \
                patch.object(sys, 'argv', ['worker', str(self.root / 'repo'), str(self.root / 'results')]), \
                patch.object(worker.subprocess, 'check_output', return_value=COMMIT), \
                patch.object(worker.os, 'getuid', return_value=1000), \
                patch.object(Path, 'home', return_value=Path('/home/noshqemu')), \
                patch.object(Path, 'is_file', is_file), \
                patch.object(worker, 'run_command', return_value=127), contextlib.redirect_stdout(output):
            self.assertEqual(worker.main(), 1)
        report = json.loads((self.root / 'results' / COMMIT / 'matrix/report.json').read_text())
        check = report['checks'][0]
        self.assertEqual(check['exitCode'], 127)
        self.assertEqual(check['log'], check['name'] + '.log')
        self.assertIn(f'profile-matrix: check {check["name"]}: running', output.getvalue())
        self.assertIn(f'profile-matrix: check {check["name"]}: failed (', output.getvalue())


if __name__ == '__main__':
    unittest.main()
