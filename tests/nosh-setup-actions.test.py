#!/usr/bin/env python3
"""Exercise setup workflows across planning and process execution."""

import copy
import hashlib
import importlib.util
import io
import json
import os
import runpy
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
import nosh.setup.actions as actions
import nosh.setup.model as model
class ActionTests(unittest.TestCase):
    def test_raw_launch_failure_gets_one_report_and_preserves_stream_options(self):
        from nosh.diagnostics import report_context
        kwargs_seen = []
        def run(argv, **kwargs):
            kwargs_seen.append(kwargs)
            return subprocess.CompletedProcess(argv, 125)
        stderr = io.StringIO()
        with report_context() as report, redirect_stderr(stderr):
            result = actions.run_launch(['docker', 'run', 'fixture'], ROOT, run=run)
            self.assertEqual(result.returncode, 125)
            self.assertEqual(report.read_text().count('Stopped:'), 1)
            self.assertIn('Exit status: 125', report.read_text())
        for stream in ('stdin', 'stdout', 'stderr', 'capture_output'):
            self.assertNotIn(stream, kwargs_seen[0])

    def test_child_launch_report_is_not_duplicated(self):
        from nosh.diagnostics import LaunchDiagnostic, emit, report_context
        def run(argv, **kwargs):
            emit(LaunchDiagnostic('Known child failure', found=('fixture condition',),
                                  next_steps=('Inspect fixture.',)))
            return subprocess.CompletedProcess(argv, 2)
        stderr = io.StringIO()
        with report_context() as report, redirect_stderr(stderr):
            actions.run_launch(['fixture'], ROOT, run=run)
            self.assertEqual(report.read_text().count('Stopped:'), 1)
            self.assertNotIn('without a Nosh diagnostic', report.read_text())
        self.assertEqual(stderr.getvalue().count('Stopped:'), 1)

    def test_guarded_start_boundary_does_not_claim_unverified_container_absence(self):
        for error, expected_status in ((KeyboardInterrupt(), 130), (OSError('fixture startup failure'), 1)):
            with self.subTest(error=type(error).__name__):
                stderr = io.StringIO()
                argv = ['nosh-setup-start.py', '--workdir', str(ROOT), '--phase', 'dev', '--workload-json', '{}']
                with patch('sys.argv', argv), patch('nosh.setup.admission.start', side_effect=error), \
                        redirect_stderr(stderr), self.assertRaises(SystemExit) as exit_result:
                    runpy.run_path(str(ROOT / 'scripts/nosh-setup-start.py'), run_name='__main__')
                self.assertEqual(exit_result.exception.code, expected_status)
                self.assertNotIn('no container was launched', stderr.getvalue().lower())
                self.assertIn('docker ps -a', stderr.getvalue())
                self.assertIn('Expected:', stderr.getvalue())

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.workspace = Path(self.temp.name)
        environment = patch.dict(os.environ, {'XDG_CONFIG_HOME': str(self.workspace / 'config'), 'TERM': 'xterm-kitty', 'NOSH_CALLER_TERM': 'xterm-kitty'})
        environment.start()
        self.addCleanup(environment.stop)
        self.document = model.default_document(self.workspace)

    def test_profile_http_capture_override_does_not_change_saved_settings(self):
        spec = importlib.util.spec_from_file_location('nosh_setup_capture_cli', ROOT / 'scripts/nosh-setup.py')
        cli = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cli)
        self.document['workloads']['run']['image']['reference'] = 'runtime:local'
        self.document['workloads']['run']['httpCapture'] = 'mitmproxy'
        model.save_document(self.workspace, self.document, 0)
        before = model.document_path(self.workspace).read_bytes()
        for override, expected in ((None, 'mitmproxy'), ('none', 'none'), ('mitmproxy', 'mitmproxy')):
            with self.subTest(override=override), patch.object(cli, 'ensure_source_binding'):
                commands, workload = cli.planned_commands(
                    'profile', self.workspace, 'run', kind='net', http_capture=override)
                self.assertEqual(workload['httpCapture'], expected)
                self.assertEqual('--http-capture' in commands[0], expected != 'none')
                self.assertEqual(model.document_path(self.workspace).read_bytes(), before)
        parsed = cli.build_parser().parse_args([
            'profile', 'run', '--kind', 'net', '--http-capture', 'mitmproxy'])
        self.assertEqual(parsed.http_capture, 'mitmproxy')
        with patch.object(cli, 'ensure_source_binding'), self.assertRaisesRegex(cli.SetupCliError, 'net/exec profiling'):
            cli.planned_commands('profile', self.workspace, 'dev', kind='tools', http_capture='mitmproxy')

    def test_inspection_override_is_one_launch_and_keeps_profile_independent(self):
        spec = importlib.util.spec_from_file_location('nosh_setup_inspection_cli', ROOT / 'scripts/nosh-setup.py')
        cli = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cli)
        run = self.document['workloads']['run']
        run['image']['reference'] = 'local:run'
        run['httpCapture'] = 'burp'
        model.save_document(self.workspace, self.document, 0)
        before = model.document_path(self.workspace).read_bytes()
        with patch.object(cli, 'ensure_source_binding'):
            plain, _ = cli.planned_commands('start', self.workspace, 'run')
            self.assertEqual(plain[0][:2], ('docker', 'run'))
            args = cli.build_parser().parse_args(['start', 'run', '--http-inspection', 'mitmproxy',
                                                  '--inspection-failure-mode', 'required'])
            inspected, _ = cli.planned_commands('start', self.workspace, 'run',
                    http_inspection=args.http_inspection, inspection_failure_mode=args.inspection_failure_mode)
            config = json.loads(inspected[0][inspected[0].index('--inspection-json') + 1])
            self.assertEqual((config['provider'], config['failureMode']), ('mitmproxy', 'required'))
            self.assertEqual(model.document_path(self.workspace).read_bytes(), before)
            with self.assertRaisesRegex(ValueError, 'proxy-to-origin'):
                cli.planned_commands('start', self.workspace, 'run', mode_override='enforce', http_inspection='burp')

    def test_admission_creates_an_unstarted_replacement_once_for_best_effort(self):
        from nosh import inspection
        identity = 'a' * 64
        receipt = {'captureId': 'inspection-test', 'failureMode': 'best-effort', 'environment': {'HTTPS_PROXY': 'http://proxy'},
                   'labels': {inspection.CAPTURE_LABEL: 'inspection-test'}, 'mounts': [], 'networkName': 'proxy'}
        withdrawn = {**receipt, 'recreate': True, 'environment': {}, 'networkName': None}
        launches = []
        def create(options):
            launches.append(options)
            return identity
        with patch.object(inspection, 'bind', side_effect=[withdrawn, {'recreate': False}]):
            self.assertEqual(inspection.create_bound(receipt, create, self.fail), identity)
        self.assertIn('HTTPS_PROXY=http://proxy', launches[0])
        self.assertNotIn('HTTPS_PROXY=http://proxy', launches[1])

    def test_foreground_runtime_starts_after_guard_bind_and_returns_workload_status(self):
        from nosh import inspection
        capture = 'inspection-test'
        receipt = {'captureId': capture, 'status': 'ready', 'environment': {'HTTPS_PROXY': 'http://proxy'},
                   'labels': {inspection.CAPTURE_LABEL: capture}, 'mounts': [], 'failureMode': 'required'}
        ordered = []
        def guard(args, **kwargs):
            ordered.append(('guard', args[0]))
            return receipt
        def run(args, **kwargs):
            ordered.append(('docker', args[1]))
            if args[1] == 'create':
                self.assertEqual(args[-4:], ['--name', 'task', 'local:latest', '--detach'])
                self.assertIn('--pull=never', args)
                self.assertIn('HTTPS_PROXY=http://proxy', args)
                return subprocess.CompletedProcess(args, 0, 'a' * 64, '')
            return subprocess.CompletedProcess(args, 19)
        with patch.object(inspection, 'command', side_effect=guard):
            result = inspection.launch_plain(['docker', 'run', '--name', 'task', 'local:latest', '--detach'],
                self.workspace, 'run', {'provider': 'mitmproxy', 'failureMode': 'required'}, run=run)
        self.assertEqual(result.returncode, 19)
        self.assertEqual(ordered, [('guard', 'prepare'), ('docker', 'create'), ('guard', 'bind'), ('docker', 'start')])

    def test_build_archive_cannot_bypass_host_mount_validation(self):
        workload = self.document['workloads']['build']
        workload.update(hostMounts=['zig'], containerImage={'enabled': True, 'backend': 'qemu'})
        with self.assertRaisesRegex(ValueError, 'hostMounts require unmanaged DEV'):
            actions.plan_actions(ROOT, self.workspace, 'build', workload, 'build')

    def test_compose_prepares_only_the_image_in_every_environment(self):
        recipe = self.document['workloads']['dev']['image']
        for phase in ('dev', 'build', 'run'):
            for mode in (('unmanaged', 'observe') if phase == 'build' else ('unmanaged', 'enforce')):
                with self.subTest(phase=phase, mode=mode):
                    workload = copy.deepcopy(self.document['workloads'][phase])
                    workload.update(image=copy.deepcopy(recipe), mode=mode,
                                    command=['must-not-run'], containerImage={'enabled': True, 'backend': 'qemu'})
                    before = copy.deepcopy(workload)
                    commands = actions.plan_actions(ROOT, self.workspace, phase, workload, 'compose')
                    self.assertEqual(len(commands), 1)
                    self.assertIn(str(ROOT / 'scripts/build-nosh.sh'), commands[0])
                    self.assertNotIn('must-not-run', commands[0])
                    self.assertEqual(workload, before)

    def test_compose_rejects_existing_image_instead_of_executing_command(self):
        workload = self.document['workloads']['build']
        workload['image']['reference'] = 'compiler:local'
        workload['command'] = ['make']
        with self.assertRaisesRegex(ValueError, 'existing image has no image build action'):
            actions.plan_actions(ROOT, self.workspace, 'build', workload, 'compose')

    def test_enforced_profiling_is_rejected_without_changing_settings(self):
        spec = importlib.util.spec_from_file_location('nosh_setup_enforced_cli', ROOT / 'scripts/nosh-setup.py')
        cli = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cli)
        for phase in ('dev', 'run'):
            self.document['workloads'][phase]['mode'] = 'enforce'
        model.save_document(self.workspace, self.document, 0)
        before = model.document_path(self.workspace).read_bytes()
        for phase in ('dev', 'run'):
            for kind in ('net', 'exec'):
                with self.subTest(phase=phase, kind=kind), patch.object(cli, 'ensure_source_binding'):
                    with self.assertRaisesRegex(cli.SetupCliError, 'Profiling with enforcement'):
                        cli.planned_commands('profile', self.workspace, phase, kind=kind)
                    with self.assertRaisesRegex(ValueError, 'Profiling with enforcement'):
                        actions.plan_actions(ROOT, self.workspace, phase, self.document['workloads'][phase], 'profile')
        with patch.object(cli, 'ensure_source_binding'):
            commands, workload = cli.planned_commands('profile', self.workspace, 'dev', kind='tools')
            self.assertEqual(commands[0][1:3], ['tools', 'init'])
            self.assertEqual(workload['mode'], 'enforce')
        self.assertEqual(model.document_path(self.workspace).read_bytes(), before)

    def test_build_command_observer_receives_capture_without_changing_unmanaged_build(self):
        workload = self.document['workloads']['build']
        workload['image']['reference'] = 'compiler:local'
        workload['command'] = ['make']
        workload['artifactPaths'] = ['dist']
        workload['httpCapture'] = 'mitmproxy'
        observed = actions.plan_actions(ROOT, self.workspace, 'build', workload, 'profile')[0]
        self.assertIn(str(ROOT / 'scripts/nosh-setup-build-observe.py'), observed)
        self.assertEqual(json.loads(observed[-1])['httpCapture'], 'mitmproxy')
        ordinary = actions.plan_actions(ROOT, self.workspace, 'build', workload, 'build')[0]
        self.assertEqual(ordinary[:2], ('docker', 'run'))
        self.assertNotIn('--http-capture', ordinary)

    def test_agent_state_initialization_refuses_symlinked_parents(self):
        home = self.workspace / "home"
        elsewhere = self.workspace / "elsewhere"
        home.mkdir()
        elsewhere.mkdir()
        (home / ".gemini").symlink_to(elsewhere, target_is_directory=True)
        with patch("pathlib.Path.home", return_value=home), self.assertRaises(OSError):
            actions.initialize_agent_state({"agentState": ["antigravity"]})
        self.assertEqual(list(elsewhere.iterdir()), [])

    def test_build_recipe_then_execute_command_without_dev_authority(self):
        build = self.document["workloads"]["build"]
        build["image"] = copy.deepcopy(self.document["workloads"]["dev"]["image"])
        build["image"].update(reference="ghostty-dev", features=["zig"])
        build["command"] = ["zig", "build", "-Doptimize=ReleaseFast"]
        commands = actions.plan_actions(ROOT, self.workspace, "build", build, "build")
        self.assertEqual(len(commands), 2)
        self.assertIn("IMAGE_NAME=ghostty-dev", commands[0])
        self.assertEqual(commands[1][:3], ("docker", "run", "--rm"))
        self.assertEqual(commands[1][-4:], ("ghostty-dev", *build["command"]))
        self.assertNotIn("-i", commands[1])
        self.assertFalse(any(arg.startswith(("HOME=", "CODEX_HOME=")) for arg in commands[1]))
        self.assertEqual(commands[1].count("--mount"), 1)

    def test_existing_build_image_is_never_rebuilt(self):
        build = self.document["workloads"]["build"]
        build["image"]["reference"] = "ghostty-dev"
        build["command"] = ["zig", "build"]
        commands = actions.plan_actions(ROOT, self.workspace, "build", build, "build")
        self.assertEqual(len(commands), 1)
        self.assertEqual(commands[0][-3:], ("ghostty-dev", "zig", "build"))

    def test_container_image_output_passes_exact_config_to_coordinator(self):
        build = self.document['workloads']['build']
        build['containerImage'] = {'enabled': True, 'backend': 'qemu'}
        build['command'] = ['unrelated-build-command']
        build['mode'] = 'observe'
        commands = actions.plan_actions(ROOT, self.workspace, 'build', build, 'build')
        self.assertEqual(commands, ((sys.executable, '-I', '-S', str(ROOT / 'scripts/nosh-image.py'),
                                    'build', '--workdir', str(self.workspace), '--config-json', json.dumps(build['containerImage'])),))
        with self.assertRaisesRegex(ValueError, 'ordinary BUILD'):
            actions.plan_actions(ROOT, self.workspace, 'build', build, 'profile')

    def test_disabled_container_image_keeps_existing_build_command(self):
        build = self.document['workloads']['build']
        build['image']['reference'] = 'build-fixture'
        build['command'] = ['make']
        before = actions.plan_actions(ROOT, self.workspace, 'build', build, 'build')
        build['containerImage'] = {'enabled': False}
        self.assertEqual(actions.plan_actions(ROOT, self.workspace, 'build', build, 'build'), before)

    def test_failed_acquisition_never_executes_build_or_falls_back(self):
        calls = []
        def fail(argv, **kwargs):
            calls.append(argv)
            return subprocess.CompletedProcess(argv, 17)
        self.assertEqual(actions.run_actions((("build",), ("run",)), self.workspace, run=fail), 17)
        self.assertEqual(calls, [["build"]])

    def test_execution_preserves_empty_and_whitespace_arguments(self):
        calls = []
        def success(argv, **kwargs):
            calls.append(argv)
            return subprocess.CompletedProcess(argv, 0)
        command = ["docker", "run", "example", "printf", "%s", "", " hello "]
        self.assertEqual(actions.run_actions([command], self.workspace, run=success), 0)
        self.assertEqual(calls, [command])

    def test_named_container_start_opens_new_shell_and_restarts_if_needed(self):
        workload = self.document['workloads']['dev']
        workload['image']['reference'] = 'dev-fixture'
        commands = actions.plan_actions(ROOT, self.workspace, 'dev', workload, 'start')
        identity = 'a' * 64
        name = commands[0][commands[0].index('--name') + 1]
        for status in ('running', 'exited', 'created', 'absent'):
            for tagged in (False, True):
                with self.subTest(status=status, tagged=tagged):
                    calls = []
                    labels = {'io.notty.guard.runner-abi': '1'}
                    if tagged:
                        labels.update({'io.notty.setup.workspace': str(self.workspace),
                                       'io.notty.setup.workload': 'dev', 'io.notty.setup.mode': 'unmanaged'})
                    def run(argv, **kwargs):
                        calls.append(argv)
                        if argv[:3] == ['docker', 'container', 'ls']:
                            return subprocess.CompletedProcess(argv, 0, '' if status == 'absent' else identity + '\n', '')
                        if argv[:3] == ['docker', 'image', 'inspect']:
                            return subprocess.CompletedProcess(argv, 0, json.dumps('sha256:' + 'b' * 64), '')
                        if argv[:3] == ['docker', 'container', 'inspect']:
                            record = {'Id': identity, 'Name': '/' + name, 'Image': 'sha256:' + 'b' * 64, 'Config': {'Labels': labels},
                                      'Mounts': [{'Type': 'bind', 'Source': str(self.workspace),
                                                  'Destination': str(self.workspace), 'RW': True}], 'State': {'Status': status}}
                            return subprocess.CompletedProcess(argv, 0, json.dumps([record]), '')
                        return subprocess.CompletedProcess(argv, 0)
                    with patch.object(sys.stdin, 'isatty', return_value=False):
                        self.assertEqual(actions.run_actions(commands, self.workspace, run=run), 0)
                    if status == 'absent':
                        self.assertEqual(calls[-1], list(commands[0]))
                    else:
                        self.assertEqual(calls[-1], ['docker', 'exec', '-i', '--env', 'TERM=xterm-kitty', '--env', 'NOSH_CALLER_TERM=xterm-kitty', identity, '/bin/bash'])
                        if status != 'running':
                            self.assertEqual(calls[-2], ['docker', 'start', identity])
                        else:
                            self.assertFalse(any(call[:2] == ['docker', 'start'] for call in calls))
                        self.assertFalse(any(call[:2] == ['docker', 'attach'] for call in calls))
                    if status != 'absent':
                        self.assertFalse(any(call[:2] == ['docker', 'run'] for call in calls))

    def test_named_container_refuses_wrong_workspace_guard_or_unusable_state(self):
        workload = self.document['workloads']['dev']
        workload['image']['reference'] = 'dev-fixture'
        commands = actions.plan_actions(ROOT, self.workspace, 'dev', workload, 'start')
        identity = 'a' * 64
        name = commands[0][commands[0].index('--name') + 1]
        labels = {'io.notty.setup.workspace': str(self.workspace),
                  'io.notty.setup.workload': 'dev', 'io.notty.setup.mode': 'unmanaged'}
        for changed, status in (({'io.notty.setup.workspace': '/other/project'}, 'running'),
                                ({'io.notty.setup.workload': 'run'}, 'running'),
                                ({'io.notty.guard.managed': 'true'}, 'running'),
                                ({}, 'paused')):
            with self.subTest(changed=changed, status=status):
                calls = []
                def run(argv, **kwargs):
                    calls.append(argv)
                    if argv[:3] == ['docker', 'container', 'ls']:
                        return subprocess.CompletedProcess(argv, 0, identity, '')
                    record = {'Id': identity, 'Name': '/' + name,
                              'Config': {'Labels': {**labels, **changed}}, 'State': {'Status': status}}
                    return subprocess.CompletedProcess(argv, 0, json.dumps([record]), '')
                with self.assertRaises(ValueError):
                    actions.run_actions(commands, self.workspace, run=run)
                self.assertEqual(len(calls), 2)

    @patch('nosh.setup.docker._dri_group_ids', return_value=(44, 992))
    def test_existing_container_with_different_dri_is_not_reused(self, groups):
        for requested, actual in ((True, False), (False, True)):
            workload = copy.deepcopy(self.document['workloads']['dev'])
            workload['dri'] = requested
            workload['image']['reference'] = 'dev-fixture'
            command = actions.plan_actions(ROOT, self.workspace, 'dev', workload, 'start')[0]
            name = command[command.index('--name') + 1]
            identity = 'a' * 64
            labels = {'io.notty.setup.workspace': str(self.workspace),
                      'io.notty.setup.workload': 'dev', 'io.notty.setup.mode': 'unmanaged'}
            calls = []
            def run(argv, **kwargs):
                calls.append(argv)
                if argv[:3] == ['docker', 'container', 'ls']:
                    return subprocess.CompletedProcess(argv, 0, identity, '')
                devices = [{'PathOnHost': '/dev/dri', 'PathInContainer': '/dev/dri', 'CgroupPermissions': 'rwm'}] if actual else []
                record = {'Id': identity, 'Name': '/' + name, 'Config': {'Labels': labels},
                          'HostConfig': {'Devices': devices}, 'State': {'Status': 'running'}}
                return subprocess.CompletedProcess(argv, 0, json.dumps([record]), '')
            with self.assertRaisesRegex(ValueError, 'different DRI settings'):
                actions.run_actions((command,), self.workspace, run=run)
            self.assertEqual(len(calls), 2)

    @patch('nosh.setup.docker._dri_group_ids', return_value=(44, 992))
    def test_existing_dri_container_requires_device_groups(self, groups):
        workload = copy.deepcopy(self.document['workloads']['run'])
        workload.update(mode='unmanaged', dri=True)
        workload['image'] = {'source': 'existing', 'reference': 'app'}
        command = actions.plan_actions(ROOT, self.workspace, 'run', workload, 'start')[0]
        name = command[command.index('--name') + 1]
        identity = 'a' * 64
        labels = {'io.notty.setup.workspace': str(self.workspace),
                  'io.notty.setup.workload': 'run', 'io.notty.setup.mode': 'unmanaged'}
        for actual in (None, ['44'], ['44', '992'], ['44', '992', '1000']):
            calls = []
            def run(argv, **kwargs):
                calls.append(argv)
                if argv[:3] == ['docker', 'container', 'ls']:
                    return subprocess.CompletedProcess(argv, 0, identity, '')
                if argv[:2] == ['docker', 'exec']:
                    return subprocess.CompletedProcess(argv, 0, '', '')
                record = {'Id': identity, 'Name': '/' + name, 'Config': {'Labels': labels},
                          'HostConfig': {'Devices': [{'PathOnHost': '/dev/dri',
                                                     'PathInContainer': '/dev/dri'}],
                                         'GroupAdd': actual}, 'State': {'Status': 'running'}}
                return subprocess.CompletedProcess(argv, 0, json.dumps([record]), '')
            with self.subTest(groups=actual):
                if actual is None or '992' not in actual:
                    with self.assertRaisesRegex(ValueError, 'different DRI settings'):
                        actions.open_existing_shell(command, self.workspace, run=run)
                    self.assertEqual(len(calls), 2)
                else:
                    result = actions.open_existing_shell(command, self.workspace, run=run)
                    self.assertEqual(result.returncode, 0)
                    self.assertEqual(calls[-1][:2], ['docker', 'exec'])

    def test_existing_container_with_different_ipc_is_not_reused(self):
        for requested, actual in ((True, 'private'), (False, 'host')):
            workload = copy.deepcopy(self.document['workloads']['dev'])
            workload.update(hostIpc=requested)
            workload['image']['reference'] = 'dev-fixture'
            command = actions.plan_actions(ROOT, self.workspace, 'dev', workload, 'start')[0]
            name = command[command.index('--name') + 1]
            identity = 'a' * 64
            labels = {'io.notty.setup.workspace': str(self.workspace),
                      'io.notty.setup.workload': 'dev', 'io.notty.setup.mode': 'unmanaged'}
            calls = []
            def run(argv, **kwargs):
                calls.append(argv)
                if argv[:3] == ['docker', 'container', 'ls']:
                    return subprocess.CompletedProcess(argv, 0, identity, '')
                record = {'Id': identity, 'Name': '/' + name, 'Config': {'Labels': labels},
                          'HostConfig': {'IpcMode': actual}, 'State': {'Status': 'running'}}
                return subprocess.CompletedProcess(argv, 0, json.dumps([record]), '')
            with self.assertRaisesRegex(ValueError, 'different Host IPC settings'):
                actions.run_actions((command,), self.workspace, run=run)
            self.assertEqual(len(calls), 2)

    def test_docker_discovery_failure_does_not_attempt_run(self):
        workload = self.document['workloads']['dev']
        workload['image']['reference'] = 'dev-fixture'
        commands = actions.plan_actions(ROOT, self.workspace, 'dev', workload, 'start')
        calls = []
        def run(argv, **kwargs):
            calls.append(argv)
            return subprocess.CompletedProcess(argv, 1, '', 'daemon unavailable')
        with self.assertRaisesRegex(ValueError, 'daemon unavailable') as caught:
            actions.run_actions(commands, self.workspace, run=run)
        self.assertIn('docker context show', str(caught.exception))
        self.assertIn('docker info', str(caught.exception))
        self.assertIn('Why:', str(caught.exception))
        self.assertEqual(len(calls), 1)

    def test_stopped_container_start_failure_never_opens_shell(self):
        workload = self.document['workloads']['dev']
        workload['image']['reference'] = 'dev-fixture'
        commands = actions.plan_actions(ROOT, self.workspace, 'dev', workload, 'start')
        identity = 'a' * 64
        name = commands[0][commands[0].index('--name') + 1]
        calls = []
        def run(argv, **kwargs):
            calls.append(argv)
            if argv[:3] == ['docker', 'container', 'ls']:
                return subprocess.CompletedProcess(argv, 0, identity, '')
            if argv[:3] == ['docker', 'image', 'inspect']:
                return subprocess.CompletedProcess(argv, 0, json.dumps('sha256:' + 'b' * 64), '')
            if argv[:3] == ['docker', 'container', 'inspect']:
                record = {'Id': identity, 'Name': '/' + name, 'Image': 'sha256:' + 'b' * 64, 'Config': {'Labels': {
                    'io.notty.setup.workspace': str(self.workspace), 'io.notty.setup.workload': 'dev',
                    'io.notty.setup.mode': 'unmanaged'}}, 'State': {'Status': 'exited'},
                    'Mounts': [{'Type': 'bind', 'Source': str(self.workspace),
                                'Destination': str(self.workspace), 'RW': True}]}
                return subprocess.CompletedProcess(argv, 0, json.dumps([record]), '')
            return subprocess.CompletedProcess(argv, 17)
        self.assertEqual(actions.run_actions(commands, self.workspace, run=run), 17)
        self.assertEqual(calls[-1], ['docker', 'start', identity])
        self.assertFalse(any(call[:2] == ['docker', 'exec'] for call in calls))

    def test_rebuilt_dev_image_refuses_stale_container_without_mutating_it(self):
        workload = self.document['workloads']['dev']
        commands = actions.plan_actions(ROOT, self.workspace, 'dev', workload, 'start')
        name = commands[0][commands[0].index('--name') + 1]
        identity = 'a' * 64
        calls = []
        def run(argv, **kwargs):
            calls.append(argv)
            if argv[:3] == ['docker', 'container', 'ls']:
                output = identity
            elif argv[:3] == ['docker', 'container', 'inspect']:
                output = json.dumps([{'Id': identity, 'Name': '/' + name,
                    'Image': 'sha256:' + 'b' * 64, 'State': {'Status': 'running'},
                    'Mounts': [{'Type': 'bind', 'Source': str(self.workspace),
                                'Destination': str(self.workspace), 'RW': True}],
                    'Config': {'Labels': {'io.notty.setup.workspace': str(self.workspace),
                        'io.notty.setup.workload': 'dev', 'io.notty.setup.mode': 'unmanaged'}}}])
            elif argv[:3] == ['docker', 'image', 'inspect']:
                output = json.dumps('sha256:' + 'c' * 64)
            else:
                self.fail(f'Unexpected mutation: {argv}')
            return subprocess.CompletedProcess(argv, 0, output, '')
        with self.assertRaisesRegex(ValueError, 'older or different image') as caught:
            actions.run_actions(commands, self.workspace, run=run)
        message = str(caught.exception)
        self.assertIn('sha256:' + 'b' * 64, message)
        self.assertIn('sha256:' + 'c' * 64, message)
        self.assertIn('Preserve any files', message)
        self.assertEqual(len(calls), 3)

    def test_reuse_checks_agent_and_tool_mounts_and_home_without_mutating_container(self):
        home = self.workspace / 'home'
        (home / '.claude').mkdir(parents=True)
        (home / 'zig-x86_64').mkdir()
        workload = self.document['workloads']['dev']
        workload.update(agentState=['claude'], hostMounts=['zig'],
                        command=['printf', '--mount', 'application argument', '--env', 'HOME=not-a-docker-option'])
        with patch('pathlib.Path.home', return_value=home), patch.object(actions.docker, 'image_home', return_value='/home/notty'):
            command = actions.docker.action_argv(ROOT, self.workspace, 'dev', workload, 'start')
        identity = 'a' * 64
        name = command[command.index('--name') + 1]
        original = {'Id': identity, 'Name': '/' + name, 'Image': 'sha256:' + 'b' * 64,
            'Config': {'Labels': {'io.notty.setup.workspace': str(self.workspace),
                'io.notty.setup.workload': 'dev', 'io.notty.setup.mode': 'unmanaged'},
                'Env': ['HOME=/home/notty']},
            'Mounts': [{'Type': 'bind', 'Source': str(path), 'Destination': str(Path('/home/notty') / path.relative_to(home)) if path != self.workspace else str(path), 'RW': writable}
                       for path, writable in ((self.workspace, True), (home / '.claude', True),
                                              (home / 'zig-x86_64', False))],
            'State': {'Status': 'exited'}}
        for change in ('none', 'missing-agent', 'missing-tool', 'extra', 'source', 'destination',
                       'access', 'HOME', 'unchecked'):
            record = copy.deepcopy(original)
            launch = command
            if change == 'missing-agent':
                del record['Mounts'][1]
            elif change == 'missing-tool':
                record['Mounts'].pop()
            elif change == 'extra':
                record['Mounts'].append({'Type': 'bind', 'Source': '/other', 'Destination': '/other', 'RW': True})
            elif change in ('source', 'destination'):
                record['Mounts'][1][change.capitalize()] = '/other'
            elif change == 'access':
                record['Mounts'][2]['RW'] = True
            elif change in ('HOME', 'CODEX_HOME'):
                record['Config']['Env'] = [item for item in record['Config']['Env'] if not item.startswith(change + '=')]
            elif change == 'unchecked':
                launch = actions.docker.action_argv(ROOT, self.workspace, 'dev',
                    {**workload, 'agentState': [], 'hostMounts': []}, 'start')
            calls = []
            def run(argv, **kwargs):
                calls.append(argv)
                if argv[:3] == ['docker', 'container', 'ls']:
                    output = identity
                elif argv[:3] == ['docker', 'container', 'inspect']:
                    output = json.dumps([record])
                elif argv[:3] == ['docker', 'image', 'inspect']:
                    output = json.dumps(record['Image'])
                elif change == 'none' and argv[:2] in (['docker', 'start'], ['docker', 'exec']):
                    output = ''
                else:
                    self.fail(f'Unexpected mutation: {argv}')
                return subprocess.CompletedProcess(argv, 0, output, '')
            with self.subTest(change=change):
                if change == 'none':
                    self.assertEqual(actions.open_existing_shell(launch, self.workspace, run=run).returncode, 0)
                    self.assertEqual(calls[-2], ['docker', 'start', identity])
                else:
                    with self.assertRaisesRegex(ValueError, 'different mounts or home settings'):
                        actions.open_existing_shell(launch, self.workspace, run=run)
                    self.assertEqual(len(calls), 2)

    def test_attach_to_service_pair_rejects_changed_mount_selection(self):
        command = ['docker', 'run', '--name', 'project', 'image', 'node',
                   actions.runtime_pair.SERVICE_MARKER, '--services', 'notty-mcp', '--', 'bash']
        record = {'name': 'project', 'workspace': str(self.workspace),
                  'launchFingerprint': actions.runtime_pair.launch_fingerprint(command)}
        changed = command[:4] + ['--mount', 'type=bind,source=/home/user/.codex,target=/home/user/.codex'] + command[4:]
        with patch.object(actions.runtime_pair, 'pair_directory', return_value=self.workspace / 'pair'), \
                patch.object(actions.runtime_pair, 'load_pair', return_value=record), \
                patch.object(actions.runtime_pair, 'validate_pair') as validate:
            with self.assertRaisesRegex(ValueError, 'launch configuration changed'):
                actions.run_dev_session(changed, self.workspace, ['bash'], attach_only=True)
            validate.assert_not_called()

    def test_managed_failures_are_rejected_before_any_build_step(self):
        build = self.document["workloads"]["build"]
        build["image"] = copy.deepcopy(self.document["workloads"]["dev"]["image"])
        build.update(mode="observe", command=["zig", "build"])
        commands = actions.plan_actions(ROOT, self.workspace, "build", build, "build")
        self.assertEqual(len(commands), 1)
        self.assertTrue(commands[0][1].endswith("nosh-setup-build-observe.py"))
        self.assertEqual(json.loads(commands[0][-1]), build)
        self.assertEqual(actions.plan_actions(ROOT, self.workspace, "build", build, "profile"), commands)
        runtime = self.document["workloads"]["run"]
        runtime["image"]["reference"] = "ghostty-run"
        runtime["mode"] = "enforce"
        with self.assertRaises(ValueError):
            actions.plan_actions(ROOT, self.workspace, "run", runtime, "start")

    def test_artifact_report_hashes_outputs_and_deduplicates_directories(self):
        output = self.workspace / "zig-out/bin"
        output.mkdir(parents=True)
        (output / "ghostty").write_bytes(b"fixture artifact")
        expected = [{"path": "zig-out/bin/ghostty", "digest": "sha256:" + hashlib.sha256(b"fixture artifact").hexdigest()}]
        self.assertEqual(actions.artifact_manifest(self.workspace, ["zig-out", "zig-out/bin/ghostty"]), expected)

    def test_missing_or_external_outputs_fail(self):
        for path in ("missing", "../external", "/etc/passwd"):
            with self.subTest(path=path), self.assertRaises(ValueError):
                actions.artifact_manifest(self.workspace, [path])
        (self.workspace / "link").symlink_to("/etc/passwd")
        with self.assertRaisesRegex(ValueError, "symlink"):
            actions.artifact_manifest(self.workspace, ["link"])


if __name__ == "__main__":
    unittest.main()
