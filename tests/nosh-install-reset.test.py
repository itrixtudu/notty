"""Reset runs against disposable files and a simulated Docker/Guard lifecycle."""
import contextlib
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
sys.path.insert(0, str(ROOT / 'lib'))
from nosh import install_reset as reset, bash_path
from nosh.setup import host, model


class ResetTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.home = self.root / 'home'
        self.home.mkdir()
        self.workspace = self.root / 'project'
        self.workspace.mkdir()
        environment = patch.dict(os.environ, {
            'HOME': str(self.home), 'XDG_CONFIG_HOME': str(self.home / '.config'),
            'XDG_DATA_HOME': str(self.home / '.local/share'),
            'XDG_STATE_HOME': str(self.home / '.local/state'),
            'XDG_CACHE_HOME': str(self.home / '.cache')})
        environment.start()
        self.addCleanup(environment.stop)
        self.ui = self.root / 'setup-runtime'
        ui = patch.object(reset, 'setup_runtime', return_value=self.ui)
        ui.start()
        self.addCleanup(ui.stop)
        self.report = {'guardReady': False, 'guardPrefix': str(self.root / 'installation'),
                       'binDir': str(self.home / '.local/bin')}
        self.calls, self.containers, self.images = [], {}, {}
        self.builds = []
        self.failure = None
        self.write(self.workspace / '.nosh/setup.json', b'{"schemaVersion":999,"unknown":"preserve"}\n')
        self.write(self.workspace / '.nosh/private/unknown.bin', b'\x00\xff\x17')
        self.write(self.workspace / 'Dockerfile.nosh-project', b'FROM scratch\n')
        self.write(self.home / '.codex/auth.json', b'keep credentials')
        self.write(self.home / '.config/nosh/defaults.json', b'{"devCommand":[]}')
        self.before = reset.snapshot(self.workspace)

    def write(self, path, content):
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        path.write_bytes(content)
        path.chmod(0o600)
        return path

    def fake_run(self, argv, **kwargs):
        argv = list(map(str, argv))
        self.calls.append(argv)
        if self.failure and self.failure in argv:
            return subprocess.CompletedProcess(argv, 13, '', 'fixture failure')
        if '--check-json' in argv:
            output = json.dumps(self.report)
        elif argv[0] == 'dpkg-query':
            return subprocess.CompletedProcess(argv, 1, '', '')
        elif argv[:2] == ['docker', 'ps']:
            output = '\n'.join(self.containers)
        elif argv[:3] == ['docker', 'image', 'ls']:
            output = '\n'.join(self.images)
        elif argv[:2] == ['docker', 'inspect']:
            output = json.dumps([self.containers[key] for key in argv[2:]])
        elif argv[:3] == ['docker', 'image', 'inspect']:
            output = json.dumps([self.images[key] for key in argv[3:]])
        elif argv[:2] == ['docker', 'stop']:
            self.containers[argv[2]]['State']['Running'] = False
            output = ''
        elif argv[:2] == ['docker', 'rm']:
            del self.containers[argv[2]]
            output = ''
        elif argv[:3] == ['docker', 'image', 'rm']:
            for key, image in list(self.images.items()):
                if key in argv[3:] or any(tag in argv[3:] for tag in image['RepoTags']):
                    del self.images[key]
            output = ''
        elif argv[0] == 'bash' and argv[1].endswith('/uninstall-nosh.sh'):
            output = ''
        elif argv[0] == 'sudo' and argv[2].endswith('/bin/nosh-guard'):
            if argv[3] == 'run':
                name = argv[argv.index('--name') + 1]
                action = argv[argv.index('--action') + 1]
                for key, item in list(self.containers.items()):
                    if item['Config']['Labels'].get('io.notty.guard.run-id') == name:
                        if action == 'rm':
                            del self.containers[key]
                        else:
                            item['State']['Running'] = False
            output = '{}'
        elif argv[0] == 'python3' and argv[3].endswith('/qemu/session.py'):
            directory = Path(argv[argv.index('--state-dir') + 1]) / argv[argv.index('--name') + 1]
            if argv[4] == 'reset':
                for path in directory.iterdir():
                    if path.name != 'session.lock':
                        path.unlink()
            output = '{}'
        elif argv[0] == 'python3' and argv[3].endswith('/nosh-image.py') and argv[4] == 'cancel':
            self.builds = [build for build in self.builds if build['buildId'] != argv[5]]
            output = '{}'
        else:
            self.fail(f'unexpected command: {argv}')
        return subprocess.CompletedProcess(argv, 0, output, '')

    def plan(self):
        return reset.discover(self.workspace, ROOT, run=self.fake_run)

    def execute(self, plan):
        with contextlib.redirect_stdout(io.StringIO()) as output:
            reset.execute(plan, run=self.fake_run)
        return output.getvalue()

    def invoke(self, *args, answer=None):
        discover, execute = reset.discover, reset.execute
        with patch.object(reset, 'host_only'), \
                patch.dict(os.environ, {'DOCKER_HOST': 'unix:///fixture'}), \
                patch.object(reset, 'discover', side_effect=lambda workspace, source, **_: discover(
                    workspace, source, run=self.fake_run)), \
                patch.object(reset, 'execute', side_effect=lambda plan, **kwargs: execute(
                    plan, run=self.fake_run, **kwargs)), \
                patch('builtins.input', side_effect=(AssertionError('unexpected confirmation')
                      if answer is None else None), return_value=answer) as ask, \
                contextlib.redirect_stdout(io.StringIO()) as stdout, \
                contextlib.redirect_stderr(io.StringIO()) as stderr:
            code = reset.cli(['--workdir', str(self.workspace), *args], source_root=ROOT)
        return code, stdout.getvalue(), stderr.getvalue(), ask

    def add_image(self, *, owner=None, shared=False, letter='a'):
        key = 'sha256:' + letter * 64
        labels = {'io.notty.setup.ui-abi': '1'} if shared else {'io.notty.setup.workspace': owner or str(self.workspace)}
        self.images[key] = {'Id': key, 'Config': {'Labels': labels}, 'RepoTags': ['fixture-' + letter + ':latest']}
        return key

    def add_container(self, image, *, workspace=None, letter='b'):
        key = letter * 64
        self.containers[key] = {'Id': key, 'Name': '/fixture-' + letter, 'Image': image,
            'Config': {'Labels': {'io.notty.setup.workspace': workspace or str(self.workspace)}},
            'State': {'Running': True}, 'Mounts': []}
        return key

    def register_other(self):
        other = self.root / 'other-project'
        other.mkdir()
        import hashlib
        key = hashlib.sha256(str(other).encode()).hexdigest()
        path = self.home / '.local/state/nosh/setup/source-bindings' / (key + '.json')
        self.write(path, json.dumps({'schemaVersion': 1, 'workspace': {'path': str(other)}}).encode())
        return other, path

    def test_discovery_and_dry_run_do_not_mutate_any_files(self):
        before = reset.snapshot(self.root)
        plan = self.plan()
        with patch.object(reset, 'host_only'), patch.object(reset, 'call', return_value='unix:///fixture'), \
                patch.object(reset, 'discover', return_value=plan), patch.object(reset, 'execute') as execute, \
                patch.object(reset, 'confirm') as confirm, contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(reset.main(['--dry-run'], source_root=ROOT), 0)
        execute.assert_not_called()
        confirm.assert_not_called()
        self.assertEqual(reset.snapshot(self.root), before)

    def test_reset_preserves_project_and_credentials_and_can_be_repeated(self):
        image = self.add_image()
        self.add_container(image)
        bash_path.apply(bash_path.plan(self.report['binDir']))
        for _ in range(2):
            output = self.execute(self.plan())
            self.assertIn('Reset complete', output)
            self.assertEqual(reset.snapshot(self.workspace), self.before)
        self.assertFalse(self.containers)
        self.assertFalse(self.images)
        self.assertEqual((self.home / '.codex/auth.json').read_bytes(), b'keep credentials')
        self.assertFalse((self.home / '.config/nosh').exists())
        self.assertNotIn(bash_path.BEGIN, (self.home / '.bashrc').read_text())
        operations = [call[:2] for call in self.calls]
        self.assertLess(operations.index(['docker', 'stop']), operations.index(['docker', 'rm']))

    def test_shared_confirmation_explains_why_approval_is_needed(self):
        other, record = self.register_other()
        plan = self.plan()
        self.assertIn(str(other), plan['otherProjects'])
        before = reset.snapshot(self.root)
        questions = []
        self.assertFalse(reset.confirm(plan, ask=lambda text: questions.append(text) or 'no'))
        self.assertIn('shared-project effects', questions[0])
        self.assertEqual(reset.snapshot(self.root), before)
        with contextlib.redirect_stdout(io.StringIO()) as output:
            reset.show(plan)
        self.assertIn(str(other), output.getvalue())
        self.assertIn('Confirmation is required because', output.getvalue())
        self.assertTrue(record.exists())

    def test_shared_approval_preserves_other_project_state_and_used_images(self):
        other, record = self.register_other()
        image = self.add_image(shared=True)
        foreign = self.add_container(image, workspace=str(other))
        plan = self.plan()
        self.assertTrue(reset.confirm(plan, ask=lambda _: 'yes'))
        self.execute(plan)
        self.assertTrue(record.exists())
        self.assertIn(foreign, self.containers)
        self.assertFalse(self.containers[foreign]['State']['Running'])
        self.assertIn(image, self.images)
        uninstall = next(call for call in self.calls if call[0] == 'bash' and 'uninstall-nosh.sh' in call[1])
        self.assertNotIn('--purge-state', uninstall)
        self.assertIn('--preserve-source-bindings', uninstall)

    def test_shared_guard_sessions_stop_through_guard_and_retain_foreign_storage(self):
        self.report['guardReady'] = True
        other, record = self.register_other()
        selected = self.add_container(self.add_image())
        foreign = self.add_container(self.add_image(owner=str(other), letter='c'),
                                     workspace=str(other), letter='d')
        for key in (selected, foreign):
            self.containers[key]['Config']['Labels'].update({
                'io.notty.guard.managed': 'true', 'io.notty.guard.run-id': 'run-' + key[:12]})
        self.execute(self.plan())
        self.assertNotIn(selected, self.containers)
        self.assertFalse(self.containers[foreign]['State']['Running'])
        self.assertTrue(record.exists())
        operations = [call for call in self.calls if call[0] == 'sudo']
        self.assertEqual([call[3:5] for call in operations], [
            ['run', '--action'], ['run', '--action'], ['workspace', 'reserve'],
            ['run', '--action'], ['workspace', 'flush'], ['workspace', 'release']])
        self.assertIn('--all-workspaces', operations[2])
        uninstall = next(call for call in self.calls if call[0] == 'bash' and call[1].endswith('/uninstall-nosh.sh'))
        self.assertLess(self.calls.index(operations[-1]), self.calls.index(uninstall))
        self.assertNotIn('--purge-state', uninstall)

    def test_foreign_docker_ownership_requires_confirmation_without_registered_profile(self):
        other = str(self.root / 'other-project')
        image = self.add_image(owner=other)
        self.add_container(image, workspace=other)
        plan = self.plan()
        self.assertIn(other, plan['otherProjects'])
        self.assertFalse(reset.confirm(plan, ask=lambda _: 'no'))
        self.assertFalse(any(item['path'] == str(self.home / '.config/nosh') for item in plan['paths']))

    def test_shutdown_failure_prevents_uninstall_and_state_deletion(self):
        self.add_container(self.add_image())
        plan = self.plan()
        self.failure = 'stop'
        with self.assertRaisesRegex(ValueError, 'operation failed'):
            self.execute(plan)
        self.assertFalse(any(call[1].endswith('/uninstall-nosh.sh') for call in self.calls))
        self.assertTrue((self.home / '.config/nosh/defaults.json').exists())
        self.assertEqual(reset.snapshot(self.workspace), self.before)

    def test_reviewed_image_builds_are_cancelled_before_uninstall(self):
        self.builds = [dict(buildId='a' * 32, workspace=str(self.workspace), selected=True,
                            status='running', cleanup='pending')]
        with patch.object(reset.refresh_runtime, 'active_image_builds',
                          side_effect=lambda _: list(self.builds)):
            self.execute(self.plan())
        cancelled = next(call for call in self.calls if 'cancel' in call)
        uninstall = next(call for call in self.calls if call[0] == 'bash' and call[1].endswith('/uninstall-nosh.sh'))
        self.assertEqual(cancelled[-1], 'a' * 32)
        self.assertLess(self.calls.index(cancelled), self.calls.index(uninstall))
        self.assertFalse(self.builds)

    def test_foreground_launch_lock_is_released_before_cleanup_reservation(self):
        from nosh import maintenance
        key = self.add_container(self.add_image())
        lifecycle = maintenance.launch_reservation(self.workspace)
        lifecycle.__enter__()
        active = True
        def run(argv, **kwargs):
            nonlocal active
            result = self.fake_run(argv, **kwargs)
            if list(argv) == ['docker', 'stop', key]:
                lifecycle.__exit__(None, None, None)
                active = False
            return result
        try:
            plan = self.plan()
            with contextlib.redirect_stdout(io.StringIO()):
                reset.execute(plan, run=run)
            self.assertFalse(active)
        finally:
            if active:
                lifecycle.__exit__(None, None, None)

    def test_orphan_setup_container_is_stopped_before_removing_runtime(self):
        key = self.add_container(self.add_image(shared=True))
        self.containers[key]['Config'].update(User=f'{os.getuid()}:{os.getgid()}', Labels={})
        self.containers[key]['Mounts'] = [{'Type': 'bind', 'Source': str(self.ui / 'ui'),
                                         'Destination': '/run/nosh-setup/socket'}]
        self.write(self.ui / 'lock', b'')
        self.execute(self.plan())
        self.assertFalse(self.ui.exists())
        self.assertFalse(self.containers)

    def test_selected_binding_is_not_mistaken_for_another_project(self):
        host.open_profile(self.workspace, create=True)
        plan = self.plan()
        self.assertEqual(plan['otherProjects'], [])
        self.execute(plan)
        config, state = host.locations(host.workspace_identity(self.workspace))
        self.assertFalse(config.exists())
        self.assertFalse(state.exists())

    def test_changed_xdg_roots_still_detect_projects_in_default_host_storage(self):
        other, record = self.register_other()
        with patch.dict(os.environ, {'XDG_CONFIG_HOME': str(self.root / 'new-config'),
                                     'XDG_STATE_HOME': str(self.root / 'new-state')}):
            plan = self.plan()
            self.assertIn(str(other), plan['otherProjects'])
            self.execute(plan)
        self.assertTrue(record.exists())

    def test_finished_builds_still_identify_other_projects_private_state(self):
        other = str(self.root / 'other-project')
        directory = self.home / '.local/state/nosh/image-build/runs' / ('a' * 32)
        record = self.write(directory / 'manifest.json', json.dumps({
            'kind': 'NoshContainerImageBuild', 'schemaVersion': 1, 'buildId': 'a' * 32,
            'workdir': other, 'status': 'succeeded', 'cleanup': 'complete'}).encode())
        for path in (directory.parent.parent, directory.parent):
            path.chmod(0o700)
        plan = self.plan()
        self.assertIn(other, plan['otherProjects'])
        self.execute(plan)
        self.assertTrue(record.exists())

    def test_cancellation_or_eof_never_executes_cleanup(self):
        self.register_other()
        plan = self.plan()
        with patch.object(reset, 'host_only'), patch.object(reset, 'call', return_value='unix:///fixture'), \
                patch.object(reset, 'discover', return_value=plan), patch.object(reset, 'confirm', return_value=False), \
                patch.object(reset, 'execute') as execute, contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(reset.main([], source_root=ROOT), 0)
        execute.assert_not_called()
        def eof(_):
            raise EOFError()
        self.assertFalse(reset.confirm(plan, ask=eof))

    def test_failed_uninstall_preserves_user_configuration_and_never_reports_success(self):
        self.failure = str(ROOT / 'scripts/uninstall-nosh.sh')
        plan = self.plan()
        with contextlib.redirect_stdout(io.StringIO()) as output:
            with self.assertRaisesRegex(ValueError, 'Reset is incomplete'):
                reset.execute(plan, run=self.fake_run)
        self.assertNotIn('Reset complete', output.getvalue())
        self.assertTrue((self.home / '.config/nosh/defaults.json').exists())
        self.assertEqual(reset.snapshot(self.workspace), self.before)

    def test_protected_cleanup_overlap_and_redirected_paths_are_rejected(self):
        for path in (self.workspace, self.workspace / '.nosh', self.root):
            with self.subTest(path=path), self.assertRaisesRegex(ValueError, 'protected'):
                reset.checked_target(path, (self.workspace,))
        link = self.root / 'redirect'
        link.symlink_to(self.workspace / '.nosh')
        with self.assertRaisesRegex(ValueError, 'redirected'):
            reset.checked_target(link, (self.workspace,))

    def test_project_configuration_links_protect_their_external_targets(self):
        target = self.write(self.home / '.config/nosh/linked.json', b'preserve linked configuration')
        (self.workspace / '.nosh/linked.json').symlink_to(target)
        before = reset.snapshot(self.root)
        with self.assertRaisesRegex(ValueError, 'protected project storage'):
            self.plan()
        self.assertEqual(reset.snapshot(self.root), before)

    def test_ordinary_reset_repairs_permissions_and_completes_without_input(self):
        directory = self.home / '.local/share/nosh'
        for mode in (0o775, 0o777, 0o2775):
            self.write(directory / 'fixture', b'disposable data')
            directory.chmod(mode)
            parent_mode = directory.parent.stat().st_mode
            with self.subTest(mode=mode):
                code, stdout, stderr, ask = self.invoke()
                self.assertEqual(code, 0, stderr)
                self.assertIn(f'Repaired permissions to {mode & ~0o022:04o}: {directory}', stdout)
                self.assertIn('Reset complete', stdout)
                ask.assert_not_called()
                self.assertFalse(directory.exists())
                self.assertEqual(directory.parent.stat().st_mode, parent_mode)
                self.assertEqual(reset.snapshot(self.workspace), self.before)

    def test_dry_run_lists_permission_repairs_without_chmod_or_cleanup(self):
        directory = self.home / '.local/share/nosh'
        self.write(directory / 'fixture', b'unchanged')
        directory.chmod(0o775)
        before = reset.snapshot(self.root)
        with patch.object(reset.os, 'fchmod') as chmod:
            code, stdout, stderr, ask = self.invoke('--dry-run')
        self.assertEqual(code, 0, stderr)
        self.assertIn('Repair permissions 0775', stdout)
        self.assertIn('Dry run: no changes made', stdout)
        chmod.assert_not_called()
        ask.assert_not_called()
        self.assertEqual(directory.stat().st_mode & 0o777, 0o775)
        self.assertEqual(reset.snapshot(self.root), before)

    def test_shared_decline_preserves_permissions_and_every_resource(self):
        self.register_other()
        config, _, _, _ = host.open_profile(self.workspace, create=True)
        config.chmod(0o775)
        self.add_container(self.add_image())
        before = reset.snapshot(self.root)
        with patch.object(reset.os, 'fchmod') as chmod:
            code, stdout, stderr, ask = self.invoke(answer='no')
        self.assertEqual(code, 0, stderr)
        self.assertIn('Confirmation is required because', stdout)
        self.assertIn('Reset cancelled. No changes made.', stdout)
        self.assertIn('Next:', stdout)
        ask.assert_called_once()
        chmod.assert_not_called()
        self.assertTrue(next(iter(self.containers.values()))['State']['Running'])
        self.assertEqual(config.stat().st_mode & 0o777, 0o775)
        self.assertEqual(reset.snapshot(self.root), before)

    def test_permission_repair_is_nonrecursive_and_shared_parent_repair_is_explicit(self):
        _, other_record = self.register_other()
        config, state, _, _ = host.open_profile(self.workspace, create=True)
        config.chmod(0o775)
        namespace = self.home / '.local/state/nosh'
        namespace.chmod(0o775)
        child = self.write(config / 'arbitrary-file', b'remove this selected project file')
        child.chmod(0o666)
        plan = self.plan()
        self.assertIn(str(namespace), [item['path'] for item in plan['permissionRepairs']])
        before = other_record.read_bytes()
        with contextlib.redirect_stdout(io.StringIO()):
            reset.repair_permissions(plan, progress={})
        self.assertEqual(config.stat().st_mode & 0o777, 0o755)
        self.assertEqual(namespace.stat().st_mode & 0o777, 0o755)
        self.assertEqual(child.stat().st_mode & 0o777, 0o666)
        self.assertEqual(other_record.read_bytes(), before)
        self.assertEqual(reset.snapshot(self.workspace), self.before)

    def test_permission_repair_rejects_identity_change_and_symlink_swap(self):
        directory = self.home / '.local/share/nosh'
        self.write(directory / 'fixture', b'keep original')
        directory.chmod(0o775)
        plan = self.plan()
        original = directory.with_name('original')
        directory.rename(original)
        directory.mkdir(mode=0o775)
        directory.chmod(0o775)
        with patch.object(reset.os, 'fchmod') as chmod:
            with self.assertRaisesRegex(ValueError, 'changed since inventory'):
                reset.repair_permissions(plan, progress={})
        chmod.assert_not_called()
        directory.rmdir()
        original.rename(directory)
        open_target = reset.open_target
        def swap_after_open(path):
            descriptor = open_target(path)
            directory.rename(original)
            directory.symlink_to(self.workspace / '.nosh')
            return descriptor
        with patch.object(reset, 'open_target', side_effect=swap_after_open), \
                patch.object(reset.os, 'fchmod') as chmod:
            with self.assertRaisesRegex(ValueError, 'redirected'):
                reset.repair_permissions(plan, progress={})
        chmod.assert_not_called()
        self.assertEqual(original.stat().st_mode & 0o777, 0o775)
        self.assertEqual(reset.snapshot(self.workspace), self.before)

    def test_removed_yes_option_cannot_skip_shared_confirmation(self):
        self.register_other()
        before = reset.snapshot(self.root)
        code, _, stderr, ask = self.invoke('--yes')
        self.assertEqual(code, 2)
        self.assertIn('Run reset without --yes', stderr)
        self.assertIn('no reset changes were made', stderr)
        self.assertEqual(reset.snapshot(self.root), before)
        ask.assert_not_called()

    def test_failed_uninstall_reports_partial_progress_and_exact_resume_command(self):
        directory = self.home / '.local/share/nosh'
        self.write(directory / 'fixture', b'retained after uninstall failure')
        directory.chmod(0o775)
        self.failure = str(ROOT / 'scripts/uninstall-nosh.sh')
        code, stdout, stderr, _ = self.invoke()
        self.assertEqual(code, 2)
        self.assertIn('Repaired permissions to 0755', stdout)
        self.assertIn('Exit status: 13', stderr)
        self.assertIn('Why:', stderr)
        self.assertIn('Next:', stderr)
        self.assertIn('reset has started', stderr)
        self.assertIn('Completed: Repaired permissions:', stderr)
        self.assertIn(f'{ROOT}/reset.sh --workdir {self.workspace} --dry-run', stderr)
        self.assertIn(f'Resume after resolving the condition: {ROOT}/reset.sh --workdir {self.workspace}', stderr)
        self.assertNotIn('no reset changes were made', stderr)
        self.assertTrue((directory / 'fixture').exists())
        self.assertEqual(directory.stat().st_mode & 0o777, 0o755)
        self.assertEqual(reset.snapshot(self.workspace), self.before)

    def test_foreign_owner_cli_failure_explains_why_and_preserves_untouched_state(self):
        directory = self.home / '.config/nosh'
        before = reset.snapshot(self.root)
        owner = os.getuid()
        with patch.object(reset.os, 'getuid', return_value=owner + 1):
            code, _, stderr, _ = self.invoke()
        self.assertEqual(code, 2)
        self.assertIn('cannot assume another user', stderr)
        self.assertIn('Next: stat ', stderr)
        self.assertIn(str(directory), stderr)
        self.assertIn('no reset changes were made', stderr)
        self.assertEqual(reset.snapshot(self.root), before)

    def test_permission_repair_failure_reports_the_path_and_does_not_uninstall(self):
        directory = self.home / '.local/share/nosh'
        self.write(directory / 'fixture', b'preserve if permissions cannot be repaired')
        directory.chmod(0o775)
        with patch.object(reset.os, 'fchmod', side_effect=PermissionError('fixture filesystem restriction')):
            code, stdout, stderr, _ = self.invoke()
        self.assertEqual(code, 2)
        self.assertIn(f'permission repair failed: {directory}', stderr)
        self.assertIn('operating system refused', stderr)
        self.assertIn('Next: stat ', stderr)
        self.assertIn('Stage: repairing cleanup permissions', stderr)
        self.assertNotIn('Reset complete', stdout)
        self.assertFalse(any(call[1].endswith('/uninstall-nosh.sh') for call in self.calls))
        self.assertEqual(directory.stat().st_mode & 0o777, 0o775)
        self.assertEqual(reset.snapshot(self.workspace), self.before)

    def test_mounted_and_hardlinked_targets_are_not_permission_repair_candidates(self):
        directory = self.home / '.local/share/nosh'
        fixture = self.write(directory / 'fixture', b'preserve')
        directory.chmod(0o775)
        with patch.object(Path, 'is_mount', return_value=True):
            with self.assertRaisesRegex(ValueError, 'filesystem') as raised:
                reset.checked_target(directory, ())
        self.assertIn('findmnt', str(raised.exception))
        fixture.chmod(0o666)
        outside = self.workspace / '.nosh/hardlink'
        outside.hardlink_to(fixture)
        with self.assertRaisesRegex(ValueError, 'multiply linked') as raised:
            reset.checked_target(fixture, ())
        self.assertIn('hard links', str(raised.exception))
        self.assertEqual(outside.stat().st_mode & 0o777, 0o666)

    def test_unexpected_error_after_repair_never_claims_no_repairs_were_performed(self):
        directory = self.home / '.local/share/nosh'
        self.write(directory / 'fixture', b'retained')
        directory.chmod(0o775)
        with patch.object(reset.bash_path, 'apply', side_effect=ValueError('concurrent Bash edit')):
            code, _, stderr, _ = self.invoke()
        self.assertEqual(code, 2)
        self.assertIn('concurrent Bash edit', stderr)
        self.assertIn('reset has started', stderr)
        self.assertIn('Completed: Repaired permissions:', stderr)
        self.assertNotIn('no repair was performed', stderr)
        self.assertIn('Next:', stderr)

    def test_foreign_owner_diagnostic_does_not_suggest_chmod_or_sudo_reset(self):
        directory = self.home / '.config/nosh'
        owner = directory.stat().st_uid
        with patch.object(reset.os, 'getuid', return_value=owner + 1):
            with self.assertRaisesRegex(ValueError, f'belongs to UID {owner}') as raised:
                reset.checked_target(directory, ())
        self.assertIn(f'current user is UID {owner + 1}', str(raised.exception))
        self.assertIn('Do not run reset.sh with sudo', str(raised.exception))
        self.assertNotIn('chmod', str(raised.exception))
        self.assertTrue(directory.exists())

    def test_changed_target_identity_is_not_deleted(self):
        plan = self.plan()
        original = Path(plan['paths'][0]['path'])
        original.rename(original.with_name(original.name + '-old'))
        original.mkdir()
        with self.assertRaisesRegex(ValueError, 'changed since review'):
            reset.remove_paths(plan)
        self.assertTrue(original.exists())

    def test_custom_qemu_storage_is_discovered_before_host_configuration_is_removed(self):
        config, state = host.locations(host.workspace_identity(self.workspace))
        custom = self.root / 'vm-storage'
        session = custom / 'test-vm'
        self.write(session / 'session.json', json.dumps({'workspace': str(self.workspace)}).encode())
        self.write(session / 'guest.qcow2', b'guest data')
        self.write(state / 'qemu-roots.json', json.dumps({'roots': [str(custom)]}).encode())
        plan = self.plan()
        self.assertEqual(plan['runtime']['qemu'][0]['root'], str(custom))
        self.execute(plan)
        self.assertFalse((session / 'guest.qcow2').exists())
        self.assertEqual(reset.snapshot(self.workspace), self.before)

    def test_unknown_project_json_is_preserved_on_success_and_failure(self):
        for payload in (b'{"schemaVersion":999}', b'not json at all'):
            self.write(self.workspace / '.nosh/setup.json', payload)
            self.execute(self.plan())
            self.assertEqual((self.workspace / '.nosh/setup.json').read_bytes(), payload)

    def test_saved_setup_reopens_after_reset_and_empty_project_uses_defaults(self):
        document = model.default_document(self.workspace)
        document['workloads']['dev']['command'] = ['bash', '-l']
        self.write(self.workspace / '.nosh/setup.json', json.dumps(document).encode())
        expected = model.load_document(self.workspace)
        before = reset.snapshot(self.workspace)
        self.execute(self.plan())
        self.assertEqual(model.load_document(self.workspace, create=True), expected)
        self.assertEqual(reset.snapshot(self.workspace), before)
        empty = self.root / 'empty-project'
        empty.mkdir()
        fresh = model.load_document(empty, create=True)
        self.assertEqual(fresh['schemaVersion'], model.SCHEMA_VERSION)
        self.assertEqual(fresh['revision'], 1)


if __name__ == '__main__':
    unittest.main()
