#!/usr/bin/env python3
"""Refresh orchestration fixtures; no live install or runtime is changed."""
import contextlib
import copy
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
from nosh import maintenance, refresh, refresh_project
from nosh.setup import host, model


class RefreshTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.workspace = self.root / 'workspace'
        self.workspace.mkdir()
        self.environment = patch.dict(os.environ, {'HOME': str(self.root / 'home'),
            'XDG_STATE_HOME': str(self.root / 'state'), 'XDG_CONFIG_HOME': str(self.root / 'config'),
            'XDG_DATA_HOME': str(self.root / 'data'), 'NOSH_SOURCE_KIND': 'development'})
        self.environment.start()
        self.addCleanup(self.environment.stop)
        self.installation = dict(packaged=False, sourceRoot=str(ROOT), guardPrefix='/fixture/guard',
                                 binDir=str(self.root / 'bin'), guardReady=True)
        self.runtime = dict(containers=[], guardDependencies=[], qemu=[], images=[])
        self.calls = []
        self.output = contextlib.redirect_stdout(io.StringIO())
        self.output.__enter__()
        self.addCleanup(lambda: self.output.__exit__(None, None, None))
        self.patches = contextlib.ExitStack()
        self.addCleanup(self.patches.close)
        self.patches.enter_context(patch.object(refresh.refresh_install, 'discover', return_value=self.installation))
        self.patches.enter_context(patch.object(refresh.refresh_runtime, 'discover', side_effect=lambda *a, **k: copy.deepcopy(self.runtime)))
        self.prepare = self.patches.enter_context(patch.object(refresh.refresh_install, 'prepare',
            side_effect=lambda *a, **k: self.record('prepare') or {'payload': 'fixture'}))
        self.patches.enter_context(patch.object(refresh.refresh_install, 'verify_prepared', side_effect=lambda *a: self.record('verify payload')))
        self.uninstall = self.patches.enter_context(patch.object(refresh.refresh_install, 'uninstall', side_effect=lambda *a, **k: self.record('uninstall')))
        self.reinstall = self.patches.enter_context(patch.object(refresh.refresh_install, 'reinstall', side_effect=lambda *a, **k: self.record('reinstall')))
        self.patches.enter_context(patch.object(refresh.refresh_runtime, 'stop_selected', side_effect=lambda *a, **k: self.record('stop')))
        self.remove = self.patches.enter_context(patch.object(refresh.refresh_runtime, 'remove_containers', side_effect=lambda *a, **k: self.record('remove')))

    def record(self, value):
        self.calls.append(value)

    def fake_run(self, argv, **options):
        self.calls.append(list(argv))
        output = '{}'
        if 'workspace' in argv:
            operation = argv[argv.index('workspace') + 1]
            if operation in ('reserve', 'flush'):
                token = argv[argv.index('--reservation') + 1] if '--reservation' in argv else None
                output = json.dumps({'reservation': token, 'workspace': str(self.workspace)})
        return subprocess.CompletedProcess(argv, 0, output, '')

    def journal(self, *, project_only=False, approved=True):
        plan = refresh.discover(self.workspace, ROOT, project_only=project_only, run=self.fake_run)
        directory = refresh.runs_root() / ('1' * 32)
        host.private_dir(directory)
        journal = dict(schemaVersion=1, plan=plan, stage='prepare', completed=[], results={}, approved=approved,
                       controller=refresh.stage_controller(ROOT, directory / 'controller'))
        refresh.save(directory / 'journal.json', journal)
        return journal, directory

    def test_dry_run_is_read_only_and_never_prompts_or_prepares(self):
        before = sorted(self.root.rglob('*'))
        result = refresh.main(['--workdir', str(self.workspace), '--dry-run'], source_root=ROOT,
                              run=self.fake_run, interactive=False, ask=lambda _: self.fail('prompt during preview'))
        self.assertEqual(result, 0)
        self.assertEqual(before, sorted(self.root.rglob('*')))
        self.prepare.assert_not_called()
        self.uninstall.assert_not_called()

    def test_noninteractive_apply_rejects_before_inventory(self):
        with self.assertRaisesRegex(ValueError, 'interactive terminal'):
            refresh.main(['--workdir', str(self.workspace)], run=self.fake_run, interactive=False)
        self.assertEqual(self.calls, [])

    def test_prepare_failure_keeps_existing_installation_and_no_reservation(self):
        journal, directory = self.journal()
        self.prepare.side_effect = ValueError('missing replacement dependency')
        with self.assertRaisesRegex(ValueError, 'missing replacement'):
            refresh.execute(journal, directory, run=self.fake_run)
        self.uninstall.assert_not_called()
        self.assertNotIn('stop', self.calls)
        self.assertFalse(maintenance.paths(self.workspace)[2].exists())

    def test_preparation_requires_final_approval_before_stop_or_uninstall(self):
        journal, directory = self.journal(approved=False)
        self.assertFalse(refresh.execute(journal, directory, run=self.fake_run))
        self.assertIn('prepare', self.calls)
        self.assertNotIn('stop', self.calls)
        self.uninstall.assert_not_called()
        self.assertFalse(maintenance.paths(self.workspace)[2].exists())

    def test_unavailable_guard_explains_prerequisite_before_cleanup(self):
        journal, directory = self.journal(approved=False)
        def unavailable(argv, **kwargs):
            return subprocess.CompletedProcess(argv, 1, '', 'workspace command is unavailable')
        with self.assertRaisesRegex(ValueError, 'cannot verify Guard refresh readiness'):
            refresh.execute(journal, directory, run=unavailable)
        self.uninstall.assert_not_called()
        self.assertNotIn('stop', self.calls)

    def test_rebind_checkpoint_interruption_accepts_exact_replacement_binding(self):
        journal, directory = self.journal()
        save = refresh.save
        def interrupted(path, document):
            if 'rebind replacement source' in document['completed']:
                raise OSError('checkpoint interrupted')
            save(path, document)
        with patch.object(refresh, 'save', side_effect=interrupted):
            with self.assertRaisesRegex(OSError, 'checkpoint interrupted'):
                refresh.execute(journal, directory, run=self.fake_run)
        persisted = host.read_json(directory / 'journal.json')
        self.assertNotIn('rebind replacement source', persisted['completed'])
        self.assertTrue(refresh.execute(persisted, directory, run=self.fake_run))
        self.assertEqual(self.uninstall.call_count, 1)

    def test_final_local_checkpoint_does_not_reopen_completed_guard_work(self):
        journal, directory = self.journal()
        with patch.object(maintenance, 'complete', side_effect=OSError('last checkpoint interrupted')):
            with self.assertRaisesRegex(OSError, 'last checkpoint interrupted'):
                refresh.execute(journal, directory, run=self.fake_run)
        persisted = host.read_json(directory / 'journal.json')
        self.assertIn('release Guard reservation', persisted['completed'])
        self.runtime['guardDependencies'] = [dict(id='new', running=True)]
        self.assertTrue(refresh.execute(persisted, directory, run=self.fake_run))
        self.assertFalse(maintenance.paths(None)[2].exists())
        self.assertEqual(self.uninstall.call_count, 1)

    def test_interrupted_reinstall_retains_reservation_and_resumes_completed_steps(self):
        journal, directory = self.journal()
        self.reinstall.side_effect = ValueError('fixture interrupted reinstall')
        with self.assertRaisesRegex(ValueError, 'fixture interrupted'):
            refresh.execute(journal, directory, run=self.fake_run)
        self.assertTrue(maintenance.paths(self.workspace)[2].exists())
        self.assertEqual(self.uninstall.call_count, 1)
        self.assertNotIn('complete', journal['stage'])
        self.reinstall.side_effect = lambda *a, **k: self.record('reinstall')
        loaded = host.read_json(directory / 'journal.json')
        self.assertTrue(refresh.execute(loaded, directory, run=self.fake_run))
        self.assertEqual(self.uninstall.call_count, 1)
        self.assertEqual(self.prepare.call_count, 1)
        self.assertEqual(self.calls.count('stop'), 1)
        self.assertFalse(maintenance.paths(self.workspace)[2].exists())
        self.assertEqual(loaded['stage'], 'complete')
        reservation = next(argv for argv in self.calls if isinstance(argv, list) and 'reserve' in argv)
        self.assertIn('--all-workspaces', reservation)
        self.assertLess(self.calls.index(reservation), self.calls.index('uninstall'))

    def test_prepare_retry_uses_fresh_attempt_directory(self):
        journal, directory = self.journal()
        self.prepare.side_effect = [ValueError('partial staging'), {'payload': 'fixture'}]
        with self.assertRaises(ValueError):
            refresh.execute(journal, directory, run=self.fake_run)
        refresh.execute(journal, directory, run=self.fake_run)
        attempts = [call.args[1] for call in self.prepare.call_args_list]
        self.assertNotEqual(attempts[0], attempts[1])

    def test_project_only_flush_clears_authority_before_settings_and_preserves_data(self):
        model.save_document(self.workspace, model.default_document(self.workspace), expected_revision=0)
        evidence = self.workspace / '.nosh/evidence.txt'
        evidence.write_text('retained evidence')
        journal, directory = self.journal(project_only=True)
        refresh.execute(journal, directory, run=self.fake_run)
        self.prepare.assert_not_called()
        self.uninstall.assert_not_called()
        self.assertEqual(evidence.read_text(), 'retained evidence')
        self.assertTrue((directory / 'project-backup/setup.original').is_file())
        completed = journal['completed']
        self.assertLess(completed.index('clear workspace authority'), completed.index('flush workspace settings'))
        self.assertLess(completed.index('flush workspace settings'), completed.index('release Guard reservation'))
        reservation = next(argv for argv in self.calls if isinstance(argv, list) and 'reserve' in argv)
        self.assertNotIn('--all-workspaces', reservation)
        self.assertTrue(self.remove.call_args.kwargs['guard'])

    def test_changed_settings_are_rejected_before_any_destructive_step(self):
        journal, directory = self.journal(project_only=True)
        model.save_document(self.workspace, model.default_document(self.workspace), expected_revision=0)
        with self.assertRaisesRegex(ValueError, 'settings changed'):
            refresh.execute(journal, directory, run=self.fake_run)
        self.assertNotIn('stop', self.calls)
        self.assertFalse(maintenance.paths(self.workspace)[2].exists())

    def test_new_workspace_container_is_not_inferred_as_removable(self):
        journal, directory = self.journal(project_only=True)
        self.runtime['containers'] = [dict(id='a' * 64, image='sha256:' + '1' * 64,
            guardRun=None, pair=None, workspace=str(self.workspace), running=False, name='new')]
        with self.assertRaisesRegex(ValueError, 'containers changed'):
            refresh.execute(journal, directory, run=self.fake_run)
        self.remove.assert_not_called()

    def test_new_guard_dependency_blocks_reinstall(self):
        journal, directory = self.journal()
        self.runtime['guardDependencies'] = [dict(id='b' * 64, running=True)]
        with self.assertRaisesRegex(ValueError, 'another Guard session'):
            refresh.execute(journal, directory, run=self.fake_run)
        self.uninstall.assert_not_called()

    def test_controller_tamper_rejected_before_prepare(self):
        journal, directory = self.journal()
        script = directory / 'controller/scripts/nosh-refresh.py'
        script.write_text('changed')
        with self.assertRaisesRegex(ValueError, 'controller changed'):
            refresh.execute(journal, directory, run=self.fake_run)
        self.prepare.assert_not_called()

    def test_staged_controller_is_independent_and_can_open_help(self):
        _, directory = self.journal()
        result = subprocess.run([sys.executable, '-I', '-S', str(directory / 'controller/scripts/nosh-refresh.py'), '--help'],
                                capture_output=True, text=True, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('--resume', result.stdout)

    def test_launch_admission_persists_after_refresh_failure(self):
        with self.assertRaisesRegex(ValueError, 'fixture failure'):
            with maintenance.reserve(self.workspace, 'run-one', 'fixture recovery'):
                with self.assertRaisesRegex(ValueError, 'refresh is in progress'):
                    with maintenance.launch_reservation(self.workspace):
                        self.fail('launch admitted')
                raise ValueError('fixture failure')
        with self.assertRaisesRegex(ValueError, 'refresh is pending'):
            with maintenance.launch_reservation(self.workspace):
                self.fail('launch admitted')
        other = self.root / 'other'
        other.mkdir()
        with maintenance.launch_reservation(other):
            pass
        with maintenance.reserve(self.workspace, 'run-one', 'fixture recovery'):
            maintenance.complete(self.workspace, 'run-one')
        with maintenance.launch_reservation(self.workspace):
            pass

    def test_refresh_cannot_race_existing_start(self):
        with maintenance.launch_reservation(self.workspace):
            with self.assertRaisesRegex(ValueError, 'startup is still in progress'):
                with maintenance.reserve(self.workspace, 'run-two', 'fixture recovery'):
                    self.fail('refresh admitted')
        self.assertFalse(maintenance.paths(self.workspace)[2].exists())

    def test_full_refresh_pauses_other_workspaces_across_interruption(self):
        other = self.root / 'other'
        other.mkdir()
        with maintenance.reserve(self.workspace, 'full', 'recovery', all_workspaces=True):
            with self.assertRaisesRegex(ValueError, 'refresh is in progress'):
                with maintenance.launch_reservation(other):
                    self.fail('foreign launch admitted during full refresh')
        with self.assertRaisesRegex(ValueError, 'refresh is pending'):
            with maintenance.launch_reservation(other):
                self.fail('foreign launch admitted after interruption')
        with maintenance.reserve(self.workspace, 'full', 'recovery', all_workspaces=True):
            maintenance.complete(self.workspace, 'full')
        with maintenance.launch_reservation(other):
            pass

    def test_full_refresh_waits_for_existing_foreign_foreground_work(self):
        other = self.root / 'other'
        other.mkdir()
        with maintenance.launch_reservation(other):
            with self.assertRaisesRegex(ValueError, 'foreground workload'):
                with maintenance.reserve(self.workspace, 'full', 'recovery', all_workspaces=True):
                    self.fail('full refresh admitted during active work')
        self.assertFalse(maintenance.paths(None)[2].exists())

    def test_reservation_publication_failure_does_not_leave_truncated_record(self):
        with patch.object(maintenance.os, 'replace', side_effect=OSError('interrupted publication')):
            with self.assertRaisesRegex(OSError, 'interrupted publication'):
                with maintenance.reserve(self.workspace, 'atomic', 'recovery'):
                    self.fail('unpublished reservation admitted')
        self.assertFalse(maintenance.paths(self.workspace)[2].exists())
        self.assertEqual(list(maintenance.paths(self.workspace)[0].glob('*.tmp')), [])
        with maintenance.launch_reservation(self.workspace):
            pass

    def test_publication_preserves_changed_image_reference(self):
        records = [dict(reference='fixture:dev', id='sha256:' + '1' * 64, oldId='sha256:' + '2' * 64)]
        def image_run(argv, **kwargs):
            output = '' if argv[:2] == ['docker', 'ps'] else json.dumps([{'Id': 'sha256:' + '3' * 64}])
            return subprocess.CompletedProcess(argv, 0, output, '')
        with self.assertRaisesRegex(ValueError, 'image reference changed'):
            refresh.check_publication({'workspace': str(self.workspace)}, records, run=image_run)

    def test_image_retirement_requires_reviewed_ownership(self):
        plan = {'workspace': str(self.workspace), 'removeImages': ['sha256:foreign'],
                'runtime': {'images': [{'id': 'sha256:foreign', 'exclusive': False}]}}
        with self.assertRaisesRegex(ValueError, 'reviewed ownership'):
            refresh.retire_images(plan, run=lambda *a, **k: self.fail('Docker called before ownership check'))


if __name__ == '__main__':
    unittest.main()
