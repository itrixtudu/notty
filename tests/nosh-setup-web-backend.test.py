"""The localhost API preserves setup revisions and owns PTY job cleanup."""
import copy
import json
import os
from pathlib import Path
import signal
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'lib'))
from nosh.setup import web_backend as web


class WebBackendTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.workspace = self.root / 'workspace'
        self.workspace.mkdir()
        env = patch.dict(os.environ, {'XDG_STATE_HOME': str(self.root / 'state'),
                                     'XDG_CONFIG_HOME': str(self.root / 'config'),
                                     'NOSH_SETUP_SESSION_DIR': ''})
        env.start()
        self.addCleanup(env.stop)
        self.backend = web.Backend(self.workspace, repo=ROOT, state_dir=self.root / 'jobs', grace_seconds=0.1)
        self.addCleanup(self.backend.shutdown)

    def save(self):
        current = self.backend.dispatch('GET', '/api/setup/state')
        return self.backend.dispatch('PUT', '/api/setup/state',
                                     {'document': current['document'], 'revision': current['revision']})

    def launch(self, source):
        revision = self.save()['revision']
        with patch.object(self.backend, '_command', return_value=[sys.executable, '-u', '-c', source]):
            return self.backend.dispatch('POST', '/api/setup/jobs',
                                         {'action': 'build', 'phase': 'dev', 'revision': revision})

    def wait_for(self, job, predicate=lambda job: job['status'] not in web.ACTIVE):
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            result = self.backend.dispatch('GET', '/api/setup/jobs/' + job['id'])
            if predicate(result):
                return result
            time.sleep(0.01)
        self.fail('Job did not reach expected state: ' + repr(result))

    def test_capture_inventory_and_actions_are_scoped_to_owner_and_workspace(self):
        selected = {'captureId': 'burp-example', 'ownerUid': os.getuid(), 'workspace': str(self.workspace)}
        foreign_owner = {**selected, 'captureId': 'foreign-owner', 'ownerUid': os.getuid() + 1}
        foreign_workspace = {**selected, 'captureId': 'foreign-workspace', 'workspace': '/elsewhere'}
        def command(operation, capture_id=None, privileged=False):
            if operation == 'list':
                return {'captures': [selected, foreign_owner, foreign_workspace] if privileged else []}
            return {'captureId': capture_id, 'privileged': privileged, 'operation': operation}
        with patch.object(self.backend, '_capture_command', side_effect=command):
            inventory = self.backend.dispatch('GET', '/api/setup/captures')
            self.assertEqual([item['captureId'] for item in inventory['captures']], ['burp-example'])
            opened = self.backend.dispatch('POST', '/api/setup/captures/burp-example/open', {})
            self.assertEqual(opened, {'captureId': 'burp-example', 'privileged': True, 'operation': 'open'})
            for identifier in ('foreign-owner', 'foreign-workspace'):
                with self.assertRaises(web.ApiError) as caught:
                    self.backend.dispatch('POST', f'/api/setup/captures/{identifier}/stop', {})
                self.assertEqual(caught.exception.status, 404)
        self.assertFalse((self.workspace / '.nosh').exists())

    def test_read_does_not_create_project_and_saves_detect_conflicts(self):
        initial = self.backend.dispatch('GET', '/api/setup/state')
        self.assertFalse(initial['configured'])
        self.assertEqual(initial['revision'], 0)
        self.assertFalse((self.workspace / '.nosh').exists())
        saved = self.save()
        self.assertEqual(saved['revision'], 1)
        with self.assertRaises(web.ApiError) as caught:
            self.backend.dispatch('PUT', '/api/setup/state', {'document': initial['document'], 'revision': 0})
        self.assertEqual(caught.exception.status, 409)
        invalid = copy.deepcopy(saved['document'])
        invalid['workloads']['build']['mode'] = 'enforce'
        with self.assertRaises(web.ApiError):
            self.backend.dispatch('PUT', '/api/setup/state', {'document': invalid, 'revision': 1})
        self.assertEqual(self.backend.dispatch('GET', '/api/setup/state')['revision'], 1)

    def test_job_rejects_arbitrary_commands_and_stale_revisions(self):
        revision = self.save()['revision']
        for body in ({'action': 'shell', 'revision': revision},
                     {'action': 'build', 'revision': revision, 'options': {'command': ['echo', 'unsafe']}},
                     {'action': 'build', 'revision': 0}):
            with self.subTest(body=body), self.assertRaises(web.ApiError):
                self.backend.dispatch('POST', '/api/setup/jobs', body)
        self.assertEqual(self.backend.dispatch('GET', '/api/setup/jobs'), {'jobs': []})

    def test_changed_build_metadata_preserves_editor_and_unrelated_saves(self):
        saved = self.save()
        document = saved['document']
        document['workloads']['build']['image'].update(source='dockerfile', reference='fixture',
            dockerfile='Dockerfile', target='')
        path = self.workspace / 'Dockerfile'
        original = b'# nosh-image: {"version":2,"features":[]}\nFROM scratch\n'
        path.write_bytes(original)
        web.model.document_path(self.workspace).write_text(json.dumps(document))
        state = self.backend.dispatch('GET', '/api/setup/state')
        self.assertTrue(state['configured'])
        self.assertEqual(state['compatibility']['workloads']['dev'], [])
        self.assertIn('version=2', state['compatibility']['workloads']['build'][0]['message'])
        state['document']['workloads']['dev']['displayName'] = 'Repaired independently'
        updated = self.backend.dispatch('PUT', '/api/setup/state', {'document': state['document'],
            'revision': state['revision'], 'featureSnapshots': state['featureSnapshots']})
        self.assertEqual(updated['document']['workloads']['dev']['displayName'], 'Repaired independently')
        self.assertEqual(path.read_bytes(), original)
        self.assertTrue(updated['compatibility']['workloads']['build'])

    def test_removed_graph_node_is_reported_and_can_be_replaced(self):
        saved = self.save()
        document = saved['document']
        document['imageGraph'] = {'version': 1, 'nodes': [
            {'id': 'base', 'kind': 'existing', 'label': 'Base', 'tag': 'fixture:base'},
            {'id': 'old', 'kind': 'feature', 'label': 'Retired', 'tag': 'fixture:old',
             'parentId': 'base', 'feature': 'retired-feature'}]}
        document['workloads']['build']['image'] = {'source': 'managed', 'nodeId': 'old'}
        web.model.document_path(self.workspace).write_text(json.dumps(document))
        state = self.backend.dispatch('GET', '/api/setup/state')
        self.assertIn('old', state['compatibility']['nodes'])
        self.assertTrue(state['compatibility']['workloads']['build'])
        state['document']['imageGraph']['nodes'][1]['feature'] = 'node'
        fixed = self.backend.dispatch('PUT', '/api/setup/state', {'document': state['document'], 'revision': state['revision']})
        self.assertEqual(fixed['compatibility']['nodes'], {})
        self.assertEqual(fixed['compatibility']['workloads']['build'], [])

    def test_removed_workload_control_is_preserved_until_explicitly_removed(self):
        saved = self.save()
        document = saved['document']
        document['workloads']['build']['retiredControl'] = {'keep': 'original'}
        web.model.document_path(self.workspace).write_text(json.dumps(document))
        state = self.backend.dispatch('GET', '/api/setup/state')
        self.assertIn('retiredControl', state['compatibility']['workloads']['build'][0]['message'])
        state['document']['workloads']['dev']['displayName'] = 'Independent edit'
        preserved = self.backend.dispatch('PUT', '/api/setup/state', {'document': state['document'], 'revision': state['revision']})
        self.assertEqual(preserved['document']['workloads']['build']['retiredControl'], {'keep': 'original'})
        del preserved['document']['workloads']['build']['retiredControl']
        repaired = self.backend.dispatch('PUT', '/api/setup/state', {'document': preserved['document'], 'revision': preserved['revision']})
        self.assertEqual(repaired['compatibility']['workloads']['build'], [])

    def test_retired_dockerfile_feature_can_be_preserved_then_explicitly_removed(self):
        saved = self.save()
        document = saved['document']
        document['workloads']['build']['image'].update(source='dockerfile', reference='fixture', dockerfile='Dockerfile', target='')
        original = b'# nosh-image: {"version":1,"features":["retired-feature"]}\nFROM scratch\n'
        path = self.workspace / 'Dockerfile'
        path.write_bytes(original)
        web.model.document_path(self.workspace).write_text(json.dumps(document))
        state = self.backend.dispatch('GET', '/api/setup/state')
        self.assertEqual(state['document']['workloads']['build']['image']['features'], ['retired-feature'])
        state['document']['workloads']['dev']['displayName'] = 'Independent edit'
        state = self.backend.dispatch('PUT', '/api/setup/state', {'document': state['document'],
            'revision': state['revision'], 'featureSnapshots': state['featureSnapshots']})
        self.assertEqual(path.read_bytes(), original)
        state['document']['workloads']['build']['image']['features'] = []
        fixed = self.backend.dispatch('PUT', '/api/setup/state', {'document': state['document'],
            'revision': state['revision'], 'featureSnapshots': state['featureSnapshots']})
        self.assertEqual(fixed['compatibility']['workloads']['build'], [])
        self.assertNotIn(b'retired-feature', path.read_bytes())

    def test_workspace_transfer_paths_reject_escape_and_symlinks(self):
        (self.workspace / 'link').symlink_to(self.root)
        for path in ('../outside.json', '/etc/passwd', 'link/out.json', '.'):
            with self.subTest(path=path), self.assertRaises(web.ApiError):
                self.backend._command('export', 'dev', {'output': path})
        command = self.backend._command('export', 'dev', {'output': 'export.json'})
        self.assertIn(str(self.workspace / 'export.json'), command)

    def test_compose_uses_typed_image_operation(self):
        for phase in ('dev', 'build', 'run'):
            self.assertEqual(self.backend._command('compose', phase, {})[4:],
                             ['compose', phase, '--workdir', str(self.workspace)])
        with self.assertRaises(web.ApiError):
            self.backend._command('compose', 'dev', {'command': ['unexpected']})

    def test_enforced_profile_rejected_before_job_creation_but_tool_history_allowed(self):
        current = self.backend.dispatch('GET', '/api/setup/state')
        for phase in ('dev', 'run'):
            current['document']['workloads'][phase]['mode'] = 'enforce'
        saved = self.backend.dispatch('PUT', '/api/setup/state',
                                      {'document': current['document'], 'revision': current['revision']})
        for phase in ('dev', 'run'):
            for kind in ('net', 'exec'):
                with self.subTest(phase=phase, kind=kind), self.assertRaisesRegex(web.ApiError, 'Profiling with enforcement'):
                    self.backend.dispatch('POST', '/api/setup/jobs', {
                        'action': 'profile', 'phase': phase, 'revision': saved['revision'], 'options': {'kind': kind}})
        self.assertIn('--tools-init', self.backend._command('profile', 'dev', {'kind': 'tools'}))
        self.assertEqual(self.backend.dispatch('GET', '/api/setup/jobs'), {'jobs': []})
        self.assertEqual(self.backend.dispatch('GET', '/api/setup/state')['document'], saved['document'])

    def test_build_profiling_rejects_unsupported_options_before_job_creation(self):
        saved = self.save()
        for options in ({'kind': 'exec'}, {'kind': 'tools'}, {'kind': 'net', 'duration': 10}):
            with self.subTest(options=options), self.assertRaises(web.ApiError):
                self.backend.dispatch('POST', '/api/setup/jobs', {
                    'action': 'profile', 'phase': 'build', 'revision': saved['revision'], 'options': options})
        self.assertIn('profile', self.backend._command('profile', 'build', {'kind': 'net'}))
        saved['document']['workloads']['build']['containerImage'] = {'enabled': True, 'backend': 'qemu'}
        saved = self.backend.dispatch('PUT', '/api/setup/state',
                                      {'document': saved['document'], 'revision': saved['revision']})
        with self.assertRaisesRegex(web.ApiError, 'archive profiling'):
            self.backend.dispatch('POST', '/api/setup/jobs', {
                'action': 'profile', 'phase': 'build', 'revision': saved['revision'], 'options': {'kind': 'net'}})
        self.assertEqual(self.backend.dispatch('GET', '/api/setup/jobs'), {'jobs': []})

    def test_terminal_is_controlling_tty_and_accepts_input_and_resize(self):
        job = self.launch("import os,sys,fcntl,termios,struct; print('TTY',os.isatty(0),os.tcgetpgrp(0)==os.getpgrp(),flush=True); s=input(); print('READ',s,flush=True); print('SIZE',struct.unpack('HHHH',fcntl.ioctl(0,termios.TIOCGWINSZ,b'0'*8))[:2],flush=True)")
        first = self.wait_for(job, lambda result: 'TTY True True' in result['output'])
        base = '/api/setup/jobs/' + job['id']
        self.backend.dispatch('POST', base + '/resize', {'cols': 92, 'rows': 31})
        self.backend.dispatch('POST', base + '/input', {'data': 'hello\n'})
        final = self.wait_for(job)
        self.assertEqual(final['status'], 'succeeded')
        self.assertIn('READ hello', final['output'])
        self.assertIn('SIZE (31, 92)', final['output'])
        delta = self.backend.dispatch('GET', base + '?cursor=' + str(first['cursor']))
        self.assertEqual(delta['outputStart'], first['cursor'])
        self.assertNotIn('TTY True True', delta['output'])
        with self.assertRaises(web.ApiError):
            self.backend.dispatch('POST', base + '/input', {'data': 'no\n'})

    def test_active_job_blocks_duplicate_and_save(self):
        job = self.launch("import time; print('ready',flush=True); time.sleep(30)")
        self.wait_for(job, lambda result: 'ready' in result['output'])
        with self.assertRaises(web.ApiError) as caught:
            self.backend.dispatch('POST', '/api/setup/jobs', {'action': 'build', 'revision': 1})
        self.assertEqual(caught.exception.code, 'job_active')
        with self.assertRaises(web.ApiError):
            self.save()
        self.backend.dispatch('POST', '/api/setup/jobs/' + job['id'] + '/stop', {})
        self.assertEqual(self.wait_for(job)['status'], 'cancelled')

    def test_stop_escalates_to_kill_and_shutdown_waits(self):
        job = self.launch("import os,time,signal; signal.signal(signal.SIGINT,signal.SIG_IGN); signal.signal(signal.SIGTERM,signal.SIG_IGN); print('ready',os.getpid(),flush=True); time.sleep(30)")
        output = self.wait_for(job, lambda result: 'ready' in result['output'])['output']
        pid = int(output.strip().split()[-1])
        self.backend.shutdown()
        self.assertEqual(self.wait_for(job)['status'], 'cancelled')
        with self.assertRaises(ProcessLookupError):
            os.kill(pid, 0)

    def test_history_is_private_bounded_and_failed_jobs_are_not_replayed(self):
        job = self.launch("import sys; print('X'*300000); sys.exit(7)")
        final = self.wait_for(job)
        self.assertEqual(final['status'], 'failed')
        self.assertEqual(final['exitCode'], 7)
        self.assertLessEqual(len(final['output']), web.MAX_OUTPUT)
        self.assertGreater(final['baseCursor'], 0)
        self.assertEqual(final['cursor'] - final['baseCursor'], len(final['output']))
        history = self.root / 'jobs/jobs.json'
        self.assertEqual(history.stat().st_mode & 0o777, 0o600)
        value = json.loads(history.read_text())
        value['jobs'][0]['status'] = 'running'
        history.write_text(json.dumps(value))
        reopened = web.Backend(self.workspace, repo=ROOT, state_dir=self.root / 'jobs')
        self.addCleanup(reopened.shutdown)
        loaded = reopened.dispatch('GET', '/api/setup/jobs')['jobs']
        self.assertEqual(loaded[0]['status'], 'interrupted')
        self.assertFalse(reopened.live)

    def test_preferences_detect_stale_snapshot_and_validate_before_writes(self):
        snapshot = self.backend.dispatch('GET', '/api/setup/preferences')
        changed = copy.deepcopy(snapshot)
        changed['defaults']['devCommand'] = ['bash']
        changed['aliases']['project']['ll'] = 'ls -la'
        self.backend.dispatch('PUT', '/api/setup/preferences', {**changed, 'expected': snapshot})
        with self.assertRaises(web.ApiError) as caught:
            self.backend.dispatch('PUT', '/api/setup/preferences', {**snapshot, 'expected': snapshot})
        self.assertEqual(caught.exception.status, 409)
        bad = copy.deepcopy(changed)
        bad['aliases']['global']['bad name'] = 'echo no'
        with self.assertRaises(web.ApiError):
            self.backend.dispatch('PUT', '/api/setup/preferences', {**bad, 'expected': changed})
        self.assertEqual(self.backend.dispatch('GET', '/api/setup/preferences'), changed)

    def test_dockerfile_features_are_saved_and_external_edits_conflict(self):
        filename = self.workspace / 'Dockerfile.nosh-demo'
        filename.write_text('ARG NOSH_IMAGE=nosh\nFROM ${NOSH_IMAGE}\n')
        current = self.backend.dispatch('GET', '/api/setup/state')
        image = current['document']['workloads']['dev']['image']
        image.update(source='dockerfile', reference='test-dev', dockerfile=filename.name, features=['python'])
        saved = self.backend.dispatch('PUT', '/api/setup/state',
                                      {key: current[key] for key in ('document', 'revision', 'featureSnapshots')})
        self.assertIn('"features":["python"]', filename.read_text())
        self.assertEqual(saved['document']['workloads']['dev']['image']['features'], ['python'])
        filename.write_text(filename.read_text() + '# edited outside setup\n')
        with self.assertRaises(web.ApiError) as caught:
            self.backend.dispatch('PUT', '/api/setup/state',
                                  {key: saved[key] for key in ('document', 'revision', 'featureSnapshots')})
        self.assertEqual(caught.exception.status, 409)
        self.assertEqual(self.backend.dispatch('GET', '/api/setup/state')['revision'], 1)

    def test_image_metadata_reads_only_bounded_workspace_files(self):
        (self.workspace / 'Dockerfile.custom').write_text('FROM busybox\n')
        result = self.backend.dispatch('GET', '/api/setup/image-metadata?file=Dockerfile.custom')
        self.assertEqual(result['features'], [])
        self.assertEqual(len(result['snapshot']), 64)
        with self.assertRaises(web.ApiError):
            self.backend.dispatch('GET', '/api/setup/image-metadata?file=../outside')

    def test_mcp_inputs_and_host_actions_use_fixed_operation_vocabulary(self):
        argv = self.backend._command('policies-mcp', 'dev', {'name': 'MCP', 'revision': 'v1', 'notty': True})
        self.assertIn('--notty', argv)
        self.assertNotIn('--collab', argv)
        for options in ({'key': 'install'}, {'key': 'launchers'}, {'key': 'network'}, {'key': '/bin/bash'}):
            with self.assertRaises(web.ApiError):
                self.backend._command('host-action', 'dev', options)

    def test_source_binding_change_requires_explicit_adoption(self):
        self.save()
        alternative = self.root / 'other-source'
        alternative.mkdir()
        self.backend.repo = alternative
        with self.assertRaises(web.ApiError):
            self.save()
        self.assertEqual(self.backend.dispatch('GET', '/api/setup/state')['sourceBinding']['status'], 'mismatch')

    def test_activate_requires_explicit_confirmation_and_session_identity(self):
        for options in ({'review': 'a' * 64, 'decisionDigest': 'b' * 64, 'confirmed': False},
                        {'review': '/tmp/arbitrary', 'decisionDigest': 'b' * 64, 'confirmed': True}):
            with self.subTest(options=options), self.assertRaises((web.ApiError, ModuleNotFoundError)):
                self.backend._command('activate', 'dev', options)

    def test_job_history_refuses_symlink(self):
        history = self.root / 'jobs/jobs.json'
        (self.root / 'outside').write_text('{}')
        history.symlink_to(self.root / 'outside')
        with self.assertRaisesRegex(ValueError, 'Unsafe setup job history'):
            web.Backend(self.workspace, repo=ROOT, state_dir=self.root / 'jobs')


if __name__ == '__main__':
    unittest.main()
