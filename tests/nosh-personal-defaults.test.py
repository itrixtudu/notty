#!/usr/bin/env python3
"""Personal settings and DEV sessions, with Docker calls recorded in isolation."""
import copy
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
from nosh.setup import actions, defaults, model


class PersonalDefaultsTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        environment = patch.dict(os.environ, {'XDG_CONFIG_HOME': str(self.root / 'config')})
        environment.start()
        self.addCleanup(environment.stop)
        self.workload = model.default_document(self.root)['workloads']['dev']
        self.command = ['codex', 'resume', '--dangerously-bypass-approvals-and-sandbox']

    def test_image_inheritance_preserves_project_and_settings(self):
        defaults.save({'devCommand': self.command, 'devImage': 'global:latest'})
        inherited = model.default_document(self.root)['workloads']['dev']
        inherited['image'].update(source='existing', reference='')
        self.assertEqual(defaults.resolve_image(inherited)['image']['reference'], 'global:latest')
        self.assertEqual(inherited['image']['reference'], '')
        inherited['image']['reference'] = 'project:latest'
        self.assertEqual(defaults.resolve_image(inherited)['image']['reference'], 'project:latest')
        self.assertEqual(defaults.load()['devCommand'], self.command)
        defaults.save({'devCommand': self.command, 'devImage': ''})
        inherited['image']['reference'] = ''
        with self.assertRaisesRegex(ValueError, 'No project or global'):
            defaults.resolve_image(inherited)

    def test_missing_settings_read_does_not_create_files(self):
        self.assertEqual(defaults.resolve({}), ([], 'image default'))
        self.assertFalse(defaults.path().exists())

    def test_save_and_override_precedence(self):
        defaults.save({'devCommand': self.command})
        self.assertEqual(defaults.path().stat().st_mode & 0o777, 0o600)
        self.assertEqual(defaults.resolve({}), (self.command, 'personal'))
        self.assertEqual(defaults.resolve({'command': ['custom']}), (['custom'], 'project'))
        self.assertEqual(defaults.resolve({'command': ['custom']}, shell=True),
                         (['/bin/bash'], 'shell override'))
        defaults.save({'devCommand': []})
        self.assertEqual(defaults.resolve({}), ([], 'image default'))

    def test_invalid_settings_are_actionable_and_shell_can_recover(self):
        defaults.path().parent.mkdir(parents=True)
        for value in ('{', '{"devCommand":"codex"}', '{"devCommand":[""]}',
                      '{"devCommand":[1]}', '{"other":[]}'):
            defaults.path().write_text(value)
            with self.assertRaisesRegex(ValueError, 'defaults.json'):
                defaults.resolve({})
            self.assertEqual(defaults.resolve({}, shell=True)[0], ['/bin/bash'])

    def test_personal_wrapper_preserves_literals_and_reaches_bash_after_failure(self):
        payload = str(self.root / 'must-not-exist')
        literal = f'$(touch {payload}); `touch {payload}`'
        command = ['python3', '-c', 'import sys; print(repr(sys.argv[1:])); sys.exit(9)',
                   literal, '', 'line one\nline two']
        result = subprocess.run(defaults.session_command(command, 'personal'),
                                input='printf "BASH_REACHED\\n"\n', text=True, capture_output=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(repr(command[3:]), result.stdout)
        self.assertIn('BASH_REACHED', result.stdout)
        self.assertIn('exited 9', result.stderr)
        self.assertFalse(Path(payload).exists())

    def planned_session(self):
        defaults.save({'devCommand': self.command})
        before = copy.deepcopy(self.workload)
        plan = actions.plan_actions(ROOT, self.root, 'dev', self.workload, 'start')[0]
        self.assertEqual(self.workload, before)
        return (json.loads(plan[plan.index('--run-json') + 1]),
                json.loads(plan[plan.index('--session-json') + 1]))

    def test_each_container_state_executes_once_and_only_creator_cleans_up(self):
        launch, session = self.planned_session()
        self.assertNotIn('codex', launch)
        identity = 'a' * 64
        name = launch[launch.index('--name') + 1]
        for state in ('absent', 'running', 'exited'):
            calls = []
            def run(argv, **kwargs):
                calls.append(argv)
                output = ''
                if argv[:3] == ['docker', 'container', 'ls']:
                    output = '' if state == 'absent' else identity
                elif argv[:3] == ['docker', 'image', 'inspect']:
                    output = json.dumps('sha256:' + 'b' * 64)
                elif argv[:3] == ['docker', 'container', 'inspect']:
                    output = json.dumps([{'Id': identity, 'Name': '/' + name,
                        'Image': 'sha256:' + 'b' * 64, 'Config': {'Labels': {'io.notty.setup.workspace': str(self.root),
                            'io.notty.setup.workload': 'dev', 'io.notty.setup.mode': 'unmanaged'}},
                        'Mounts': [{'Type': 'bind', 'Source': str(self.root), 'Destination': str(self.root), 'RW': True}],
                        'State': {'Status': state}}])
                elif argv[:2] == ['docker', 'run']:
                    output = identity
                return subprocess.CompletedProcess(argv, 0, output, '')
            result = actions.run_dev_session(launch, self.root, session, run=run)
            self.assertEqual(result.returncode, 0)
            executions = [argv for argv in calls if argv[:2] == ['docker', 'exec']]
            self.assertEqual(len(executions), 1)
            self.assertEqual(executions[0][-len(session):], session)
            self.assertEqual(executions[0][executions[0].index('--workdir') + 1], str(self.root))
            self.assertEqual(any(argv[:2] == ['docker', 'stop'] for argv in calls), state == 'absent')
            self.assertEqual(any(argv[:2] == ['docker', 'start'] for argv in calls), state == 'exited')

    def test_managed_command_is_resolved_before_admission(self):
        defaults.save({'devCommand': self.command})
        self.workload['mode'] = 'observe'
        plan = actions.plan_actions(ROOT, self.root, 'dev', self.workload, 'profile')[0]
        launch = json.loads(plan[plan.index('--application-launch') + 1])
        self.assertEqual(launch['command'][-3:], self.command)
        self.assertIn('learn', plan)
        self.assertNotIn('docker', plan)

    def test_multiple_projects_and_second_terminal_preserve_directory_identity(self):
        defaults.save({'devCommand': self.command})
        projects = [self.root / 'notty', self.root / 'ghostty']
        calls = []
        containers = {}
        sessions = {}
        launches = {}
        for project in projects:
            project.mkdir()
            plan = actions.plan_actions(ROOT, project, 'dev', self.workload, 'start')[0]
            launches[project] = json.loads(plan[plan.index('--run-json') + 1])
            sessions[project] = json.loads(plan[plan.index('--session-json') + 1])
            launch = launches[project]
            # Assert the user-visible contract, independently of planner helpers.
            self.assertEqual(launch[launch.index('--name') + 1], project.name)
            self.assertEqual(launch[launch.index('--hostname') + 1], project.name)
            self.assertEqual(launch[launch.index('--workdir') + 1], str(project))
            self.assertIn(f'type=bind,source={project},target={project}', launch)

        def run(argv, **kwargs):
            calls.append(list(argv))
            output = ''
            if argv[:3] == ['docker', 'container', 'ls']:
                name = argv[argv.index('--filter') + 1].removeprefix('name=^/').removesuffix('$')
                output = containers.get(name, {}).get('Id', '')
            elif argv[:3] == ['docker', 'image', 'inspect']:
                output = json.dumps('sha256:' + 'b' * 64)
            elif argv[:3] == ['docker', 'container', 'inspect']:
                output = json.dumps([next(c for c in containers.values() if c['Id'] == argv[3])])
            elif argv[:2] == ['docker', 'run']:
                name = argv[argv.index('--name') + 1]
                self.assertNotIn(name, containers)
                identity = ('a' if name == 'notty' else 'b') * 64
                labels = dict(argv[i + 1].split('=', 1) for i, arg in enumerate(argv) if arg == '--label')
                containers[name] = {'Id': identity, 'Name': '/' + name,
                    'Image': 'sha256:' + 'b' * 64, 'Config': {'Labels': labels}, 'State': {'Status': 'running'},
                    'Mounts': [{'Type': 'bind', 'Source': labels['io.notty.setup.workspace'],
                                'Destination': labels['io.notty.setup.workspace'], 'RW': True}]}
                output = identity
            elif argv[:2] == ['docker', 'exec']:
                project = Path(kwargs['cwd'])
                identity = containers[project.name]['Id']
                self.assertIn(identity, argv)
                self.assertEqual(argv[argv.index('--workdir') + 1], str(project))
                self.assertEqual(argv[-len(sessions[project]):], sessions[project])
                if project == projects[0] and sum(c[:2] == ['docker', 'exec'] for c in calls) == 1:
                    # The first terminal remains open while another project and
                    # another terminal in this project are launched.
                    other = projects[1]
                    actions.run_dev_session(launches[other], other, sessions[other], run=run)
                    before = len(calls)
                    actions.run_dev_session(launches[project], project, sessions[project], run=run)
                    repeated = calls[before:]
                    self.assertEqual([c[:3] for c in repeated[:2]],
                        [['docker', 'container', 'ls'], ['docker', 'container', 'inspect']])
                    self.assertEqual(repeated[-1][:2], ['docker', 'exec'])
                    self.assertEqual(len(repeated), 4)
                    self.assertIn(project.name, containers)
            elif argv[:2] == ['docker', 'stop']:
                name = next(name for name, c in containers.items() if c['Id'] == argv[2])
                del containers[name]
            else:
                self.fail(f'Unexpected Docker operation: {argv}')
            return subprocess.CompletedProcess(argv, 0, output, '')

        first = projects[0]
        actions.run_dev_session(launches[first], first, sessions[first], run=run)
        self.assertEqual(sum(c[:2] == ['docker', 'run'] for c in calls), 2)
        self.assertEqual(sum(c[:2] == ['docker', 'exec'] for c in calls), 3)
        self.assertEqual(sum(c[:2] == ['docker', 'stop'] for c in calls), 2)
        self.assertEqual(containers, {})

    def test_services_belong_only_to_container_and_failed_session_is_cleaned_up(self):
        self.workload['image']['features'] = ['notty-mcp']
        launch, session = self.planned_session()
        self.assertEqual(launch.count('/app/scripts/nosh-services.mjs'), 1)
        self.assertNotIn('/app/scripts/nosh-services.mjs', session)
        calls = []
        def run(argv, **kwargs):
            calls.append(argv)
            return subprocess.CompletedProcess(argv, 17 if argv[1] == 'exec' else 0,
                                               'b' * 64 if argv[1] == 'run' else '', '')
        with patch.object(actions.runtime_pair, 'pair_directory', return_value=self.root / 'pair'), \
                patch.object(actions.runtime_pair, 'start_pair', return_value=actions.runtime_pair.PairStartRecord(workloadId='b' * 64, pairId='fixture')), \
                patch.object(actions.runtime_pair, 'stop_pair') as stop:
            result = actions.run_dev_session(launch, self.root, session, run=run)
        self.assertEqual(result.returncode, 17)
        self.assertEqual(calls[-1][:2], ['docker', 'exec'])
        stop.assert_called_once_with(name=self.root.name, workdir=self.root, remove=True, run=run, expected_pair_id='fixture', expected_activation_id=None)

    def test_attach_never_creates_an_absent_container(self):
        launch, session = self.planned_session()
        calls = []
        def run(argv, **kwargs):
            calls.append(argv)
            return subprocess.CompletedProcess(argv, 0, '', '')
        with self.assertRaisesRegex(ValueError, 'No matching DEV'):
            actions.run_dev_session(launch, self.root, session, run=run, attach_only=True)
        self.assertEqual(len(calls), 1)

    def test_build_run_and_image_build_do_not_read_personal_settings(self):
        defaults.path().parent.mkdir(parents=True)
        defaults.path().write_text('{broken')
        project = model.default_document(self.root)
        project['workloads']['run']['image']['reference'] = 'run-image'
        actions.plan_actions(ROOT, self.root, 'run', project['workloads']['run'], 'start')
        actions.plan_actions(ROOT, self.root, 'dev', self.workload, 'build')
        with self.assertRaisesRegex(ValueError, 'only for DEV'):
            actions.plan_actions(ROOT, self.root, 'run', project['workloads']['run'], 'start', shell=True)


if __name__ == '__main__':
    unittest.main()
