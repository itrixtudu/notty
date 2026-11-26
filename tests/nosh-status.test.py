#!/usr/bin/env python3
"""Exercise status handoffs through real terminal input, without installing anything."""

import errno
import json
import os
from pathlib import Path
import pty
import select
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'lib'))
import nosh.setup.model as model
class StatusTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.repo = self.root / 'source'
        self.scripts = self.repo / 'scripts'
        self.scripts.mkdir(parents=True)
        self.workspace = self.root / 'project'
        self.workspace.mkdir()
        self.log = self.root / 'calls.jsonl'
        self.defaults = {
            'launchersReady': False, 'guardReady': False,
            'binDir': str(self.root / 'custom bin'),
            'guardPrefix': '/opt/example-guard', 'guardDetail': 'missing', 'issues': [],
        }
        shutil.copy2(ROOT / 'scripts/nosh-status.py', self.scripts / 'nosh-status.py')
        shutil.copytree(ROOT / 'lib/nosh', self.repo / 'lib/nosh')
        shutil.copytree(ROOT / 'config', self.repo / 'config')
        (self.scripts / 'install-nosh-launchers.sh').write_text(
            '#!/bin/bash\n'
            'case "$1" in\n'
            '  --check) echo "installation check"; exit 1 ;;\n'
            '  --check-json) printf "%s\\n" "$STATUS_DEFAULTS"; exit 1 ;;\n'
            'esac\n'
            'exec python3 "$(dirname "$0")/record.py" setup "$@"\n'
        )
        recorder = (
            'import json, os, sys\n'
            'with open(os.environ["STATUS_LOG"], "a") as out: '
            'out.write(json.dumps(sys.argv[1:]) + "\\n")\n'
            'sys.exit(int(os.environ.get("STATUS_ACTION_EXIT", "0")))\n'
        )
        (self.scripts / 'record.py').write_text(recorder)
        (self.scripts / 'nosh.sh').write_text(
            '#!/bin/bash\nexec python3 "$(dirname "$0")/record.py" "$@"\n')

    def environment(self):
        return {**os.environ, 'STATUS_DEFAULTS': json.dumps(self.defaults), 'STATUS_LOG': str(self.log)}

    def calls(self):
        return [json.loads(line) for line in self.log.read_text().splitlines()] if self.log.exists() else []

    def command(self, *args):
        return [sys.executable, '-I', '-S', str(self.scripts / 'nosh-status.py'),
                '--workdir', str(self.workspace), *args]

    def terminal(self, replies, *args, env=None):
        master, slave = pty.openpty()
        process = subprocess.Popen(self.command(*args), stdin=slave, stdout=slave, stderr=slave,
                                   env=env or self.environment())
        os.close(slave)
        output = b''
        next_prompt = 0
        deadline = time.monotonic() + 10
        try:
            while time.monotonic() < deadline:
                readable, _, _ = select.select([master], [], [], 0.05)
                if readable:
                    try:
                        chunk = os.read(master, 65536)
                    except OSError as error:
                        if error.errno == errno.EIO:
                            break
                        raise
                    if not chunk:
                        break
                    output += chunk
                    if next_prompt < len(replies):
                        expected, response = replies[next_prompt]
                        if expected.encode() in output:
                            os.write(master, (response + '\n').encode())
                            next_prompt += 1
                elif process.poll() is not None:
                    break
            if process.poll() is None:
                process.wait(timeout=1)
            self.assertEqual(next_prompt, len(replies), output.decode())
            return process.returncode, output.decode()
        finally:
            if process.poll() is None:
                process.kill()
            process.wait()
            os.close(master)

    def test_enter_uses_installer_defaults_without_shell_splitting(self):
        code, output = self.terminal([
            ('Run [1]:', ''),
            (f'Launcher directory [{self.defaults["binDir"]}]:', ''),
            ('Guard installation prefix [/opt/example-guard]:', ''),
        ])
        self.assertEqual(code, 0, output)
        self.assertEqual(self.calls(), [['install', '--bin-dir', self.defaults['binDir'],
                                         '--guard-prefix', '/opt/example-guard']])

    def test_setup_asks_for_project_path_and_passes_it_literally(self):
        project = self.root / 'project $(do-not-execute)'
        project.mkdir()
        code, output = self.terminal([
            ('Run [1]:', '2'), (f'Project directory [{self.workspace}]:', str(project)),
        ])
        self.assertEqual(code, 0, output)
        self.assertEqual(self.calls(), [['setup', '--workdir', str(project)]])
        self.assertIn('nosh.sh setup --workdir', output)
        self.assertNotIn('setup.py', output)

    def test_missing_project_defaults_to_setup_when_launchers_exist(self):
        self.defaults['launchersReady'] = True
        self.defaults['guardReady'] = True
        code, output = self.terminal([
            ('Run [2]:', ''), (f'Project directory [{self.workspace}]:', ''),
        ])
        self.assertEqual(code, 0, output)
        self.assertEqual(self.calls(), [['setup', '--workdir', str(self.workspace)]])

    def test_configured_project_still_offers_install_when_guard_is_missing(self):
        self.defaults['launchersReady'] = True
        model.save_document(self.workspace, model.default_document(self.workspace), expected_revision=0)
        code, output = self.terminal([('Run [1]:', '0')])
        self.assertEqual(code, 1)
        self.assertIn('Project setup: configured', output)
        self.assertIn('Launch readiness: not checked', output)
        self.assertIn('Configuration:', output)
        self.assertIn('dev: mode=', output)
        self.assertIn('does not verify Codex input freshness', output)
        self.assertIn('1) Install', output)
        self.assertIn('2) Setup', output)
        self.assertEqual(self.calls(), [])

    def test_metadata_mismatch_is_reported_without_rewriting_configuration(self):
        document = model.default_document(self.workspace)
        document['workloads']['build']['image'].update(source='dockerfile',
            reference='fixture-build', dockerfile='Dockerfile', target='')
        model.save_document(self.workspace, document, expected_revision=0)
        (self.workspace / 'Dockerfile').write_text('# nosh-image: {"version":2,"features":[]}\nFROM scratch\n')
        before = model.document_path(self.workspace).read_bytes()
        result = subprocess.run(self.command('--no-prompt'), text=True,
                                capture_output=True, env=self.environment(), timeout=5)
        self.assertIn('Compatibility (build):', result.stdout)
        self.assertIn('Launch readiness: not checked', result.stdout)
        self.assertEqual(model.document_path(self.workspace).read_bytes(), before)

    def test_configured_no_prompt_reports_limits_and_configuration(self):
        model.save_document(self.workspace, model.default_document(self.workspace), expected_revision=0)
        before = model.document_path(self.workspace).read_bytes()
        result = subprocess.run(self.command('--no-prompt'), text=True,
                                capture_output=True, env=self.environment(), timeout=5)
        self.assertIn('Launch readiness: not checked', result.stdout)
        for phase in ('dev', 'build', 'run'):
            self.assertIn(phase + ': mode=', result.stdout)
        self.assertEqual(model.document_path(self.workspace).read_bytes(), before)
        self.assertEqual(self.calls(), [])

    def test_leave_unchanged_and_no_prompt_do_not_call_setup(self):
        code, _ = self.terminal([('Run [1]:', '0')])
        self.assertEqual(code, 1)
        code, output = self.terminal([], '--no-prompt')
        self.assertEqual(code, 1)
        self.assertNotIn('Run [', output)
        self.assertEqual(self.calls(), [])
        self.assertFalse((self.workspace / '.nosh').exists())

    def test_uninstall_handoff_keeps_confirmation_in_uninstaller(self):
        code, output = self.terminal([('Run [1]:', '3')])
        self.assertEqual(code, 0, output)
        self.assertEqual(self.calls(), [['uninstall']])

    def test_ready_installation_offers_uninstall_and_defaults_to_no_change(self):
        self.defaults['launchersReady'] = True
        self.defaults['guardReady'] = True
        model.save_document(self.workspace, model.default_document(self.workspace), expected_revision=0)
        code, output = self.terminal([('Run [0]:', '')])
        self.assertIn('3) Uninstall', output)
        self.assertEqual(self.calls(), [])
        code, output = self.terminal([('Run [0]:', '3')])
        self.assertEqual(code, 0, output)
        self.assertEqual(self.calls(), [['uninstall']])

    def test_noninteractive_input_never_selects_a_setup_action(self):
        result = subprocess.run(self.command(), input='1\n\n\n', text=True,
                                capture_output=True, env=self.environment(), timeout=5)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertNotIn('Run [', result.stdout)
        self.assertIn('Project setup: not configured', result.stdout)
        self.assertEqual(self.calls(), [])

    def test_cancelled_parameter_prompt_does_not_run_setup(self):
        # Ctrl-D at an empty prompt produces EOF on the terminal.
        code, _ = self.terminal([('Run [1]:', '1'), ('Launcher directory [', '\x04')])
        self.assertEqual(code, 1)
        self.assertEqual(self.calls(), [])

    def test_selected_action_failure_is_propagated(self):
        env = {**self.environment(), 'STATUS_ACTION_EXIT': '17'}
        code, output = self.terminal([
            ('Run [1]:', '2'), (f'Project directory [{self.workspace}]:', ''),
        ], env=env)
        self.assertEqual(code, 17, output)
        self.assertEqual(len(self.calls()), 1)


if __name__ == '__main__':
    unittest.main()
