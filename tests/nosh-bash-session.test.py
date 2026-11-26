#!/usr/bin/env python3
"""Alias persistence and real interactive Bash startup, without Docker or Codex."""

import json
import os
from pathlib import Path
import pty
import select
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'lib'))
from nosh.setup import actions, aliases, defaults, model


class BashSessionTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.workspace = self.root / 'workspace'
        self.workspace.mkdir()
        self.home = self.root / 'home'
        self.home.mkdir()
        environment = patch.dict(os.environ, {'XDG_CONFIG_HOME': str(self.root / 'config')})
        environment.start()
        self.addCleanup(environment.stop)
        (self.home / '.bashrc').write_text(
            'export NOSH_RC_READY=yes\nexport COLORTERM=truecolor\n'
            "PS1='NOSH_PROMPT> '\n"
            "alias inherited='printf \"INHERITED_OK\\n\"'\n")

    def test_alias_scopes_roundtrip_and_project_precedence(self):
        command = {'devCommand': ['codex', 'resume']}
        defaults.save(command)
        before = defaults.path().read_bytes()
        self.assertEqual(aliases.effective(self.workspace), {})
        self.assertFalse(aliases.path(self.workspace).exists())
        aliases.save({'c': 'codex', 'll': 'ls -alF'})
        aliases.save({'c': 'codex resume'}, self.workspace)
        self.assertEqual(aliases.effective(self.workspace), {'c': 'codex resume', 'll': 'ls -alF'})
        self.assertEqual(aliases.effective(self.root / 'other'), {'c': 'codex', 'll': 'ls -alF'})
        aliases.save({}, self.workspace)
        self.assertEqual(aliases.effective(self.workspace)['c'], 'codex')
        aliases.save({})
        self.assertEqual(aliases.effective(self.workspace), {})
        self.assertEqual(defaults.path().read_bytes(), before)

    def test_alias_storage_is_versioned_and_unsupported_versions_preserve_bytes(self):
        aliases.save({'c': 'codex'}, self.workspace)
        target = aliases.path(self.workspace)
        self.assertEqual(json.loads(target.read_bytes()), {
            'kind': 'NoshAliases', 'schemaVersion': 1, 'aliases': {'c': 'codex'}})
        for value in ({'c': 'codex'}, {'kind': 'NoshAliases', 'schemaVersion': 99, 'aliases': {}},
                      {'kind': 'NoshAliases', 'schemaVersion': True, 'aliases': {}},
                      {'kind': 'NoshAliases', 'schemaVersion': 0, 'aliases': {}}):
            before = json.dumps(value).encode()
            target.write_bytes(before)
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, 'saved schemaVersion='):
                aliases.load(self.workspace)
            self.assertEqual(target.read_bytes(), before)

    def test_alias_text_roundtrip_does_not_execute_shell(self):
        target = self.root / 'must-not-exist'
        value = {'c': f'printf "%s" "$(touch {target})"', 'll': "printf 'a b' # literal", '..': 'cd ..'}
        self.assertEqual(aliases.parse(aliases.format_definitions(value)), value)
        self.assertFalse(target.exists())
        for text in ("alias c='oops", 'touch anything', "alias c='one'\nalias c='two'",
                     "alias c='one'; touch anything", "alias bad/name='true'"):
            with self.subTest(text=text), self.assertRaises(ValueError):
                aliases.parse(text)

    def test_alias_table_crud_and_scope_changes(self):
        snapshot = aliases.load_scopes(self.workspace)
        snapshot = aliases.save_scoped(self.workspace, snapshot,
                                       name='ll', command='ls -alF', scope='project')
        self.assertEqual(aliases.load(self.workspace), {'ll': 'ls -alF'})
        self.assertFalse(aliases.path().exists())
        entry = aliases.scoped_rows(snapshot)[0]
        snapshot = aliases.save_scoped(self.workspace, snapshot, original=entry,
                                       name='ll', command='ls -alF', scope='both')
        self.assertEqual(aliases.scoped_rows(snapshot), [
            {'name': 'll', 'command': 'ls -alF', 'scope': 'both'}])
        entry = aliases.scoped_rows(snapshot)[0]
        snapshot = aliases.save_scoped(self.workspace, snapshot, original=entry,
                                       name='files', command='ls -A', scope='global')
        self.assertEqual(aliases.load(self.workspace), {})
        self.assertEqual(aliases.load(), {'files': 'ls -A'})
        snapshot = aliases.save_scoped(self.workspace, snapshot,
                                       original=aliases.scoped_rows(snapshot)[0], delete=True)
        self.assertEqual(snapshot, {'project': {}, 'global': {}})

    def test_alias_table_coalesces_identical_definitions_and_shows_overrides(self):
        aliases.save({'same': 'pwd', 'c': 'codex'})
        aliases.save({'same': 'pwd', 'c': 'codex resume'}, self.workspace)
        self.assertEqual(aliases.scoped_rows(aliases.load_scopes(self.workspace)), [
            {'name': 'c', 'command': 'codex resume', 'scope': 'project'},
            {'name': 'c', 'command': 'codex', 'scope': 'global'},
            {'name': 'same', 'command': 'pwd', 'scope': 'both'},
        ])

    def test_alias_table_delete_both_preserves_other_names(self):
        aliases.save({'c': 'codex', 'global': 'true'})
        aliases.save({'c': 'codex', 'project': 'false'}, self.workspace)
        snapshot = aliases.load_scopes(self.workspace)
        entry = aliases.scoped_rows(snapshot)[0]
        result = aliases.save_scoped(self.workspace, snapshot, original=entry, delete=True)
        self.assertEqual(result, {'project': {'project': 'false'}, 'global': {'global': 'true'}})
        self.assertEqual(aliases.load_scopes(self.workspace), result)

    def test_alias_table_rejects_scope_and_rename_collisions(self):
        aliases.save({'c': 'codex'})
        aliases.save({'c': 'codex resume', 'll': 'ls'}, self.workspace)
        snapshot = aliases.load_scopes(self.workspace)
        entry = aliases.scoped_rows(snapshot)[0]
        for change in ({'name': 'c', 'command': 'codex resume', 'scope': 'both'},
                       {'name': 'll', 'command': 'codex resume', 'scope': 'project'}):
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, 'already exists'):
                aliases.save_scoped(self.workspace, snapshot, original=entry, **change)
            self.assertEqual(aliases.load_scopes(self.workspace), snapshot)
        with self.assertRaisesRegex(ValueError, 'already exists'):
            aliases.save_scoped(self.workspace, snapshot, name='c', command='codex', scope='global')

    def test_alias_table_rejects_stale_snapshot_and_invalid_values(self):
        snapshot = aliases.load_scopes(self.workspace)
        aliases.save({'outside': 'true'})
        with self.assertRaisesRegex(ValueError, 'changed outside'):
            aliases.save_scoped(self.workspace, snapshot, name='ll', command='ls', scope='both')
        self.assertFalse(aliases.path(self.workspace).exists())
        snapshot = aliases.load_scopes(self.workspace)
        for change in ({'name': 'bad/name', 'command': 'true', 'scope': 'project'},
                       {'name': 'ok', 'command': 'one\ntwo', 'scope': 'project'},
                       {'name': 'ok', 'command': 'true', 'scope': 'unknown'}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                aliases.save_scoped(self.workspace, snapshot, **change)
        self.assertEqual(aliases.load_scopes(self.workspace), snapshot)

    def test_alias_both_failure_restores_original_bytes(self):
        aliases.save({'c': 'codex'}, self.workspace)
        aliases.save({'c': 'codex'})
        target = aliases.path(self.workspace)
        original_bytes = b'{"kind":"NoshAliases","schemaVersion":1,"aliases":{"c":"codex"}}\n'
        target.write_bytes(original_bytes)
        snapshot = aliases.load_scopes(self.workspace)
        original_save = aliases.save

        def fail_global(value, workspace=None):
            if workspace is None:
                raise OSError('global write failed')
            return original_save(value, workspace)

        with patch.object(aliases, 'save', side_effect=fail_global):
            with self.assertRaisesRegex(ValueError, 'Previous definitions were preserved'):
                aliases.save_scoped(self.workspace, snapshot, original=aliases.scoped_rows(snapshot)[0],
                                    name='c', command='codex resume', scope='both')
        self.assertEqual(target.read_bytes(), original_bytes)
        self.assertEqual(aliases.load_scopes(self.workspace), snapshot)

    def test_alias_both_failure_removes_new_first_file(self):
        snapshot = aliases.load_scopes(self.workspace)
        original_save = aliases.save

        def fail_global(value, workspace=None):
            if workspace is None:
                raise OSError('global write failed')
            return original_save(value, workspace)

        with patch.object(aliases, 'save', side_effect=fail_global):
            with self.assertRaisesRegex(ValueError, 'Previous definitions were preserved'):
                aliases.save_scoped(self.workspace, snapshot, name='ll', command='ls', scope='both')
        self.assertFalse(aliases.path(self.workspace).exists())
        self.assertFalse(aliases.path().exists())

    def test_alias_rollback_does_not_overwrite_a_concurrent_edit(self):
        snapshot = aliases.load_scopes(self.workspace)
        original_save = aliases.save

        def concurrent_edit(value, workspace=None):
            if workspace is None:
                original_save({'outside': 'true'}, self.workspace)
                raise OSError('global write failed')
            return original_save(value, workspace)

        with patch.object(aliases, 'save', side_effect=concurrent_edit):
            with self.assertRaisesRegex(ValueError, 'Could not restore project'):
                aliases.save_scoped(self.workspace, snapshot, name='ll', command='ls', scope='both')
        self.assertEqual(aliases.load(self.workspace), {'outside': 'true'})
        self.assertFalse(aliases.path().exists())

    def start_shell(self, command, *, term='xterm-kitty', caller_term=None):
        pid, descriptor = pty.fork()
        if pid == 0:
            os.chdir(self.workspace)
            environment = dict(os.environ, HOME=str(self.home), HISTFILE='/dev/null')
            for name in ('TERM', 'NOSH_CALLER_TERM'):
                environment.pop(name, None)
            if term is not None:
                environment['TERM'] = term
            if caller_term is not None:
                environment['NOSH_CALLER_TERM'] = caller_term
            environment.pop('COLORTERM', None)
            environment.pop('NOSH_RC_READY', None)
            os.execvpe(command[0], command, environment)
        self.output = b''
        self.descriptor = descriptor
        def cleanup():
            os.close(descriptor)
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            os.waitpid(pid, 0)
        self.addCleanup(cleanup)

    def until(self, marker):
        marker = marker.encode()
        deadline = time.monotonic() + 5
        while marker not in self.output:
            if time.monotonic() >= deadline:
                self.fail(f'Missing {marker!r}: {self.output!r}')
            ready, _, _ = select.select([self.descriptor], [], [], 0.1)
            if ready:
                try:
                    chunk = os.read(self.descriptor, 65536)
                except OSError:
                    chunk = b''
                if not chunk:
                    self.fail(f'Shell exited before {marker!r}: {self.output!r}')
                self.output += chunk
        end = self.output.index(marker) + len(marker)
        output, self.output = self.output[:end], self.output[end:]
        return output

    def test_personal_command_loads_bashrc_before_first_launch_and_aliases_survive(self):
        with (self.home / '.bashrc').open('a') as stream:
            stream.write('export NOSH_RC_TERM=$TERM\n')
        startup = [sys.executable, '-c',
                   'import os; print("FIRST=" + os.environ.get("NOSH_RC_READY", "missing") '
                   '+ "/" + os.environ.get("COLORTERM", "missing") + "/" + os.environ["TERM"]); '
                   'print("BOOTSTRAP=" + os.environ["NOSH_RC_TERM"])']
        aliases.save({'hello': 'printf "PERSONAL_OK\\n"'})
        aliases.save({'hello': 'printf "PROJECT_OK\\n"'}, self.workspace)
        self.start_shell(defaults.session_command(startup, 'personal',
                         aliases=aliases.effective(self.workspace)))
        output = self.until('NOSH_PROMPT> ')
        self.assertIn(b'FIRST=yes/truecolor/xterm-kitty', output)
        self.assertIn(b'BOOTSTRAP=xterm-256color', output)
        self.assertEqual(output.count(b'FIRST='), 1)
        os.write(self.descriptor, b'hello\ninherited\n')
        self.until('PROJECT_OK\r\n')
        self.until('INHERITED_OK\r\n')
        os.write(self.descriptor, b'bash --norc -ic \'printf "NESTED_%s\\n" OK\'\n')
        output = self.until('NESTED_OK\r\n')
        self.assertNotIn(b'FIRST=', output)

    def test_saved_caller_term_survives_rc_changes_before_first_command(self):
        with (self.home / '.bashrc').open('a') as stream:
            stream.write('export NOSH_RC_TERM=$TERM\nexport TERM=screen-256color\n')
        startup = [sys.executable, '-c',
                   'import os; print("HANDOFF=" + os.environ["NOSH_RC_TERM"] '
                   '+ "/" + os.environ["TERM"] + "/" '
                   '+ os.environ.get("NOSH_CALLER_TERM", "consumed"))']
        self.start_shell(defaults.session_command(startup, 'personal'),
                         term='xterm-256color', caller_term='xterm-kitty')
        output = self.until('NOSH_PROMPT> ')
        self.assertIn(b'HANDOFF=xterm-256color/xterm-kitty/consumed', output)

    def test_other_and_unset_terms_survive_interactive_initialization(self):
        for term in ('xterm-256color', 'screen-256color', 'xterm-ghostty', '', None):
            with self.subTest(term=term):
                startup = [sys.executable, '-c',
                           'import os; print("CALLER_TERM=" + repr(os.environ.get("TERM")))']
                self.start_shell(defaults.session_command(startup, 'personal'), term=term)
                output = self.until('NOSH_PROMPT> ')
                self.assertIn(f'CALLER_TERM={term!r}'.encode(), output)

    def test_project_command_restores_term_after_alias_rc(self):
        startup = [sys.executable, '-c', 'import os; print("PROJECT_TERM=" + os.environ["TERM"])']
        self.start_shell(defaults.session_command(startup, 'project', aliases={'c': 'true'}),
                         term='xterm-256color', caller_term='xterm-kitty')
        self.until('PROJECT_TERM=xterm-kitty\r\n')

    def test_project_command_without_aliases_initializes_rc_and_restores_term(self):
        startup = [sys.executable, '-c',
                   'import os; print("PROJECT=" + os.environ["NOSH_RC_READY"] + "/" + os.environ["TERM"])']
        self.start_shell(defaults.session_command(startup, 'project'),
                         term='xterm-256color', caller_term='xterm-kitty')
        self.until('PROJECT=yes/xterm-kitty\r\n')

    def test_plain_shell_override_initializes_rc_and_restores_term(self):
        self.start_shell(defaults.session_command(['/bin/bash'], 'shell override'),
                         term='xterm-256color', caller_term='xterm-kitty')
        self.until('NOSH_PROMPT> ')
        os.write(self.descriptor, b'printf "SHELL=%s/%s\\n" "$NOSH_RC_READY" "$TERM"\n')
        self.until('SHELL=yes/xterm-kitty\r\n')
        self.assertEqual(defaults.session_command([], 'image default'), [])

    def test_noninteractive_project_preserves_arguments_and_exit_status_without_rc(self):
        command = [sys.executable, '-c',
                   'import os,sys; print(repr(sys.argv[1:])); '
                   'print(os.environ.get("NOSH_RC_READY", "missing")); sys.exit(23)',
                   'literal ; $(false)', '']
        environment = dict(os.environ, HOME=str(self.home))
        environment.pop('NOSH_RC_READY', None)
        result = subprocess.run(defaults.session_command(command, 'project'),
                                env=environment, input='', text=True, capture_output=True)
        self.assertEqual(result.returncode, 23, result.stderr)
        self.assertEqual(result.stdout, repr(command[3:]) + '\nmissing\n')

    def test_interrupting_startup_command_returns_to_initialized_prompt(self):
        startup = [sys.executable, '-c',
                   'import time; print("STARTED", flush=True); time.sleep(60)']
        self.start_shell(defaults.session_command(startup, 'personal',
                         aliases={'ready': 'printf "ALIAS_READY\\n"'}))
        self.until('STARTED\r\n')
        os.write(self.descriptor, b'\x03')
        self.until('NOSH_PROMPT> ')
        os.write(self.descriptor, b'ready\n')
        self.until('ALIAS_READY\r\n')

    def test_alias_only_shell_does_not_execute_definitions_on_load(self):
        target = self.root / 'must-not-exist'
        self.start_shell(defaults.session_command([], 'image default',
                         aliases={'later': f'touch {target}', 'ready': 'printf "READY_OK\\n"'}))
        self.until('NOSH_PROMPT> ')
        self.assertFalse(target.exists())
        os.write(self.descriptor, b'ready\n')
        self.until('READY_OK\r\n')

    def test_noninteractive_command_keeps_arguments_and_skips_bashrc(self):
        command = [sys.executable, '-c',
                   'import os,sys; print(repr(sys.argv[1:])); print(os.environ.get("NOSH_RC_READY", "missing"))',
                   'literal ; $(false)', '', 'line one\nline two']
        environment = dict(os.environ, HOME=str(self.home))
        environment.pop('NOSH_RC_READY', None)
        result = subprocess.run(defaults.session_command(command, 'personal', aliases={'c': 'false'}),
                                env=environment, input='', text=True, capture_output=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(repr(command[3:]), result.stdout)
        self.assertIn('missing', result.stdout)

    def test_noninteractive_command_restores_saved_term_without_sourcing_rc(self):
        command = [sys.executable, '-c',
                   'import os; print(os.environ["TERM"]); '
                   'print(os.environ.get("NOSH_RC_READY", "missing"))']
        environment = dict(os.environ, HOME=str(self.home), TERM='xterm-256color',
                           NOSH_CALLER_TERM='xterm-kitty')
        environment.pop('NOSH_RC_READY', None)
        result = subprocess.run(defaults.session_command(command, 'personal'),
                                env=environment, input='', text=True, capture_output=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, 'xterm-kitty\nmissing\n')

    def test_aliases_are_planned_before_admission_and_shell_override_keeps_them(self):
        aliases.save({'c': 'codex resume'}, self.workspace)
        workload = model.default_document(self.workspace)['workloads']['dev']
        for mode in ('unmanaged', 'observe'):
            workload['mode'] = mode
            planned = actions.plan_actions(ROOT, self.workspace, 'dev', workload, 'start', shell=True)[0]
            if mode == 'unmanaged':
                session = json.loads(planned[planned.index('--session-json') + 1])
            else:
                session = json.loads(planned[planned.index('--application-launch') + 1])['command']
            self.assertIn("alias c='codex resume'", '\n'.join(session))
        workload['mode'] = 'unmanaged'
        workload['command'] = ['/bin/true']
        planned = actions.plan_actions(ROOT, self.workspace, 'run', workload, 'start')[0]
        self.assertNotIn('alias c=', '\n'.join(planned))


if __name__ == '__main__':
    unittest.main()
