"""Offline composition and installation-selection regression tests."""
import json
import os
import pty
import select
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).parents[1]
sys.path.insert(0, str(ROOT / 'lib'))
from nosh.configuration.compose import catalog, default_tag, normalize, recipe


class CompositionTest(unittest.TestCase):
    def test_interactive_source_choice_and_noninteractive_default(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            installed, development = root / 'installed', root / 'notty'
            for directory in (installed, development):
                (directory / 'scripts').mkdir(parents=True)
                (directory / 'docker').mkdir()
                (directory / 'scripts/nosh.sh').write_text('# fixture\n')
                (directory / 'docker/Dockerfile.nosh').write_text('FROM scratch\n')
            helper = root / 'source.sh'
            helper.write_text((ROOT / 'scripts/nosh-source.sh').read_text().replace('/usr/lib/notty/nosh', str(installed)))
            command = ['bash', '-c', 'source "$1"; nosh_select_source "$2"; printf "SELECTED=%s\\n" "$NOSH_HOME"',
                       'test', str(helper), str(installed)]
            env = {**os.environ, 'HOME': str(root)}
            env.pop('NOSH_HOME', None)
            result = subprocess.run(command, env=env, capture_output=True, text=True)
            self.assertEqual(result.stdout.strip(), 'SELECTED=' + str(installed))
            self.assertNotIn('Choose', result.stderr)
            master, slave = pty.openpty()
            try:
                process = subprocess.Popen(command, env=env, stdin=slave, stdout=slave, stderr=slave)
                os.close(slave)
                output = b''
                while b'Choose [1/2]' not in output:
                    self.assertTrue(select.select([master], [], [], 5)[0], 'source prompt timed out')
                    output += os.read(master, 4096)
                os.write(master, b'2\n')
                process.wait(timeout=5)
                while select.select([master], [], [], 0.1)[0]:
                    try:
                        output += os.read(master, 4096)
                    except OSError:
                        break
                self.assertEqual(process.returncode, 0)
                self.assertIn(('SELECTED=' + str(development)).encode(), output)
            finally:
                os.close(master)

    def test_all_combinations_and_order(self):
        for selected in ([], ['zig'], ['durdraw'], ['zig', 'durdraw']):
            output = recipe(ROOT, selected)
            self.assertIn('FROM local AS nosh-compose-base', output)
            parent = 'nosh-compose-base'
            for name in selected:
                self.assertIn(f'FROM {parent} AS nosh-compose-{name}', output)
                parent = 'nosh-compose-' + name
            self.assertIn(f'FROM {parent} AS nosh-composed', output)
            self.assertNotIn('COPY ansi/dd', output)
        self.assertEqual(recipe(ROOT, ['durdraw', 'zig']), recipe(ROOT, ['zig', 'durdraw']))
        self.assertEqual(default_tag(ROOT, ['durdraw', 'zig']), 'nosh-dev-zig-durdraw')
        self.assertEqual(normalize(ROOT, []), [])

    def test_services_compose_on_runtime_base_and_start_by_default(self):
        output = recipe(ROOT, ['notty-mcp', 'collab'], 'base')
        self.assertIn('FROM base AS nosh-compose-base', output)
        self.assertIn('test -f /app/server.js', output)
        self.assertIn('test -f /app/collab.cjs', output)
        self.assertIn('CMD ["node", "/app/scripts/nosh-services.mjs", "--services", "collab,notty-mcp", "--"]', output)
        final_stage = recipe(ROOT, ['node'], 'feature-base').rsplit(' AS nosh-composed\n', 1)[1]
        self.assertNotIn('nosh-services.mjs", "--services"', final_stage)

    def test_invalid_selection_and_recipe_rejected(self):
        for selected in (['guard-host-bundle'], ['zig', 'zig'], ['../zig'], ['zig', 'zig-0-17']):
            with self.assertRaises(ValueError):
                recipe(ROOT, selected)
        with self.assertRaises(ValueError):
            recipe(ROOT, [], 'unrecognized')
        with self.assertRaisesRegex(ValueError, 'lean runtime'):
            recipe(ROOT, ['codex'], 'base')
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / 'docker').mkdir()
            (root / 'config').mkdir()
            (root / 'config/nosh-capabilities.json').write_text(json.dumps({'schemaVersion': 1,
                'capabilities': [{'id': 'bad', 'label': 'Bad', 'dockerfile': 'docker/Dockerfile.nosh-bad'}]}))
            (root / 'docker/Dockerfile.nosh').write_text('FROM scratch AS local\n')
            (root / 'docker/Dockerfile.nosh-bad').write_text('ARG NOSH_IMAGE=nosh\nFROM ${NOSH_IMAGE}\nFROM ubuntu\n')
            with self.assertRaises(ValueError):
                recipe(root, ['bad'])

    def test_every_explicit_feature_can_be_composed_without_legacy_agents(self):
        for entry in catalog(ROOT):
            output = recipe(ROOT, [entry['id']], 'feature-base')
            chain = output.split('FROM feature-base AS nosh-compose-base', 1)[1]
            self.assertIn(f"FROM nosh-compose-base AS nosh-compose-{entry['id']}", chain)
            self.assertNotIn('FROM local', chain)


    def test_source_override_preserves_arguments_and_workdir(self):
        with tempfile.TemporaryDirectory(prefix='nosh source ') as temp:
            root = Path(temp)
            (root / 'docker').mkdir()
            (root / 'scripts').mkdir()
            (root / 'docker/Dockerfile.nosh').write_text('FROM scratch\n')
            (root / 'scripts/nosh.sh').write_text('printf "%s\\n" "$NOSH_HOME" "$PWD" "$@"; exit 7\n')
            result = subprocess.run(['bash', str(ROOT / 'scripts/nosh.sh'), '--qemu', 'a b', ';literal'],
                env={**os.environ, 'NOSH_HOME': str(root)}, cwd=ROOT, text=True, capture_output=True)
            self.assertEqual(result.returncode, 7)
            self.assertEqual(result.stdout.splitlines(), [str(root), str(ROOT), '--qemu', 'a b', ';literal'])

    def test_invalid_override_does_not_fall_back(self):
        result = subprocess.run(['bash', str(ROOT / 'scripts/nosh.sh'), '--help'],
            env={**os.environ, 'NOSH_HOME': 'relative-path'}, text=True, capture_output=True)
        self.assertEqual(result.returncode, 2)
        self.assertIn('NOSH_HOME', result.stderr)

    def test_build_uses_final_recipe_and_cleans_temporary_file(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            docker = root / 'docker'
            docker.write_text('#!/bin/bash\nfor ((i=1;i<=$#;i++)); do if [[ ${!i} == -f ]]; then j=$((i+1)); file=${!j}; fi; done\n'
                             'test -f "$file" || exit 8\nprintf "%s\\n" "$file" "$@"\n')
            docker.chmod(0o755)
            env = {**os.environ, 'PATH': str(root) + ':' + os.environ['PATH'], 'NOSH_HOME': str(ROOT)}
            env.pop('IMAGE_NAME', None)
            result = subprocess.run(['bash', str(ROOT / 'scripts/build-nosh.sh'), '--target', 'feature-base', '--capabilities', 'durdraw,zig'],
                env=env, cwd=root, text=True, capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            lines = result.stdout.splitlines()
            self.assertIn('nosh-dev-zig-durdraw', lines)
            self.assertIn('nosh-composed', lines)
            self.assertEqual(lines[-1], str(ROOT))
            self.assertFalse(Path(lines[1]).exists())


if __name__ == '__main__':
    unittest.main()
