"""Project feature composition without executing Docker or acquiring packages."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'lib'))
from nosh.configuration import compose
from nosh.setup import docker, feature_build


class FeatureBuildTest(unittest.TestCase):
    def test_ghostty_features_override_project_zig_and_preserve_instructions(self):
        source = (ROOT / 'fixtures/ghostty/Dockerfile.nosh-zig').read_text()
        features = ['zig', 'node', 'python', 'codex', 'ollama']
        result = compose.project_recipe(ROOT, source, features)
        self.assertIn('libgtk-4-dev', result)
        self.assertIn('test "$(zig version)" = 0.17.0', result)
        self.assertIn('test "$(zig version)" = 0.16.0', result)
        self.assertLess(result.index('= 0.17.0'), result.index('= 0.16.0'))
        stages = [result.index(' AS nosh-compose-' + name + '\n') for name in features]
        self.assertEqual(stages, sorted(stages))
        self.assertIn('rm -rf /opt/zig;', result)
        self.assertIn('ln -sfn /opt/zig/zig', result)

    def test_named_target_context_and_startup_are_preserved(self):
        source = ('FROM nosh AS development\nCOPY source /app/source\n'
                  'RUN echo hello \\\n  && echo world\nCMD ["bash"]\nENTRYPOINT ["/init"]\n'
                  'FROM scratch AS runtime\n')
        result = compose.project_recipe(ROOT, source, ['durdraw'], 'development')
        self.assertTrue(result.startswith(source))
        self.assertIn('FROM development AS nosh-compose-durdraw', result)
        self.assertIn('COPY --from=nosh-feature-resources config/nosh-durdraw-requirements.txt', result)
        self.assertEqual(result.count('CMD '), 1)
        self.assertEqual(result.count('ENTRYPOINT '), 1)

    def test_conflicts_unknown_targets_and_unsupported_syntax_fail(self):
        for source, features, target in (
            ('FROM nosh\n', ['zig', 'zig-0-17'], ''),
            ('FROM nosh AS dev\n', ['zig'], 'missing'),
            ('FROM nosh AS nosh-composed\n', ['zig'], ''),
            ('FROM nosh\nRUN <<EOF\nFROM bogus\nEOF\n', ['zig'], ''),
        ):
            with self.subTest(source=source, features=features, target=target):
                with self.assertRaises(ValueError):
                    compose.project_recipe(ROOT, source, features, target)

    def test_build_wrapper_preserves_context_ignore_base_and_observation(self):
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            source = workspace / 'Dockerfile.app'
            original = ('# nosh-image: {"version":1,"features":["zig","node"]}\n'
                        'ARG NOSH_IMAGE=nosh:latest\nFROM ${NOSH_IMAGE}\n')
            source.write_text(original)
            Path(str(source) + '.dockerignore').write_text('private\n')
            workload = {'mode': 'unmanaged', 'command': [], 'image': {
                'source': 'dockerfile', 'reference': 'ghostty-dev', 'dockerfile': source.name,
                'baseImage': 'nosh-dev:latest', 'features': ['zig', 'node'], 'context': '.'}}
            workload['httpCapture'] = 'mitmproxy'
            for observed in (False, True):
                workload['mode'] = 'observe' if observed else 'unmanaged'
                planned = docker.build_argv(ROOT, workspace, 'build', workload)
                self.assertIn(str(ROOT / 'scripts/nosh-setup-feature-build.py'), planned)
                self.assertEqual('--observed' in planned, observed)
                delegated = json.loads(planned[planned.index('--workload-json') + 1])
                self.assertEqual(delegated.get('httpCapture', 'none'), 'mitmproxy' if observed else 'none')
                calls = []
                def run(argv, **kwargs):
                    calls.append(argv)
                    generated = Path(argv[argv.index('--file') + 1])
                    self.assertIn('AS nosh-compose-zig', generated.read_text())
                    self.assertEqual(Path(str(generated) + '.dockerignore').read_text(), 'private\n')
                    self.assertIn('NOSH_IMAGE=nosh-dev:latest', argv)
                    self.assertIn('USERNAME=developer', argv)
                    self.assertIn('--build-context=nosh-feature-resources=' + str(ROOT), argv)
                    self.assertEqual(argv[argv.index('--target') + 1], 'nosh-composed')
                    if observed:
                        self.assertEqual(argv[:4], [str(ROOT / 'scripts/nosh.sh'), 'build', 'net', 'learn'])
                        self.assertEqual(argv[argv.index('--http-capture') + 1], 'mitmproxy')
                        self.assertEqual(argv[argv.index('--') - 1], str(workspace))
                    else:
                        self.assertNotIn('--http-capture', argv)
                        self.assertEqual(argv[-1], str(workspace))
                    return subprocess.CompletedProcess(argv, 19)
                args = ('--build-arg', 'NOSH_IMAGE=nosh-dev:latest', '--build-arg', 'USERNAME=developer')
                with patch.object(docker, '_derived_username_arguments', return_value=args) as resolve:
                    self.assertEqual(feature_build.execute(ROOT, workspace, 'build', workload,
                                                          observed=observed, run=run), 19)
                    resolve.assert_called_once_with(source, 'nosh-dev:latest')
                self.assertEqual(len(calls), 1)
                self.assertFalse(Path(calls[0][calls[0].index('--file') + 1]).exists())
                self.assertEqual(source.read_text(), original)


if __name__ == '__main__':
    unittest.main()
