"""Cache acceptance with tiny bundles and no upstream requests."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'lib'))
from nosh import tool_cache as cache

class ToolCacheTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name)
        env = patch.dict(os.environ, {'XDG_CACHE_HOME': str(self.directory / 'cache'),
                                     'XDG_CONFIG_HOME': str(self.directory / 'config'),
                                     'NOSH_TOOL_CACHE_MODE': 'prefer-cache'})
        env.start()
        self.addCleanup(env.stop)
        self.recipe = self.directory / 'Dockerfile'
        self.recipe.write_text('FROM scratch AS app\n# nosh-cached-tool: codex\n')

    def fill(self, tool='codex'):
        def execute(argv, **kwargs):
            dest = Path(argv[argv.index('--output') + 1].split('dest=', 1)[1])
            dest.mkdir()
            (dest / 'version.txt').write_text('fixture-1')
            (dest / 'binary').write_bytes(b'fixture')
            return subprocess.CompletedProcess(argv, 0)
        with cache.locked() as directory, patch.object(cache.subprocess, 'run', side_effect=execute):
            return cache.acquire(directory, tool, cache.target_platform())

    def test_cache_only_reports_all_misses_without_running_docker(self):
        self.recipe.write_text('FROM scratch AS app\n# nosh-cached-tool: codex\n# nosh-cached-tool: ollama\n')
        with patch.dict(os.environ, {'NOSH_TOOL_CACHE_MODE': 'cache-only'}), patch.object(cache.subprocess, 'run') as run:
            with self.assertRaisesRegex(ValueError, 'codex, ollama'):
                cache.run_build(self.recipe, 'app', ['docker', 'build', '.'])
            run.assert_not_called()

    def test_cached_build_reuses_bundle_with_valid_docker_arguments(self):
        self.fill()
        for command in (['docker', 'build', '--build-arg', 'USER=x', '.'], ['docker', 'buildx', 'build', '.']):
            def execute(argv, **kwargs):
                option = next(arg for arg in argv if arg.startswith('--build-context='))
                view = Path(option.split('=', 2)[2])
                self.assertEqual((view / 'codex/binary').read_bytes(), b'fixture')
                if '--build-arg' in argv:
                    self.assertEqual(argv[argv.index('--build-arg') + 1], 'USER=x')
                return subprocess.CompletedProcess(argv, 0)
            with patch.object(cache, 'acquire') as acquire, patch.object(cache.subprocess, 'run', side_effect=execute):
                self.assertEqual(cache.run_build(self.recipe, 'app', command), 0)
                acquire.assert_not_called()

    def test_corruption_and_platform_mismatch_are_misses(self):
        bundle, _ = self.fill()
        with cache.locked() as directory:
            self.assertIsNone(cache.current(directory, 'codex', 'other/platform'))
            (bundle / 'files/binary').write_bytes(b'changed')
            self.assertIsNone(cache.current(directory, 'codex', cache.target_platform()))

    def test_failed_refresh_preserves_previous_selection(self):
        previous, _ = self.fill()
        with cache.locked() as directory, patch.object(cache.subprocess, 'run', side_effect=subprocess.CalledProcessError(1, 'fixture')):
            with self.assertRaises(subprocess.CalledProcessError):
                cache.acquire(directory, 'codex', cache.target_platform())
            self.assertEqual(cache.current(directory, 'codex', cache.target_platform())[0], previous)

    def test_prune_preserves_current_and_removes_superseded_bundle(self):
        old, _ = self.fill()
        new, _ = self.fill()
        cache.main(['prune'])
        self.assertFalse(old.exists())
        self.assertTrue(new.exists())

    def test_observed_build_keeps_capture_and_context_passthrough(self):
        self.fill()
        command = ['nosh', 'build', 'net', 'learn', '--http-capture', 'mitmproxy', '.', '--', '--progress=plain']
        with patch.object(cache.subprocess, 'run', return_value=subprocess.CompletedProcess([], 0)) as run:
            cache.run_build(self.recipe, 'app', command, observed=True)
            actual = run.call_args.args[0]
            self.assertEqual(actual[:len(command)], command)
            self.assertTrue(actual[-1].startswith('--build-context=nosh-tool-cache='))

    def test_mode_preference_and_invocation_override(self):
        cache.save_preferences({'mode': 'cache-only'})
        self.assertEqual(cache.preferences(), {'mode': 'cache-only'})
        self.assertEqual(cache.mode(), 'prefer-cache')
        with patch.dict(os.environ, {'NOSH_TOOL_CACHE_MODE': 'invalid'}):
            with self.assertRaises(ValueError):
                cache.mode()

    def test_symlink_bundle_is_not_reused(self):
        bundle, _ = self.fill()
        (bundle / 'files/binary').unlink()
        (bundle / 'files/binary').symlink_to('/etc/passwd')
        with cache.locked() as directory:
            self.assertIsNone(cache.current(directory, 'codex', cache.target_platform()))

    def test_cache_lease_serializes_build_and_prune(self):
        import threading
        entered = threading.Event()
        def waiter():
            with cache.locked():
                entered.set()
        with cache.locked():
            worker = threading.Thread(target=waiter)
            worker.start()
            self.assertFalse(entered.wait(0.05))
        worker.join(timeout=2)
        self.assertTrue(entered.is_set())

    def test_target_selection_does_not_acquire_optional_ollama(self):
        path = cache.REPO / 'docker/Dockerfile.nosh'
        self.assertEqual(cache.required_tools(path, 'base'), [])
        self.assertEqual(cache.required_tools(path, 'local'), ['antigravity', 'codex'])
        self.assertEqual(cache.required_tools(path, 'ollama'), ['antigravity', 'codex', 'ollama'])

if __name__ == '__main__':
    unittest.main()
