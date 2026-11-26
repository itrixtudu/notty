import json
import os
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import patch, MagicMock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'lib'))
from nosh.codex_profile import policy, validate_binds
from nosh.codex_monitor import monitor_warnings, read_status


class ProfileTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.home = Path(self.temp.name) / 'home'
        self.profile = self.home / '.codex'
        self.profile.mkdir(parents=True)
        self.workspace = Path(self.temp.name) / 'work'
        self.workspace.mkdir()

    def plan(self):
        return policy(self.home, self.profile, self.workspace, target_home='/home/agent')

    def test_full_profile_is_the_only_profile_mount_and_no_state_is_created(self):
        plan = self.plan()
        self.assertEqual(plan['version'], 3)
        self.assertEqual([(r['source'], r['target'], r['mode']) for r in plan['resources']],
                         [(str(self.profile), '/home/agent/.codex', 'rw')])
        self.assertEqual(list(self.home.iterdir()), [self.profile])
        self.assertEqual(list(self.profile.iterdir()), [])
        validate_binds(plan, [f'{self.profile}:/home/agent/.codex:rw'])

    def test_config_and_history_changes_do_not_invalidate_mounts(self):
        generation = self.plan()['generation']
        (self.profile / 'config.toml').write_text('model="changed"')
        (self.profile / 'sessions').mkdir()
        (self.profile / 'sessions/new.jsonl').write_text('new history')
        self.assertEqual(self.plan()['generation'], generation)

    def test_profile_replacement_invalidates_mounts(self):
        generation = self.plan()['generation']
        self.profile.rename(self.home / 'previous')
        self.profile.mkdir()
        self.assertNotEqual(self.plan()['generation'], generation)

    def test_extra_aliases_and_overlays_are_rejected(self):
        for bind in (f'{self.profile}:/alias:rw', f'{self.workspace}:/home/agent/.codex/config.toml:ro'):
            with self.assertRaises(ValueError):
                validate_binds(self.plan(), [bind])
        with self.assertRaises(ValueError):
            policy(self.home, self.profile, self.profile)

    def test_profile_readonly_options_are_rejected(self):
        for key in ('settings', 'plugins'):
            with self.assertRaisesRegex(ValueError, 'full host profile'):
                policy(self.home, self.profile, self.workspace, {key: 'ro'})

    def test_monitor_unavailable_only_warns(self):
        with patch('nosh.codex_monitor.read_status') as reader:
            reader.side_effect = OSError('no status file')
            warning = monitor_warnings(self.profile)[0]
            self.assertIn('continuing', warning)
            self.assertIn('no status file', warning)

    def test_periodic_health_is_reported_without_claiming_bpf_enforcement(self):
        with patch('nosh.codex_monitor.read_status') as reader:
            reader.return_value = dict(
                enabled=True, root=str(self.profile / 'sessions'), status='healthy',
                ok=True, mode='periodic', fallbackReason='BPF loading failed')
            self.assertEqual(monitor_warnings(self.profile),
                ['BPF unavailable; append-only session scanning active every 60 seconds.'])

    def test_monitor_must_be_healthy_for_this_profile(self):
        good = dict(enabled=True, root=str(self.profile / 'sessions'), status='healthy', ok=True, mode='bpf')
        for change, expected in (({}, []), ({'root': '/other/.codex/sessions'}, None),
                                 ({'status': 'degraded'}, None), ({'enabled': False}, None)):
            with patch('nosh.codex_monitor.read_status') as reader:
                reader.return_value = {**good, **change}
                result = monitor_warnings(self.profile)
                self.assertEqual(bool(result), expected is None)
                if change.get('enabled') is False:
                    self.assertIn('monitor disabled', result[0])
                if 'root' in change:
                    self.assertIn('configured for', result[0])


class StatusFileTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / 'status.json'
        self.document = dict(schemaVersion=1, publishedAt=int(time.time() * 1000),
            sessionMonitor=dict(enabled=True, ok=True, status='healthy', mode='periodic'))
        self.write()

    def write(self):
        self.path.write_text(json.dumps(self.document))
        self.path.chmod(0o644)

    def read(self):
        return read_status(self.path, owner=os.getuid())

    def test_current_readable_status(self):
        self.assertEqual(self.read(), self.document['sessionMonitor'])

    def test_stale_future_and_malformed_status(self):
        for age in (-10000, 121000):
            self.document['publishedAt'] = int(time.time() * 1000) - age
            self.write()
            with self.assertRaises(ValueError): self.read()
        self.path.write_text('{broken')
        with self.assertRaises(ValueError): self.read()

    def test_rejects_owner_permissions_size_symlinks_and_hardlinks(self):
        with self.assertRaises(ValueError): read_status(self.path, owner=os.getuid() + 1)
        self.path.chmod(0o666)
        with self.assertRaises(ValueError): self.read()
        self.write()
        self.path.write_bytes(b'x' * 65537)
        with self.assertRaises(ValueError): self.read()
        self.write()
        other = self.path.with_name('other')
        os.link(self.path, other)
        with self.assertRaises(ValueError): self.read()
        self.path.unlink()
        self.path.symlink_to(other)
        with self.assertRaises(OSError): self.read()


if __name__ == '__main__':
    unittest.main()
