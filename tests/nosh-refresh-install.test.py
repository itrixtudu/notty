"""Replacement staging tests with inert lifecycle commands; run in Docker."""
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'lib'))
from nosh import refresh_install as refresh


class RefreshInstallTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.source = self.root / 'source'
        (self.source / 'lib/nosh/setup').mkdir(parents=True)
        self.setup_host = self.source / 'lib/nosh/setup/web_host.py'
        self.setup_host.write_text('ABI = "1"\n')
        self.old_environment = self.root / 'old-tui'
        self.old_environment.mkdir()
        (self.old_environment / 'operator-file').write_text('preserved')
        self.setup_image = 'sha256:' + 'a' * 64
        self.image_available = True
        self.report = dict(sourceRoot=str(self.source), packaged=False, guardReady=True,
                           binDir=str(self.root / 'bin'), guardPrefix='/opt/notty', setupImage=self.setup_image,
                           imageConfig=str(self.root / 'config/policy-review-images.conf'), receiptPresent=True)
        self.calls = []
        self.plan = dict(sourceRoot=str(self.source), installation=self.report)
        self.package_host = {'Architecture': 'amd64', 'X-Nosh-Target-Os': 'ubuntu:24.04',
                             'X-Nosh-Target-Kernel': 'fixture-kernel', 'btf': True}
        checker = patch.object(refresh, '_package_host', return_value=self.package_host)
        checker.start()
        self.addCleanup(checker.stop)

    def run_command(self, argv, **options):
        self.calls.append(argv)
        stdout = ''
        if '--check-json' in argv:
            stdout = json.dumps(self.report)
        elif argv[:3] == ['docker', 'image', 'inspect']:
            if not self.image_available:
                return subprocess.CompletedProcess(argv, 1, '', 'image missing')
            stdout = json.dumps([{'Id': self.setup_image, 'Config': {'Labels': {'io.notty.setup.ui-abi': '1'}}}])
        elif argv[0] == 'dpkg-query':
            return subprocess.CompletedProcess(argv, 1, '', '')
        elif argv[:2] == ['dpkg-deb', '-f']:
            stdout = {'Package': 'notty-nosh', **self.package_host}[argv[-1]] + '\n'
        elif argv[0] == 'apt-get':
            stdout = 'Inst notty-nosh [1] (2 local)\n'
        elif argv[:2] == ['dpkg-deb', '--fsys-tarfile']:
            entries = {'usr/lib/notty/nosh/lib/nosh/setup/web_host.py': self.setup_host.read_bytes(),
                       'usr/lib/notty/nosh/scripts/nosh-setup-web.py': b'fixture',
                       'usr/lib/notty/nosh/scripts/nosh-refresh.py': b'fixture',
                       'usr/lib/notty/nosh/lib/nosh/maintenance.py': b'fixture',
                       'opt/notty/lib/notty/nosh-guard/releases/fixture/payload/lib/guardd/workspace-maintenance.js': b'fixture'}
            with tarfile.open(fileobj=options['stdout'], mode='w|') as data:
                for name, contents in entries.items():
                    entry = tarfile.TarInfo('./' + name)
                    entry.size = len(contents)
                    data.addfile(entry, io.BytesIO(contents))
        return subprocess.CompletedProcess(argv, 0, stdout, '')

    def archive(self, *, extra=None, maintenance=True, global_reservation=True):
        entries = {'install.sh': b'#!/bin/bash\nexit 0\n', 'bundle.env': b'BUNDLE_FORMAT=2\n',
                   'payload/lib/nosh/maintenance.py': b'fixture Python maintenance',
                   'payload/runtime/node': b'fixture runtime',
                   'payload/scripts/nosh-reinstall-burp-stop.mjs': b'fixture capture cleanup',
                   'payload/lib/guardd/cli/guard.mjs': b"'reserve';" + (b"'all-workspaces';" if global_reservation else b'')}
        if maintenance:
            entries['payload/lib/guardd/workspace-maintenance.js'] = b'fixture Guard maintenance'
        manifest = ''.join(hashlib.sha256(data).hexdigest() + '  ./' + name + '\n'
                           for name, data in entries.items()).encode()
        entries['manifest.sha256'] = manifest
        archive = self.root / 'bundle.tar.gz'
        with tarfile.open(archive, 'w:gz') as output:
            for name, data in entries.items():
                info = tarfile.TarInfo('bundle/' + name)
                info.mode = 0o755 if name == 'install.sh' else 0o644
                info.size = len(data)
                output.addfile(info, io.BytesIO(data))
            if extra:
                output.addfile(extra)
        Path(str(archive) + '.sha256').write_text(refresh._hash(archive) + '  ' + archive.name + '\n')
        return archive

    def prepare(self, **settings):
        self.plan.update(settings)
        with patch.object(refresh.shutil, 'which', return_value='/usr/bin/fixture'):
            return refresh.prepare(self.plan, self.root / 'staging', run=self.run_command)

    def test_discovery_only_runs_inspection_commands(self):
        with patch.object(refresh.shutil, 'which', return_value='/usr/bin/fixture'):
            report = refresh.discover(self.source, run=self.run_command)
        self.assertFalse(report['packaged'])
        self.assertEqual(len(self.calls), 2)
        self.assertIn('--check-json', self.calls[0])
        self.assertEqual(self.calls[1][0], 'dpkg-query')

    def test_missing_setup_image_stops_before_artifact_build_or_uninstall(self):
        self.image_available = False
        with self.assertRaisesRegex(ValueError, 'Local web setup image is unavailable'):
            self.prepare(allowPreparation=True)
        self.assertEqual(self.calls, [['docker', 'image', 'inspect', self.setup_image]])

    def test_missing_artifact_does_not_build_without_authorization(self):
        with self.assertRaisesRegex(ValueError, 'replacement has not been provided'):
            self.prepare()
        self.assertFalse(any('uninstall' in command or 'build-nosh-guard-host-bundle.sh' in ' '.join(command)
                             for command in self.calls))
        self.assertTrue(self.old_environment.exists())

    def test_removed_setup_image_blocks_uninstall_without_acquisition(self):
        prepared = self.prepare(guardArtifact=str(self.archive()))
        self.image_available = False
        self.calls.clear()
        with patch.object(refresh.shutil, 'which', return_value='/usr/bin/fixture'):
            with self.assertRaisesRegex(ValueError, 'Local web setup image is unavailable'):
                refresh.uninstall(prepared, run=self.run_command)
        self.assertEqual(self.calls, [['docker', 'image', 'inspect', self.setup_image]])

    def test_prepares_verified_bundle_and_setup_image_before_destructive_commands(self):
        prepared = self.prepare(guardArtifact=str(self.archive()))
        refresh.verify_prepared(prepared)
        self.assertTrue(self.old_environment.exists())
        self.assertTrue(any('preflight' in command for command in self.calls))
        self.assertFalse(any('uninstall' in command for command in self.calls))
        self.assertIn('--preserve-source-bindings', prepared['uninstallCommands'][0])
        self.assertNotIn('--purge-config', str(prepared))
        self.assertNotIn('--purge-state', str(prepared))

    def test_checksum_tampering_stops_before_privileged_preflight(self):
        archive = self.archive()
        with archive.open('ab') as output:
            output.write(b'tamper')
        with self.assertRaisesRegex(ValueError, 'checksum'):
            self.prepare(guardArtifact=str(archive))
        self.assertFalse(any(command[0] == 'sudo' for command in self.calls))

    def test_legacy_bundle_without_maintenance_is_rejected_before_uninstall(self):
        with self.assertRaisesRegex(ValueError, 'lacks workspace maintenance support'):
            self.prepare(guardArtifact=str(self.archive(maintenance=False)))
        self.assertFalse(any(command[0] == 'sudo' for command in self.calls))
        self.assertTrue(self.old_environment.exists())

    def test_bundle_without_global_reservation_interface_is_rejected(self):
        with self.assertRaisesRegex(ValueError, 'required workspace reservation interface'):
            self.prepare(guardArtifact=str(self.archive(global_reservation=False)))
        self.assertFalse(any(command[0] == 'sudo' for command in self.calls))

    def test_archive_traversal_is_rejected(self):
        extra = tarfile.TarInfo('../escape')
        extra.mode = 0o644
        with self.assertRaisesRegex(ValueError, 'Unsafe standalone bundle member'):
            self.prepare(guardArtifact=str(self.archive(extra=extra)))
        self.assertFalse((self.root / 'escape').exists())

    def test_changed_staging_blocks_uninstall(self):
        prepared = self.prepare(guardArtifact=str(self.archive()))
        Path(prepared['payload'], 'setup-image.json').write_text('changed')
        self.calls.clear()
        with self.assertRaisesRegex(ValueError, 'replacement changed'):
            refresh.uninstall(prepared, run=self.run_command)
        self.assertEqual(self.calls, [])

    def test_package_lifecycle_requires_deb_and_never_uses_bundle_builder(self):
        self.report['packaged'] = True
        deb = self.root / 'replacement.deb'
        deb.write_bytes(b'fixture archive; dpkg-deb is mocked')
        prepared = self.prepare(guardArtifact=str(deb))
        self.assertEqual(prepared['uninstallCommands'][1], ['sudo', '--', 'dpkg', '--remove', 'notty-nosh'])
        self.assertIn('--force-confold', prepared['reinstallCommands'][0])
        self.assertFalse(any('bundle' in ' '.join(command) for command in self.calls))

    def test_package_extra_dependencies_block_before_uninstall(self):
        self.report['packaged'] = True
        deb = self.root / 'replacement.deb'
        deb.write_bytes(b'fixture')
        original = self.run_command
        def run(argv, **options):
            result = original(argv, **options)
            if argv[0] == 'apt-get':
                result.stdout += 'Inst missing-dependency (1 repository)\n'
            return result
        with patch.object(refresh.shutil, 'which', return_value='/usr/bin/fixture'):
            with self.assertRaisesRegex(ValueError, 'additional dependencies'):
                refresh.prepare({**self.plan, 'guardArtifact': str(deb)}, self.root / 'staging', run=run)
        self.assertFalse(any('sudo' == command[0] for command in self.calls))

    def test_package_for_different_kernel_blocks_before_uninstall(self):
        self.report['packaged'] = True
        deb = self.root / 'replacement.deb'
        deb.write_bytes(b'fixture')
        original = self.run_command
        def run(argv, **options):
            result = original(argv, **options)
            if argv[:2] == ['dpkg-deb', '-f'] and argv[-1] == 'X-Nosh-Target-Kernel':
                result.stdout = 'different-kernel\n'
            return result
        with patch.object(refresh.shutil, 'which', return_value='/usr/bin/fixture'):
            with self.assertRaisesRegex(ValueError, 'does not match this host'):
                refresh.prepare({**self.plan, 'guardArtifact': str(deb)}, self.root / 'staging', run=run)
        self.assertFalse(any(command[0] in ('sudo', 'apt-get') for command in self.calls))

    def test_package_with_different_setup_code_blocks_before_uninstall(self):
        self.report['packaged'] = True
        deb = self.root / 'replacement.deb'
        deb.write_bytes(b'fixture')
        original = self.run_command
        def run(argv, **options):
            if argv[:2] == ['dpkg-deb', '--fsys-tarfile']:
                before = self.setup_host.read_bytes()
                self.setup_host.write_bytes(before.replace(b'1', b'2'))
                try:
                    return original(argv, **options)
                finally:
                    self.setup_host.write_bytes(before)
            return original(argv, **options)
        with patch.object(refresh.shutil, 'which', return_value='/usr/bin/fixture'):
            with self.assertRaisesRegex(ValueError, 'different web setup host code'):
                refresh.prepare({**self.plan, 'guardArtifact': str(deb)}, self.root / 'staging', run=run)
        self.assertTrue(self.old_environment.exists())
        self.assertFalse(any(command[0] == 'sudo' for command in self.calls))

    def test_reinstall_is_repeatable_and_preserves_operator_image_references(self):
        config = Path(self.report['imageConfig'])
        config.parent.mkdir(mode=0o700)
        config.write_text('SCHEMA_VERSION=1\n')
        config.chmod(0o600)
        prepared = self.prepare(guardArtifact=str(self.archive()))
        config.unlink()
        with patch.object(refresh.shutil, 'which', return_value='/usr/bin/fixture'):
            refresh.reinstall(prepared, run=self.run_command)
            refresh.reinstall(prepared, run=self.run_command)
        self.assertEqual(config.read_text(), 'SCHEMA_VERSION=1\n')
        self.assertEqual((self.old_environment / 'operator-file').read_text(), 'preserved')
        self.assertEqual(prepared['setupImage'], self.setup_image)


if __name__ == '__main__':
    unittest.main()
