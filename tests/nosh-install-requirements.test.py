"""Optional install diagnostics never provision host capabilities."""
import contextlib
import io
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'lib'))
from nosh import install_requirements as requirements
from nosh import install_guidance as guidance, qemu_tools


class RequirementsTests(unittest.TestCase):
    def test_discovery_and_invalid_declarations(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'Dockerfile').write_text('# nosh-image: {"version":1,"features":[],"hostRequirements":["rootless-buildkit"]}\nFROM scratch\n')
            sources, warnings = requirements.declarations(root)
            self.assertEqual(sources, {'rootless-buildkit': ['Dockerfile']})
            self.assertFalse(warnings)
            (root / 'Dockerfile').write_text('# nosh-image: invalid\nFROM scratch\n')
            self.assertTrue(requirements.declarations(root)[1])

    def test_prompt_and_noninteractive_paths(self):
        result = ({'rootless-buildkit': ['Dockerfile']}, [], {
            'rootless-buildkit': {'available': False, 'reasons': ['missing buildkitd']}})
        for interactive, dry, answers in [(False, False, []), (True, True, []),
                                           (True, False, ['n', '']), (True, False, ['y', 'r', ''])]:
            with self.subTest(interactive=interactive, dry=dry, answers=answers), \
                    patch.object(requirements, 'check', return_value=result) as check, \
                    patch.object(guidance.PackageAdvice, 'for_tools', return_value=[]), \
                    patch.object(guidance.PackageAdvice, '__init__', return_value=None), \
                    patch('builtins.input', side_effect=answers) as prompt, \
                    contextlib.redirect_stdout(io.StringIO()) as output:
                requirements.review(Path('/project'), interactive=interactive, dry_run=dry)
                self.assertIn('missing buildkitd', output.getvalue())
                self.assertIn('Required by: Dockerfile', output.getvalue())
                self.assertEqual(prompt.call_count, len(answers))
                self.assertEqual(check.call_count, 2 if 'r' in answers else 1)

    def test_dry_check_disables_active_probes(self):
        ready = {'available': True, 'reasons': []}
        with patch.object(requirements, 'declarations', return_value=({}, [])), \
                patch.object(requirements.coordinator, 'host_policy', return_value=({}, None)), \
                patch.object(requirements, 'resource_doctor', return_value=ready) as resources, \
                patch.object(requirements.rootless, 'doctor', return_value=ready) as rootless, \
                patch.object(requirements.qemu, 'doctor', return_value=ready), \
                patch.object(qemu_tools, 'virtiofs_binary', return_value='/usr/libexec/virtiofsd'), \
                patch.object(qemu_tools, 'verify_virtiofs') as verify:
            requirements.check(Path('/project'), dry_run=True)
            resources.assert_called_once_with(probe=False)
            rootless.assert_called_once_with({}, probe=False)
            verify.assert_not_called()

    def test_qemu_instructions_do_not_require_host_buildkit(self):
        result = ({}, [], {'qemu': {'available': False, 'reasons': ['Guest is not prepared']}})
        with patch.object(requirements, 'check', return_value=result), \
                patch.object(guidance.PackageAdvice, 'for_tools', return_value=[]), \
                patch.object(guidance.PackageAdvice, '__init__', return_value=None), \
                contextlib.redirect_stdout(io.StringIO()) as output:
            requirements.review(Path('/project'), interactive=False)
        self.assertIn('nosh image prepare qemu --workdir /project', output.getvalue())
        self.assertNotIn('standalone buildkitd', output.getvalue())

    def test_recheck_returns_current_readiness_and_stops_when_ready(self):
        missing = {'rootless-buildkit': {'available': False, 'reasons': ['missing buildkitd']}}
        ready = {'rootless-buildkit': {'available': True, 'reasons': []}}
        with patch.object(requirements, 'check', side_effect=[({}, [], missing), ({}, [], ready)]), \
                patch('builtins.input', side_effect=['n', 'r']) as prompt, \
                contextlib.redirect_stdout(io.StringIO()):
            result = requirements.review(Path('/project'), interactive=True)
        self.assertEqual(result, ready)
        self.assertEqual(prompt.call_count, 2)

    def host(self, *, rootless_missing=(), shared=True, virtiofs=True, prepared=False, skopeo=False):
        stack = contextlib.ExitStack()
        stack.enter_context(patch.object(requirements, 'declarations', return_value=({}, [])))
        stack.enter_context(patch.object(requirements.coordinator, 'host_policy', return_value=({}, None)))
        stack.enter_context(patch.object(requirements, 'resource_doctor', return_value={
            'available': shared, 'reasons': [] if shared else ['user systemd unavailable']}))
        tools = {name: None if name in rootless_missing else '/usr/bin/' + name
                 for name in (*requirements.rootless.TOOLS, 'fusermount', 'slirp4netns')}
        required_missing = [name for name in rootless_missing if name != 'slirp4netns']
        stack.enter_context(patch.object(requirements.rootless, 'doctor', return_value={
            'available': not required_missing, 'reasons': [], 'configuration': [],
            'tools': tools, 'missingTools': required_missing}))
        host_checks = [{'name': name, 'ok': True} for name in requirements.qemu.vm.REQUIRED_TOOLS]
        host_checks += [{'name': 'linux-x86_64', 'ok': True}, {'name': 'kvm-access', 'ok': True}]
        stack.enter_context(patch.object(requirements.qemu, 'doctor', return_value={
            'available': prepared, 'reasons': [] if prepared else ['missing prepared guest'],
            'configuration': [] if prepared else ['missing prepared guest'],
            'preparedImage': '/prepared.qcow2' if prepared else None,
            'hostChecks': {'status': 'ready', 'checks': host_checks}}))
        stack.enter_context(patch.object(qemu_tools, 'virtiofs_binary',
                                        side_effect=None if virtiofs else ValueError('missing'),
                                        return_value='/usr/libexec/virtiofsd'))
        stack.enter_context(patch.object(qemu_tools, 'verify_virtiofs'))
        stack.enter_context(patch.object(requirements.shutil, 'which', side_effect=lambda name, path=None:
                                        None if name == 'skopeo' and not skopeo else '/usr/bin/' + name))
        return stack

    def test_functional_groups_keep_optional_dependencies_separate(self):
        with self.host(rootless_missing=('slirp4netns',), prepared=False):
            _, _, result = requirements.check(Path('/project'))
        self.assertEqual(list(result), ['core', 'resources', 'rootless-buildkit', 'qemu', 'image-import', 'bash-completion'])
        self.assertTrue(result['rootless-buildkit']['available'])
        self.assertEqual(result['rootless-buildkit']['optionalMissing'], ['slirp4netns'])
        self.assertTrue(requirements._needs_attention(result['rootless-buildkit']))
        self.assertTrue(result['qemu']['runtimeAvailable'])
        self.assertFalse(result['qemu']['builderAvailable'])
        self.assertEqual(result['qemu']['status'], 'partially available')
        self.assertTrue(result['image-import']['available'])
        self.assertEqual(result['image-import']['optionalMissing'], ['skopeo'])

    def test_shell_integration_reports_missing_loader_separately(self):
        with self.host(), patch.object(requirements.bash_completion, 'framework_available', return_value=False):
            _, _, result = requirements.check(Path('/project'))
        self.assertFalse(result['bash-completion']['available'])
        self.assertEqual(result['bash-completion']['missingTools'], ['bash-completion'])
        self.assertTrue(result['core']['available'])
        with patch.object(guidance.PackageAdvice, '__init__', return_value=None), \
                patch.object(guidance.PackageAdvice, 'for_tools', return_value=['manual loader package']) as advice, \
                contextlib.redirect_stdout(io.StringIO()) as output:
            requirements.instructions('bash-completion', result['bash-completion'], guidance.PackageAdvice({}), Path('/project'))
        advice.assert_called_once_with(['bash-completion'])
        self.assertIn('nosh install --dry-run', output.getvalue())

    def test_virtiofs_is_not_a_qemu_image_build_dependency(self):
        with self.host(virtiofs=False, prepared=True):
            _, _, result = requirements.check(Path('/project'))
        self.assertEqual(result['qemu']['missingTools'], ['virtiofsd'])
        self.assertFalse(result['qemu']['runtimeAvailable'])
        self.assertTrue(result['qemu']['builderAvailable'])

    def test_shared_isolation_failure_blocks_both_builders_only(self):
        with self.host(shared=False, prepared=True):
            _, _, result = requirements.check(Path('/project'))
        self.assertFalse(result['rootless-buildkit']['available'])
        self.assertFalse(result['qemu']['builderAvailable'])
        self.assertTrue(result['qemu']['runtimeAvailable'])
        self.assertTrue(result['image-import']['available'])

    def test_ready_offline_builder_still_offers_network_support(self):
        result = ({}, [], {'rootless-buildkit': {
            'available': True, 'reasons': [], 'optionalMissing': ['slirp4netns']}})
        with patch.object(requirements, 'check', return_value=result), \
                patch('builtins.input', side_effect=['y', '']) as prompt, \
                patch.object(guidance.PackageAdvice, '__init__', return_value=None), \
                patch.object(guidance.PackageAdvice, 'for_tools', return_value=['network package hint']) as advice, \
                contextlib.redirect_stdout(io.StringIO()) as output:
            requirements.review(Path('/project'), interactive=True)
        self.assertEqual(prompt.call_count, 2)
        advice.assert_called_once_with(['slirp4netns'])
        self.assertIn('network package hint', output.getvalue())

    def test_host_settings_and_guest_preparation_have_separate_instructions(self):
        with self.host(rootless_missing=('fuse2fs',)):
            sources, warnings, result = requirements.check(Path('/project'), dry_run=True)
        result['rootless-buildkit']['reasons'] = ['/etc/fuse.conf must enable user_allow_other']
        with patch.object(requirements, 'check', return_value=(sources, warnings, result)), \
                patch.object(guidance.PackageAdvice, '__init__', return_value=None), \
                patch.object(guidance.PackageAdvice, 'for_tools', side_effect=lambda missing: [','.join(missing)]), \
                patch('builtins.input') as prompt, contextlib.redirect_stdout(io.StringIO()) as output:
            requirements.review(Path('/project'), dry_run=True, interactive=True)
        text = output.getvalue()
        self.assertIn('sudoedit /etc/fuse.conf', text)
        self.assertIn('nosh image prepare qemu --workdir /project', text)
        self.assertIn('Image import', text)
        self.assertNotIn('apt-get install docker-buildx', text)
        prompt.assert_not_called()


class PackageAdviceTests(unittest.TestCase):
    def advice(self, installed=(), *, simulation=None, distribution='ubuntu'):
        inventory = ''.join(f'{name}\tinstall ok installed\n' for name in installed)
        simulation = simulation or subprocess.CompletedProcess([], 0, 'Inst fuse2fs (1.0)\n', '')
        with patch.object(guidance.platform, 'freedesktop_os_release', return_value={'ID': distribution}), \
                patch.object(guidance.shutil, 'which', return_value='/usr/bin/present'), \
                patch.object(guidance.subprocess, 'run', return_value=
                             subprocess.CompletedProcess([], 1, inventory, '')):
            advice = guidance.PackageAdvice(requirements.TOOL_PACKAGES)
        return advice, simulation

    def test_deduplicates_packages_and_simulates_without_acquisition(self):
        advice, simulation = self.advice()
        with patch.object(guidance.shutil, 'which', return_value='/usr/bin/present'), \
                patch.object(guidance.subprocess, 'run', return_value=simulation) as run:
            text = '\n'.join(advice.for_tools(['newuidmap', 'newgidmap', 'ssh', 'scp', 'ssh-keygen']))
        self.assertIn('sudo apt-get --no-remove install openssh-client uidmap', text)
        self.assertEqual(run.call_args.args[0], ['apt-get', '--simulate', '--no-remove',
                                               'install', 'openssh-client', 'uidmap'])
        self.assertEqual(run.call_args.kwargs['timeout'], 10)

    def test_existing_docker_ce_provider_is_not_replaced(self):
        advice, _ = self.advice(('docker-ce', 'containerd.io', 'docker-ce-cli'))
        with patch.object(guidance.subprocess, 'run') as run:
            text = '\n'.join(advice.for_tools(['runc', 'docker']))
        self.assertIn('dpkg -V containerd.io', text)
        self.assertIn('dpkg -V docker-ce-cli', text)
        self.assertNotIn('apt-get', text)
        run.assert_not_called()

    def test_missing_tools_supplied_by_docker_ce_are_excluded_from_suggestions(self):
        advice, simulation = self.advice(('docker-ce', 'containerd.io', 'docker-ce-rootless-extras'))
        with patch.object(guidance.shutil, 'which', return_value='/usr/bin/present'), \
                patch.object(guidance.subprocess, 'run', return_value=simulation) as run:
            text = '\n'.join(advice.for_tools(['fuse2fs', 'buildkitd', 'buildctl']))
        self.assertEqual(run.call_args.args[0][-1], 'fuse2fs')
        self.assertIn('sudo apt-get --no-remove install fuse2fs', text)
        self.assertNotIn('docker-buildx', text)
        self.assertNotIn('runc', text)

    def test_conflicts_removals_and_family_switches_suppress_install_commands(self):
        for status, stdout, stderr in [(100, '', 'containerd.io conflicts with containerd'),
                                        (0, 'Remv docker-ce\n', ''),
                                        (0, 'Inst docker.io (1.0)\n', '')]:
            with self.subTest(status=status, stdout=stdout):
                advice, _ = self.advice(('docker-ce',))
                with patch.object(guidance.shutil, 'which', return_value='/usr/bin/present'), \
                        patch.object(guidance.subprocess, 'run', return_value=subprocess.CompletedProcess(
                            [], status, stdout, stderr)):
                    text = '\n'.join(advice.for_tools(['fuse2fs']))
                self.assertIn('No installation command recommended', text)
                self.assertIn('apt-get --simulate --no-remove', text)
                self.assertNotIn('sudo apt-get', text)

    def test_unsupported_distribution_does_not_guess_packages(self):
        advice, _ = self.advice(distribution='fedora')
        with patch.object(guidance.subprocess, 'run') as run:
            text = '\n'.join(advice.for_tools(['fuse2fs']))
        self.assertIn('No verified package mapping', text)
        self.assertNotIn('sudo apt', text)
        run.assert_not_called()

    def test_simulation_timeout_and_missing_apt_are_actionable(self):
        for binary in (None, '/usr/bin/apt-get'):
            advice, _ = self.advice()
            with self.subTest(binary=binary), \
                    patch.object(guidance.shutil, 'which', return_value=binary), \
                    patch.object(guidance.subprocess, 'run', side_effect=subprocess.TimeoutExpired('apt-get', 10)):
                text = '\n'.join(advice.for_tools(['fuse2fs']))
            self.assertIn('Inspect locally: apt-get --simulate', text)
            self.assertNotIn('sudo apt-get', text)

    def test_transitive_packages_are_explained(self):
        advice, _ = self.advice()
        with patch.object(guidance.shutil, 'which', return_value='/usr/bin/present'), \
                patch.object(guidance.subprocess, 'run', return_value=subprocess.CompletedProcess(
                    [], 0, 'Inst skopeo (1.0)\nInst netavark (1.0)\n', '')):
            text = '\n'.join(advice.for_tools(['skopeo']))
        self.assertIn('sudo apt-get --no-remove install skopeo', text)
        self.assertIn('APT would also add or update: netavark', text)


class BuildkitRecipeTests(unittest.TestCase):
    def test_verified_recipes_install_only_the_host_pair(self):
        for machine in ('x86_64', 'aarch64'):
            with self.subTest(machine=machine), patch.object(guidance.platform, 'system', return_value='Linux'), \
                    patch.object(guidance.platform, 'machine', return_value=machine):
                lines = guidance.buildkit_instructions()
            recipe = lines[-1]
            result = subprocess.run(['bash', '-n'], input=recipe, text=True, capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn('sha256sum -c -', recipe)
            self.assertIn('set -e', recipe)
            self.assertIn('tar -xzf buildkit.tar.gz bin/buildctl bin/buildkitd', recipe)
            self.assertIn('sudo install -o root -g root -m 0755 bin/buildctl bin/buildkitd /usr/local/bin/', recipe)
            self.assertNotIn('runc', recipe)
            self.assertNotIn('systemctl', recipe)

    def test_unknown_architecture_has_no_unverified_download_command(self):
        with patch.object(guidance.platform, 'machine', return_value='unknown'):
            text = '\n'.join(guidance.buildkit_instructions())
        self.assertIn('No verified host-binary recipe', text)
        self.assertNotIn('curl -fL', text)

    def test_checksum_failure_stops_before_extracting_or_installing(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            # Shell fixtures only: curl performs no network access and there is
            # no BuildKit payload. Extraction and privilege use must not occur.
            for name, body in {'curl': 'exit 0', 'sha256sum': 'exit 1',
                               'tar': 'touch "$TEST_MARKER"', 'sudo': 'touch "$TEST_MARKER"'}.items():
                script = root / name
                script.write_text('#!/bin/sh\n' + body + '\n')
                script.chmod(0o755)
            marker = root / 'unexpected-installation'
            with patch.object(guidance.platform, 'system', return_value='Linux'), \
                    patch.object(guidance.platform, 'machine', return_value='x86_64'):
                recipe = guidance.buildkit_instructions()[-1]
            result = subprocess.run(['bash', '-c', recipe], capture_output=True, text=True,
                                    env={**os.environ, 'PATH': directory + ':' + os.environ['PATH'],
                                         'TMPDIR': directory, 'TEST_MARKER': str(marker)})
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse(marker.exists())


class QemuSharingTests(unittest.TestCase):
    def test_supported_virtiofs_locations_match_runtime(self):
        for location in qemu_tools.VIRTIOFS_CANDIDATES:
            with self.subTest(location=location), patch.object(qemu_tools.shutil, 'which',
                    side_effect=lambda name: location if name == location else None):
                self.assertEqual(qemu_tools.virtiofs_binary(), location)

    def test_virtiofs_features_are_checked_with_a_deadline(self):
        with patch.object(qemu_tools.subprocess, 'check_output', return_value='--help') as probe:
            with self.assertRaisesRegex(ValueError, '--uid-map'):
                qemu_tools.verify_virtiofs('/usr/libexec/virtiofsd')
        self.assertEqual(probe.call_args.kwargs['timeout'], 5)


if __name__ == '__main__':
    unittest.main()
