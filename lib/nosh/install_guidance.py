"""Copyable host setup guidance; never installs packages or downloads artifacts."""
import os
import platform
import re
import shlex
import shutil
import subprocess

# Host binaries are independent of the pinned BuildKit image used inside QEMU.
# Source: https://github.com/moby/buildkit/releases/expanded_assets/v0.35.0
BUILDKIT_VERSION = 'v0.35.0'
BUILDKIT_SHA256 = {
    'amd64': '37b3befbed28fb72a44d72bf42362c268610386c42feafa27cb45ee0b531369c',
    'arm64': 'e33872fbc13d7858f2fd4e434697e9a1aa03347a6fe13f86a58c9c3b0e711286',
}
BUILDKIT_HELPERS = ('curl', 'tar', 'sha256sum', 'install', 'mktemp')
TOOL_PACKAGES = {
    'sudo': 'sudo', 'systemctl': 'systemd', 'systemd-run': 'systemd',
    'rootlesskit': 'rootlesskit', 'bwrap': 'bubblewrap', 'runc': 'runc',
    'mkfs.ext4': 'e2fsprogs', 'fuse2fs': 'fuse2fs', 'fusermount': 'fuse3',
    'newuidmap': 'uidmap', 'newgidmap': 'uidmap', 'slirp4netns': 'slirp4netns',
    'virtiofsd': 'virtiofsd', 'skopeo': 'skopeo', 'curl': 'curl', 'tar': 'tar',
    'sha256sum': 'coreutils', 'install': 'coreutils', 'mktemp': 'coreutils',
    'bash-completion': 'bash-completion',
}
DOCKER_CE = frozenset(('docker-ce', 'docker-ce-cli', 'containerd.io',
                       'docker-ce-rootless-extras', 'docker-buildx-plugin'))
DOCKER_DISTRO = frozenset(('docker.io', 'docker-cli', 'containerd', 'runc', 'docker-buildx'))


def _output(value):
    """Keep local package diagnostics bounded and safe to print in a terminal."""
    return ''.join(char if char in '\n\t' or 32 <= ord(char) < 127 else '?'
                   for char in value)[:2000].strip()


class PackageAdvice:
    def __init__(self, tool_packages):
        self.tool_packages = tool_packages
        try:
            self.distribution = platform.freedesktop_os_release().get('ID', '')
        except OSError:
            self.distribution = ''
        self.installed = set()
        self.inventory_known = False
        self.inventory_error = ''
        self.simulations = {}
        if self.distribution not in ('ubuntu', 'debian'):
            return
        if not shutil.which('dpkg-query'):
            self.inventory_error = 'dpkg-query is unavailable; Docker package ownership cannot be checked.'
            return
        packages = sorted(set(tool_packages.values()) | DOCKER_CE | DOCKER_DISTRO)
        try:
            result = subprocess.run(['dpkg-query', '-W', '-f=${Package}\t${Status}\n', *packages],
                                    capture_output=True, text=True, timeout=5, check=False,
                                    env={**os.environ, 'LC_ALL': 'C'})
            if result.returncode not in (0, 1):
                self.inventory_error = 'Cannot read package ownership: ' + _output(result.stderr)
                return
            for line in result.stdout.splitlines():
                package, separator, status = line.partition('\t')
                fields = status.split()
                if not separator or len(fields) != 3:
                    self.inventory_error = 'Cannot interpret the local package ownership report.'
                    return
                # Partially configured packages still own their files.
                if fields[-1] not in ('not-installed', 'config-files'):
                    self.installed.add(package.split(':')[0])
            self.inventory_known = True
        except (OSError, subprocess.SubprocessError) as error:
            self.inventory_error = 'Cannot read package ownership: ' + _output(str(error))

    def for_tools(self, missing):
        missing = sorted(set(missing) - {'buildkitd', 'buildctl'})
        if not missing:
            return []
        if self.distribution not in ('ubuntu', 'debian'):
            return ['No verified package mapping for this distribution. Provide: ' + ', '.join(missing)]
        if not self.inventory_known:
            return [self.inventory_error, 'Provide these tools before rechecking: ' + ', '.join(missing)]
        packages, notes = set(), []
        for tool in missing:
            package = self.tool_packages.get(tool)
            if tool == 'runc' and self.installed & DOCKER_CE:
                package = 'containerd.io'
            if tool == 'docker':
                if self.installed & DOCKER_CE:
                    package = 'docker-ce-cli'
                elif self.installed & {'docker.io', 'docker-cli'}:
                    package = 'docker-cli' if 'docker-cli' in self.installed else 'docker.io'
            if not package:
                notes.append(f'Provide {tool} using your existing software source; no package replacement is suggested.')
            elif package in self.installed:
                notes.append(f'{tool} is missing although {package} owns it. Inspect the installed package: '
                             + shlex.join(['dpkg', '-V', package]))
            else:
                packages.add(package)
        if packages:
            notes.append('Suggested packages: ' + ' '.join(sorted(packages)))
            notes.extend(self._simulate(tuple(sorted(packages))))
        return notes

    def _simulate(self, packages):
        if packages in self.simulations:
            return self.simulations[packages]
        # --simulate performs no acquisition. Adding --no-download also requires
        # cached .debs, falsely rejecting otherwise valid dependency resolutions.
        command = ['apt-get', '--simulate', '--no-remove', 'install', *packages]
        diagnostic = 'Inspect locally: ' + shlex.join(command)
        if not shutil.which('apt-get'):
            return ['APT is unavailable; no installation command was validated.', diagnostic]
        try:
            result = subprocess.run(command, capture_output=True, text=True, timeout=10,
                                    check=False, env={**os.environ, 'LC_ALL': 'C'})
            changes = {line.split()[1].split(':')[0] for line in result.stdout.splitlines()
                       if line.startswith('Inst ') and len(line.split()) > 1}
            removed = any(line.startswith('Remv ') for line in result.stdout.splitlines())
            switched = ((self.installed & DOCKER_CE and changes & DOCKER_DISTRO)
                        or (self.installed & {'docker.io', 'docker-cli', 'containerd', 'docker-buildx'}
                            and changes & DOCKER_CE))
            if result.returncode or removed or switched:
                reason = ('The proposed transaction would remove packages or change Docker package families.'
                          if removed or switched else _output(result.stderr or result.stdout))
                lines = ['No installation command recommended: local APT simulation failed. ' + reason, diagnostic]
            else:
                lines = ['Run manually: ' + shlex.join(['sudo', 'apt-get', '--no-remove', 'install', *packages])]
                additional = changes - set(packages)
                if additional:
                    lines.append('APT would also add or update: ' + ', '.join(sorted(additional)))
        except (OSError, subprocess.SubprocessError) as error:
            lines = ['APT simulation could not finish: ' + _output(str(error)), diagnostic]
        self.simulations[packages] = lines
        return lines


def buildkit_instructions():
    architecture = {'x86_64': 'amd64', 'amd64': 'amd64', 'aarch64': 'arm64',
                    'arm64': 'arm64'}.get(platform.machine())
    if platform.system() != 'Linux' or architecture not in BUILDKIT_SHA256:
        return ['No verified host-binary recipe for this platform. Provide buildkitd and buildctl from '
                'https://github.com/moby/buildkit/releases, then recheck.']
    checksum = BUILDKIT_SHA256[architecture]
    if not re.fullmatch(r'[a-f0-9]{64}', checksum):
        raise ValueError('Invalid bundled BuildKit checksum')
    url = (f'https://github.com/moby/buildkit/releases/download/{BUILDKIT_VERSION}/'
           f'buildkit-{BUILDKIT_VERSION}.linux-{architecture}.tar.gz')
    return [
        f'Standalone BuildKit {BUILDKIT_VERSION} (linux/{architecture}); Docker Buildx does not supply these host commands.',
        'Run manually to install a matched buildkitd/buildctl pair. This downloads an archive and writes /usr/local/bin; no daemon service is started.',
        '(\n'
        '  set -e\n'
        '  nosh_buildkit_tmp=$(mktemp -d)\n'
        '  cd "$nosh_buildkit_tmp"\n'
        f'  curl -fL --proto \'=https\' -o buildkit.tar.gz {shlex.quote(url)}\n'
        f'  printf \'%s  %s\\n\' {shlex.quote(checksum)} buildkit.tar.gz | sha256sum -c -\n'
        '  tar -xzf buildkit.tar.gz bin/buildctl bin/buildkitd\n'
        '  sudo install -o root -g root -m 0755 bin/buildctl bin/buildkitd /usr/local/bin/\n'
        ')',
    ]
