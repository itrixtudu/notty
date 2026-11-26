#!/usr/bin/env python3
"""Developer host installation: Nosh Guard followed by user launcher symlinks."""

import argparse
import json
import os
import re
from pathlib import Path
import shlex
import shutil
import subprocess
import sys

from nosh import bash_completion, bash_path

DEFAULT_GUARD_PREFIX = "/opt/notty"


def package_manages_guard():
    if not shutil.which('dpkg-query'):
        return False
    result = subprocess.run(['dpkg-query', '-W', '-f=${Status}', 'notty-nosh'],
                            capture_output=True, text=True, check=False, timeout=10)
    if result.returncode == 1:
        return False
    fields = result.stdout.split()
    if result.returncode != 0 or len(fields) != 3:
        raise ValueError('cannot determine notty-nosh package ownership; repair the package database before installing')
    # Unpacked or partially configured packages still own their payload files.
    return fields[-1] not in ('not-installed', 'config-files')


def require_install_host(commands, *, guard_only=False, dry_run=False):
    rebuilding = any(any(str(part).endswith('/reset-nosh-guard.sh') for part in command)
                     for command in commands)
    required = {'sudo', 'systemctl'} if commands else set()
    if rebuilding or not guard_only:
        required.add('docker')
    missing = sorted(name for name in required if not shutil.which(name))
    if missing:
        raise ValueError('missing installation prerequisites: ' + ', '.join(missing)
                         + '. Provide these host tools, then retry nosh install.')
    if dry_run:
        return
    if 'docker' in required:
        for command in (['docker', 'info'], ['docker', 'buildx', 'version']):
            result = subprocess.run(command, capture_output=True, text=True, check=False, timeout=30)
            if result.returncode:
                raise ValueError(shlex.join(command) + ' failed: ' + result.stderr.strip()
                                 + '. Provide a working Docker Engine and Buildx accessible to your normal user.')
    if rebuilding:
        if not Path('/sys/kernel/btf/vmlinux').is_file():
            raise ValueError('Guard installation requires readable kernel BTF at /sys/kernel/btf/vmlinux; provide a supported Linux kernel before retrying')
        if not Path('/run/systemd/system').is_dir():
            raise ValueError('Guard installation requires a host running systemd; run nosh install in a normal host terminal')


def installation_commands(report, *, source_root, rebuild_guard=False, replace_links=False,
                          replace_config=False, packaged=False, launchers=True):
    """Keep package ownership and source installation as separate lifecycles."""
    source_root = Path(source_root)
    refresh_guard = rebuild_guard or replace_config
    if refresh_guard and packaged:
        raise ValueError('Guard is managed by the notty-nosh package; rebuild/reinstall that package instead of replacing it with a development bundle')
    commands = []
    if refresh_guard or not report['guardReady']:
        if not refresh_guard and report.get('guardRemediation') == 'daemon':
            commands.append(['sudo', 'systemctl', 'enable', '--now', 'nosh-guardd.service'])
        elif packaged:
            raise ValueError('Guard files are managed by the notty-nosh package; repair/reinstall that package before running nosh install again')
        else:
            commands.append(['bash', str(source_root / 'scripts/reset-nosh-guard.sh'),
                             '--prefix', report['guardPrefix']])
            if replace_config:
                commands[-1].append('--replace-config')
    if not launchers:
        return commands
    launcher = ['bash', str(source_root / 'scripts/install-nosh-launchers.sh'),
                '--bin-dir', report['binDir'], '--guard-prefix', report['guardPrefix'],
                '--require-guard']
    if replace_links:
        launcher.append('--replace-links')
    commands.append(launcher)
    return commands


def prepare_images(source_root, *, dry_run=False):
    development = str(Path(source_root).resolve()) != '/usr/lib/notty/nosh'
    images = (
        ('development environment', 'NOSH_IMAGE', 'nosh-dev' if development else 'nosh', 'local', 'io.notty.guard.runner-abi'),
        ('companion services', 'NOSH_SERVICE_IMAGE', 'nosh-service:latest', 'service', 'io.notty.service-abi'),
        ('Setup', 'NOSH_SETUP_UI_IMAGE', 'nosh-setup:latest', None, 'io.notty.setup.ui-abi'),
    )
    for purpose, variable, default, target, label in images:
        reference = os.environ.get(variable) or default
        command = ['bash', str(Path(source_root) / 'scripts' / ('build-nosh.sh' if target else 'build-nosh-setup.sh'))]
        if target:
            command.extend(('--target', target))
        if dry_run:
            print(f'Would verify {purpose}: {reference}; build bundled image if missing or incompatible.')
            continue
        result = subprocess.run(['docker', 'image', 'inspect', reference], capture_output=True, text=True, check=False)
        def valid(result):
            if result.returncode:
                return False
            items = json.loads(result.stdout)
            return (len(items) == 1 and re.fullmatch(r'sha256:[a-f0-9]{64}', items[0].get('Id', ''))
                    and (items[0].get('Config', {}).get('Labels') or {}).get(label) == '1')
        if valid(result):
            print(f'Ready: {purpose} ({reference})', flush=True)
            continue
        if result.returncode and 'no such image' not in (result.stderr or '').lower():
            raise ValueError(f'Cannot inspect {reference}: {result.stderr}')
        if reference not in (default, default.removesuffix(':latest'), default + ':latest'):
            raise ValueError(f'Provide a compatible local image {reference} selected by {variable}, then retry nosh install.')
        print(f'Preparing {purpose} ({reference})', flush=True)
        environment = {**os.environ, 'NOSH_HOME': str(source_root), 'IMAGE_NAME': reference,
                       'NOSH_SETUP_UI_IMAGE': reference}
        built = subprocess.run(command, env=environment, check=False)
        if built.returncode:
            raise ValueError(f'Preparing {purpose} failed; completed components were retained. Retry nosh install.')
        checked = subprocess.run(['docker', 'image', 'inspect', reference], capture_output=True, text=True, check=False)
        if not valid(checked):
            raise ValueError(f'Built image {reference} failed validation; inspect build output and retry nosh install.')


def main(argv=None, *, source_root):
    source_root = Path(source_root)
    parser = argparse.ArgumentParser(prog='nosh install', description=__doc__)
    parser.add_argument('--workdir', default=os.getcwd(), help='project whose host requirements to inspect')
    parser.add_argument('--bin-dir', help='launcher directory (default: saved location or ~/.local/bin)')
    parser.add_argument('--guard-prefix', help=f'Guard prefix (default: saved location, install receipt, or {DEFAULT_GUARD_PREFIX})')
    parser.add_argument('--replace-links', action='store_true', help='replace conflicting symlinks, never regular files')
    parser.add_argument('--rebuild-guard', action='store_true', help='rebuild an existing standalone Guard from this checkout')
    parser.add_argument('--replace-config', action='store_true', help='rebuild standalone Guard and replace its authoritative adapter/version files; preserve operator network contract, state, and evidence')
    parser.add_argument('--guard-only', action='store_true', help='install Guard without changing user launchers')
    parser.add_argument('--dry-run', action='store_true', help='validate destinations and print actions without installing')
    parser.add_argument('--yes', action='store_true', help='accept default-Yes session protection prompt')
    completion = parser.add_mutually_exclusive_group()
    completion.add_argument('--bash-completion', dest='bash_completion', action='store_true', default=None,
                            help='install version-tagged system-wide Bash completion using sudo')
    completion.add_argument('--no-bash-completion', dest='bash_completion', action='store_false',
                            help='skip system-wide Bash completion (unattended default)')
    session = parser.add_mutually_exclusive_group()
    session.add_argument('--enable-session-protection', action='store_true')
    session.add_argument('--disable-session-protection', action='store_true')
    parser.add_argument('--codex-sessions-root', help='explicit host .codex/sessions path')
    args = parser.parse_args(argv)
    if args.guard_only and args.bash_completion:
        parser.error('--bash-completion cannot be combined with --guard-only')
    if any(os.environ.get(key) for key in ('SUDO_UID', 'SUDO_GID', 'SUDO_USER')):
        parser.error('run nosh install as your normal user; only privileged installation steps use sudo')
    if not args.guard_only:
        from nosh.install_requirements import review
        review(Path(args.workdir).expanduser().resolve(), dry_run=args.dry_run)
    installer = str(source_root / 'scripts/install-nosh-launchers.sh')
    options = []
    if args.bin_dir is not None:
        options.extend(('--bin-dir', args.bin_dir))
    if args.guard_prefix is not None:
        options.extend(('--guard-prefix', args.guard_prefix))
    checked = subprocess.run(['bash', installer, '--check-json', *options],
                             capture_output=True, text=True, check=False)
    try:
        report = json.loads(checked.stdout)
    except ValueError:
        raise ValueError(checked.stderr.strip() or 'cannot read installation defaults')
    if checked.returncode not in (0, 1):
        raise ValueError(checked.stderr.strip() or 'installation check failed')
    commands = installation_commands(report, source_root=source_root, rebuild_guard=args.rebuild_guard,
                                     replace_links=args.replace_links, replace_config=args.replace_config,
                                     packaged=package_manages_guard(), launchers=not args.guard_only)
    session_options = []
    for name in ('yes', 'enable_session_protection', 'disable_session_protection'):
        if getattr(args, name):
            session_options.append('--' + name.replace('_', '-'))
    if args.codex_sessions_root:
        session_options.extend(('--codex-sessions-root', args.codex_sessions_root))
    for command in commands:
        if any(str(part).endswith('/reset-nosh-guard.sh') for part in command):
            command.extend(session_options)
    if session_options and not any(any(str(part).endswith('/reset-nosh-guard.sh') for part in command) for command in commands):
        raise ValueError('session protection configuration requires --rebuild-guard')
    path_changes = [] if args.guard_only else bash_path.plan(report['binDir'])
    require_install_host(commands, guard_only=args.guard_only, dry_run=args.dry_run)
    # Check collisions and path ownership before building or invoking sudo.
    preflight = ['bash', installer, '--preflight', '--bin-dir', report['binDir'],
                 '--guard-prefix', report['guardPrefix']]
    if args.replace_links:
        preflight.append('--replace-links')
    if not args.guard_only:
        result = subprocess.run(preflight, check=False)
        if result.returncode:
            return result.returncode
    completion_change = None if args.guard_only else bash_completion.choose(
        source_root, enabled=args.bash_completion, dry_run=args.dry_run)
    if not args.guard_only:
        prepare_images(source_root, dry_run=args.dry_run)
    for command in commands:
        print(('Would run: ' if args.dry_run else 'Running: ') + shlex.join(command), flush=True)
        if not args.dry_run:
            result = subprocess.run(command, check=False)
            if result.returncode:
                return result.returncode
    for change in path_changes:
        print(('Would configure' if args.dry_run else 'Configuring') + ' Bash PATH: ' + change['path'])
    if not args.dry_run and path_changes:
        bash_path.apply(path_changes)
    if completion_change is not None:
        bash_completion.apply(completion_change, source_root, dry_run=args.dry_run)
    if not args.dry_run:
        print('Nosh Guard is ready.' if args.guard_only else
              'Nosh components and user launchers are ready. Project policy is checked at launch.')
        if not args.guard_only:
            review(Path(args.workdir).expanduser().resolve(), interactive=False)
            print('Nosh source: ' + str(source_root.resolve()))
            print('In a new Bash terminal, open this project with: ' + shlex.join(
                ['nosh', '--workdir', str(Path(args.workdir).expanduser().resolve())]))
            print('For this terminal: export PATH=' + shlex.quote(report['binDir']) + ':"$PATH"')
    return 0


def cli(argv=None, *, source_root):
    try:
        return main(argv, source_root=source_root)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print(f'nosh install: {error}', file=sys.stderr)
        return 2
