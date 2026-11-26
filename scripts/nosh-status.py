#!/usr/bin/env python3
"""Check installation and offer an explicit handoff to the relevant setup."""

import argparse
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys

REPO = Path(__file__).resolve().parent.parent
sys.dont_write_bytecode = True
sys.path.insert(0, str(REPO / 'lib'))
import nosh.setup.model as model


def prompt(label, default):
    value = input(f'{label} [{default}]: ').strip()
    return value or default


def main(argv=None):
    parser = argparse.ArgumentParser(prog='nosh status', description=__doc__)
    parser.add_argument('--bin-dir', help='user launcher directory (default: saved setup or ~/.local/bin)')
    parser.add_argument('--guard-prefix', help='Guard prefix (default: saved setup, installation receipt, or /opt/notty)')
    parser.add_argument('--workdir', default=os.getcwd(), help='project directory (default: current directory)')
    parser.add_argument('--no-prompt', action='store_true', help='report status without offering setup')
    args = parser.parse_args(argv)
    workspace = Path(args.workdir).expanduser().resolve()
    if not workspace.is_dir():
        parser.error(f'workspace directory does not exist: {workspace}')
    options = []
    if args.bin_dir is not None:
        options.extend(('--bin-dir', args.bin_dir))
    if args.guard_prefix is not None:
        options.extend(('--guard-prefix', args.guard_prefix))
    setup = str(REPO / 'scripts/install-nosh-launchers.sh')
    interactive = not args.no_prompt and sys.stdin.isatty() and sys.stdout.isatty()
    defaults = None
    if interactive:
        # Use the installer's validated defaults; never source user configuration.
        checked = subprocess.run(['bash', setup, '--check-json', *options],
                                 capture_output=True, text=True, check=False)
        try:
            defaults = json.loads(checked.stdout)
        except ValueError:
            # Unsafe/malformed installation configuration needs repair before setup.
            print(checked.stderr or 'Installation status could not be read.', file=sys.stderr, end='')
            return checked.returncode or 1
        print('Launchers: ' + ('ready' if defaults['launchersReady'] else 'setup needed'))
        for issue in defaults['issues']:
            print('  ' + issue)
        print('Guard: ' + ('ready' if defaults['guardReady'] else defaults['guardDetail']))
        if not defaults['guardReady']:
            print('Full Guard installation or repair instructions: ' + shlex.join([
                'bash', setup, '--check', *options,
            ]))
    else:
        checked = subprocess.run(['bash', setup, '--check', *options], check=False)
    document = model.load_document(workspace, create=False)
    configured = document is not None
    print(f'Project setup: {"configured" if configured else "not configured"} ({workspace})', flush=True)
    print('Launch readiness: not checked (installation and saved setup only).', flush=True)
    if configured:
        print(f'Configuration: {model.document_path(workspace)}', flush=True)
        for phase, workload in document['workloads'].items():
            image = workload['image']
            reference = image.get('reference') or image.get('dockerfile') or 'not selected'
            print(f'{phase}: mode={workload["mode"]} image={reference}', flush=True)
        compatibility = model.compatibility_diagnostics(document, workspace)
        from nosh.diagnostics import safe
        for phase, issues in compatibility['workloads'].items():
            for issue in issues:
                print(f'Compatibility ({phase}): ' + safe(issue['message']), flush=True)
        for identifier, issues in compatibility['nodes'].items():
            for issue in issues:
                print('Compatibility (image ' + safe(identifier) + '): ' + safe(issue['message']), flush=True)
        print('For a failed launch, follow its specific recovery steps; configured setup does not verify Codex input freshness.', flush=True)
    from nosh import runtime_pair
    try:
        record = runtime_pair.load_pair(workdir=workspace)
        present = [] if record.get('status') in ('creating', 'cleanup-pending') else runtime_pair.pair_presence(record)
        runtime = ('cleanup pending; use nosh rm before starting again' if record.get('status') in ('creating', 'cleanup-pending') else 'removed; next nosh recreates containers from saved setup' if not present
                   else 'incomplete; preserve survivor files, then use nosh rm and nosh start' if len(present) == 1
                   else ('running' if all((runtime_pair._inspect(record[role + 'Id']).get('State') or {}).get('Running') for role in present) else 'stopped'))
    except runtime_pair.PairNotFoundError:
        runtime = 'not registered'
    except (OSError, ValueError) as error:
        runtime = 'inspection failed: ' + str(error)
    print('Runtime: ' + runtime, flush=True)
    if not configured:
        print('Configure DEV/BUILD/RUN with: ' + shlex.join([
            str(REPO / 'scripts/nosh.sh'), 'setup', '--workdir', str(workspace),
        ]), flush=True)
    result = checked.returncode or (0 if configured else 1)
    if not interactive:
        return result
    host_ready = defaults['launchersReady'] and defaults['guardReady']
    print('\nChoose the next step:')
    print('  1) Install — Nosh Guard and user symlinks (primarily for development installs)')
    print('  2) Setup — configure this project’s DEV/BUILD/RUN images')
    print('  3) Uninstall — remove user setup, then optionally remove Guard')
    print('  0) Leave unchanged')
    print('Install uses sudo only for privileged Guard installation or service startup.')
    default_choice = '0' if host_ready and configured else '2' if host_ready else '1'
    try:
        while True:
            choice = prompt('Run', default_choice)
            if choice in ('0', '1', '2', '3'):
                break
            print('Choose 1, 2, 3, or 0.')
        if choice == '0':
            return result
        if choice == '1':
            bin_dir = str(Path(prompt('Launcher directory', defaults['binDir'])).expanduser())
            prefix = str(Path(prompt('Guard installation prefix', defaults['guardPrefix'])).expanduser())
            command = ['bash', str(REPO / 'scripts/nosh.sh'), 'install',
                       '--bin-dir', bin_dir, '--guard-prefix', prefix]
        elif choice == '2':
            project = str(Path(prompt('Project directory', str(workspace))).expanduser())
            command = ['bash', str(REPO / 'scripts/nosh.sh'), 'setup',
                       '--workdir', project]
        else:
            command = ['bash', str(REPO / 'scripts/nosh.sh'), 'uninstall']
    except (EOFError, KeyboardInterrupt):
        print('\nSetup cancelled; nothing changed.')
        return result
    print('Running: ' + shlex.join(command), flush=True)
    return subprocess.run(command, check=False).returncode


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (OSError, ValueError) as error:
        print(f'nosh status: {error}', file=sys.stderr)
        raise SystemExit(2)
