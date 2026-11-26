#!/usr/bin/env python3
"""Verify or restart an existing container using its Codex resource manifest."""
import argparse
import json
from pathlib import Path
import subprocess
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'lib'))
from nosh.codex_launch import GATE_LABEL, PREFIX, launch_command, release_container, verify_container, review_launch
from nosh.diagnostics import emit
from nosh.maintenance import launch_reservation


def docker(*arguments):
    return subprocess.run(['docker', *arguments], check=True,
                          capture_output=True, text=True).stdout


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=('review', 'verify', 'start'))
    parser.add_argument('--container', required=True)
    parser.add_argument('--workdir', required=True)
    parser.add_argument('--expected-profile')
    args = parser.parse_args(argv)
    if args.command == 'start':
        with launch_reservation(args.workdir):
            return execute(args)
    return execute(args)


def execute(args):
    inspected = json.loads(docker('inspect', '--', args.container))
    if len(inspected) != 1:
        raise ValueError('ambiguous container identity')
    if args.command == 'review':
        values = inspected[0].get('Config', {}).get('Labels', {}) or {}
        profile = values.get(PREFIX + 'profile')
        if args.expected_profile and profile != args.expected_profile:
            raise ValueError('Existing container does not match the selected Codex profile; recreate it')
        argv = [part for key, value in values.items() if key.startswith(PREFIX)
                for part in ('--label', key + '=' + value)]
        review_launch(argv, args.workdir)
        return 0
    argv = verify_container(inspected[0], args.workdir, expected_profile=args.expected_profile)
    if args.command == 'start':
        command = ['docker', 'start', inspected[0]['Id']]
        if argv:
            wrapper = launch_command(argv, args.workdir)
            command = wrapper[:wrapper.index('--') + 1] + command
        elif (inspected[0].get('Config', {}).get('Labels', {}).get(GATE_LABEL) == '1'
              and any(value.startswith('NOSH_CODEX_QEMU_PROJECTION=')
                      for value in inspected[0].get('Config', {}).get('Env', []))):
            # The host supervisor owns the profile lease. The guest must still
            # admit the restarted mounts before releasing its new /run gate.
            container = inspected[0]['Id']
            try:
                subprocess.run(command, check=True)
                live = json.loads(docker('inspect', '--', container))
                if len(live) != 1 or live[0].get('Id') != container:
                    raise ValueError('restarted container identity changed')
                verify_container(live[0], args.workdir, expected_profile=args.expected_profile)
                release_container(container, docker)
            except BaseException:
                subprocess.run(['docker', 'stop', container], check=False)
                raise
            return 0
        return subprocess.run(command, check=False).returncode
    return 0


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        emit(error, operation='Codex resource verification', next_steps=['docker ps -a'])
        sys.exit(1)
