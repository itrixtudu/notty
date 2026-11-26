#!/usr/bin/env python3
"""Manage the host-owned isolated service/workload container pair."""

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'lib'))
from nosh import runtime_pair as pairs
from nosh.diagnostics import emit


def selected_pair(args):
    try:
        return pairs.validate_pair(pairs.load_pair(name=args.name, workdir=args.workdir or os.getcwd()))
    except pairs.PairNotFoundError:
        return None


def guarded(args, action, command=()):
    invocation = [*pairs.guard_cli(), 'pair', action, '--workdir',
                  str(Path(args.workdir or os.getcwd()).expanduser().resolve())]
    if args.name:
        invocation.extend(('--name', args.name))
    return subprocess.run([*invocation, *command], check=False).returncode


def auth_preview(args, operation):
    if not args.dry_run:
        return False
    print(json.dumps({'dryRun': True, 'operation': operation,
                      'workspace': str(Path(args.workdir or os.getcwd()).expanduser().resolve()),
                      'name': args.name, 'requiresVerifiedRuntimePair': True,
                      'credentialsIssued': False}))
    return True


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('start', 'inspect', 'stop', 'remove', 'watch', 'exec-service', 'auth', 'bridge'))
    parser.add_argument('--name')
    parser.add_argument('--pair-id')
    parser.add_argument('--activation-id')
    parser.add_argument('--workdir')
    parser.add_argument('--launch-json')
    parser.add_argument('--inspection-json', type=json.loads)
    parser.add_argument('--service-image')
    parser.add_argument('--tool-mode', choices=('read-only', 'implementation'))
    parser.add_argument('--principal')
    parser.add_argument('--json', action='store_true')
    parser.add_argument('--dry-run', action='store_true')
    args, command = parser.parse_known_args(argv)
    if args.dry_run and args.action != 'auth':
        parser.error('--dry-run is supported only for auth')
    if args.action == 'bridge':
        if command:
            parser.error('bridge does not accept arbitrary commands')
        if args.principal and not re.fullmatch(r'[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}', args.principal):
            parser.error('principal must be an issued capability UUID')
        record = selected_pair(args)
        if record is None:
            return guarded(args, 'bridge', ('--principal', args.principal) if args.principal else ())
        if 'collab' not in record['services']:
            parser.error('this pair does not enable Collab')
        credential = ('/run/notty-client/agents/' + args.principal + '.json' if args.principal
                      else '/run/notty-client/credential.json')
        return subprocess.run(['docker', 'exec', '-i', record['workloadId'], 'node', '/app/collab.cjs',
                               'mcp', '--credential-file', credential], check=False).returncode
    if args.action == 'auth':
        if command and command[0] == 'collab':
            if len(command) < 2 or command[1] not in ('issue', 'revoke', 'list'):
                parser.error('auth collab requires issue, revoke, or list')
            if args.principal:
                if command[1] != 'revoke':
                    parser.error('--principal is available only for auth collab revoke')
                command.extend(('--principal', args.principal))
            if auth_preview(args, 'collab ' + command[1]):
                return 0
            record = selected_pair(args)
            if record is None:
                return guarded(args, 'collab-' + command[1], command[2:])
            if 'collab' not in record['services']:
                parser.error('this pair does not enable Collab')
            return subprocess.run(['docker', 'exec', record['serviceId'], 'node',
                                   '/app/scripts/collab-capability-cli.mjs', *command[1:]], check=False).returncode
        if not command or command[0] not in ('otp', 'reset', 'basic') or args.principal:
            parser.error('auth requires otp, reset, basic rotate, or collab issue/revoke/list')
        if command[0] == 'basic' and command != ['basic', 'rotate']:
            parser.error('auth basic requires rotate')
        if command[0] in ('otp', 'reset') and len(command) != 1:
            parser.error('unexpected auth arguments')
        if auth_preview(args, ' '.join(command)):
            return 0
        record = selected_pair(args)
        if record is None:
            raise ValueError('No ordinary pair is registered; Guard Basic/OTP management requires the mTLS gateway and nosh auth reset --secure')
        return subprocess.run(['docker', 'exec', record['serviceId'], 'node',
                               '/app/scripts/auth-state-cli.mjs', *command], check=False).returncode
    if args.action == 'exec-service':
        if not command or command[0] != '--' or len(command) == 1:
            parser.error('exec-service requires -- COMMAND [ARGUMENTS]')
        record = pairs.validate_pair(pairs.load_pair(name=args.name, workdir=args.workdir))
        return subprocess.run(['docker', 'exec', '-i', record['serviceId'], *command[1:]], check=False).returncode
    if command:
        parser.error('unexpected arguments')
    if args.action == 'start':
        if not args.launch_json:
            parser.error('start requires --launch-json')
        record = pairs.start_pair(json.loads(args.launch_json), args.workdir or os.getcwd(),
                                  service_image=args.service_image, tool_mode=args.tool_mode, inspection=args.inspection_json)
    elif args.action == 'inspect':
        record = pairs.validate_pair(pairs.load_pair(name=args.name, workdir=args.workdir))
        if args.tool_mode and (record.get('toolPolicy') or {}).get('mode') != args.tool_mode:
            raise ValueError('Requested tool mode differs from the running pair; recreate explicitly to change it')
    elif args.action == 'watch':
        pairs.watch_pair(args.name, expected_pair_id=args.pair_id, expected_activation_id=args.activation_id)
        return 0
    else:
        record = pairs.stop_pair(name=args.name, workdir=args.workdir, remove=args.action == 'remove')
    if args.json:
        print(json.dumps(record, indent=2))
    elif args.action == 'start':
        print(record['workloadId'])
    else:
        print(f"{record['name']}: {record['status']}")
    return 0


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        emit(error, operation='paired launch', next_steps=('Run docker ps -a to inspect the current pair containers before retrying.',))
        sys.exit(1)
