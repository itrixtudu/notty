#!/usr/bin/env python3
"""Codex resource policy and lifetime locks. No package manager or Node on host."""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import time
import signal
import select
import shlex

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'lib'))
from nosh.codex_resources import canonical
from nosh.codex_profile import policy, validate_binds
from nosh.codex_monitor import monitor_warnings
from nosh.codex_launch import GATE_LABEL, release_container, verify_container
from nosh.diagnostics import LaunchDiagnostic, describe, emit, safe
from nosh.maintenance import launch_reservation
from nosh.codex_lock import ProfileLock


def read_launch_result(worker):
    """Read events without TextIO buffering hiding a ready result from select."""
    started = time.monotonic()
    stage = 'starting profile worker'
    pending = b''
    while True:
        if b'\n' not in pending:
            if not select.select([worker.stdout], [], [], 10)[0]:
                print(f'nosh: waiting at {safe(stage)} ({int(time.monotonic() - started)}s); '
                      'inspect containers with docker ps -a', file=sys.stderr, flush=True)
                continue
            chunk = os.read(worker.stdout.fileno(), 65536)
            if not chunk:
                raise LaunchDiagnostic('Codex lease worker exited before launch completed',
                    found=[f'Last reported stage: {stage}'],
                    why='No final launch result was received; container state is unknown.',
                    next_steps=['docker ps -a'],
                    expected='Identify whether a container was created before retrying.')
            pending += chunk
            if len(pending) > 1024 * 1024:
                raise ValueError('Codex launch worker response exceeds 1 MiB')
        if b'\n' not in pending:
            continue
        line, pending = pending.split(b'\n', 1)
        result = json.loads(line)
        if result.get('event') == 'stage':
            stage = result['stage']
            print(f'nosh: {safe(stage)}...', file=sys.stderr, flush=True)
            continue
        return result


def launch_stage(name):
    try:
        print(json.dumps({'event': 'stage', 'stage': name}), flush=True)
    except BrokenPipeError:
        pass


def _inspect_container(container):
    result = subprocess.run(['docker', 'inspect', container], capture_output=True, text=True, timeout=15)
    if result.returncode:
        if 'No such' in result.stderr:
            return None
        raise ValueError('cannot verify protected Codex container state')
    values = json.loads(result.stdout)
    if (not isinstance(values, list) or len(values) != 1 or not isinstance(values[0], dict)
            or values[0].get('Id') != container):
        raise ValueError('unexpected protected Codex container identity')
    return values[0]


def _stop_protected_container(container):
    try:
        subprocess.run(['docker', 'stop', '--time', '2', container], capture_output=True,
                       text=True, timeout=15)
    except (OSError, subprocess.SubprocessError):
        pass


def _gate_docker(*arguments):
    result = subprocess.run(['docker', *arguments], capture_output=True, text=True, timeout=15)
    if result.returncode:
        raise ValueError('cannot release the verified Codex workload')
    return result.stdout.strip()


def wait_container(container, protection=None):
    failed = False
    while True:
        if protection:
            try:
                inspected = _inspect_container(container)
                if not inspected or not (inspected.get('State') or {}).get('Running'):
                    return
                if not failed:
                    verify_container(inspected, protection['workspace'],
                                     expected_profile=protection['codex'], home=protection['home'])
                else:
                    _stop_protected_container(container)
            except (ValueError, OSError, subprocess.SubprocessError):
                failed = True
                _stop_protected_container(container)
            time.sleep(1)
            continue
        result = subprocess.run(['docker', 'inspect', '--format', '{{.State.Running}}', container],
                                capture_output=True, text=True)
        if result.returncode == 0 and result.stdout.strip() == 'false':
            return
        if result.returncode and 'No such' in result.stderr:
            return
        if result.returncode == 0:
            subprocess.run(['docker', 'wait', container], stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL)
        else:
            time.sleep(5)


def launch(args):
    """Detached worker owns both launch reservation and container lifetime."""
    if not args.worker:
        reviewed = policy(args.home, args.codex_home, args.workspace, vars(args), target_home=args.target_home)
        if args.generation and reviewed['generation'] != args.generation:
            raise ValueError('Codex mount identity changed; regenerate the plan and recreate the container')
        command = [sys.executable, __file__, 'launch', '--worker', '--codex-home', args.codex_home,
                   '--home', args.home, '--uid', str(args.uid)]
        for option, value in (('workspace', args.workspace), ('target-home', args.target_home),
                              ('generation', args.generation), ('skills', args.skills),
                              ('settings', args.settings), ('plugins', args.plugins)):
            if value is not None:
                command.extend(('--' + option, value))
        command.extend(('--', *args.argv))
        worker = subprocess.Popen(command, start_new_session=True, stdin=subprocess.DEVNULL,
                                  stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, bufsize=0)
        try:
            result = read_launch_result(worker)
        finally:
            worker.stdout.close()
        if result['error']:
            emit(LaunchDiagnostic.from_dict(result['diagnostic']) if result.get('diagnostic')
                 else ValueError(result['error']), operation='protected Codex launch', next_steps=['docker ps -a'])
        elif result.get('container'):
            print(result['container'])
        return result['status']
    lock = None
    container = None
    reservation = None
    try:
        signal.signal(signal.SIGHUP, signal.SIG_IGN)
        if args.workspace:
            pending_reservation = launch_reservation(args.workspace)
            pending_reservation.__enter__()
            reservation = pending_reservation
        launch_stage('checking profile ownership')
        lock = ProfileLock(args.codex_home, 'docker', args.uid)
        if not args.workspace:
            raise ValueError('--workspace is required for a protected Codex launch')
        launch_stage('checking shared host Codex profile')
        manifest = policy(args.home, args.codex_home, args.workspace, vars(args),
                          uid=args.uid, target_home=args.target_home)
        if args.generation and manifest['generation'] != args.generation:
            raise ValueError('Codex inputs changed after launch planning; plan the workload again')
        for warning in monitor_warnings(manifest['codex']):
            launch_stage(warning)
        launch_stage('creating and starting container')
        # Only the foreground parent records the final failure in setup Messages.
        child_env = {key: value for key, value in os.environ.items() if key != 'NOSH_DIAGNOSTIC_FILE'}
        child_env['NOSH_LAUNCH_DIAGNOSTIC_JSON'] = '1'
        result = subprocess.run(args.argv, capture_output=True, text=True, env=child_env)
        if result.returncode:
            try:
                child_diagnostic = LaunchDiagnostic.from_dict(json.loads(result.stderr))
            except (TypeError, ValueError):
                child_diagnostic = None
            if child_diagnostic is not None:
                raise child_diagnostic
            raise LaunchDiagnostic('container launch failed',
                found=[f'Launch subprocess exit status: {result.returncode}', *result.stderr.strip().splitlines()[:20]],
                why='The launch subprocess did not return a container identity; the cause is in its reported check.',
                next_steps=['docker ps -a'], expected='Inspect any created container before retrying; cleanup is not confirmed.')
        container = result.stdout.strip()
        launch_stage('resolving container identity')
        # docker start returns a name; resolve an immutable ID before monitoring.
        while len(container) != 64 or any(c not in '0123456789abcdef' for c in container):
            inspected = subprocess.run(['docker', 'inspect', '--format', '{{.Id}}', container],
                                       capture_output=True, text=True)
            if inspected.returncode == 0:
                container = inspected.stdout.strip()
                if len(container) != 64 or any(c not in '0123456789abcdef' for c in container):
                    raise ValueError('Docker did not return an immutable container ID')
            elif 'No such' in inspected.stderr:
                raise ValueError('launched container no longer exists')
            else:
                # The command succeeded; retain its reservation through outages.
                time.sleep(5)
        launch_stage('verifying live container mounts')
        inspected = _inspect_container(container)
        if inspected is None:
            raise ValueError('launched Codex container no longer exists')
        verify_container(inspected, args.workspace, expected_profile=args.codex_home, home=args.home)
        if ((inspected.get('Config') or {}).get('Labels') or {}).get(GATE_LABEL) == '1':
            launch_stage('releasing verified workload')
            release_container(container, _gate_docker)
        try:
            print(json.dumps({'status': 0, 'error': '', 'container': container}), flush=True)
        except BrokenPipeError:
            pass
        os.dup2(os.open(os.devnull, os.O_WRONLY), 1)
        if reservation:
            reservation.__exit__(None, None, None)
            reservation = None
        wait_container(container, manifest)
        return 0
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        diagnostic = describe(error, operation='protected Codex launch', next_steps=['docker ps -a'])
        if container:
            diagnostic.found.append(f'Created container: {container}; shutdown will be attempted; completion is not yet verified.')
        try:
            print(json.dumps({'status': 2, 'error': str(diagnostic), 'diagnostic': diagnostic.to_dict()}), flush=True)
        except BrokenPipeError:
            # The invoking CLI may have exited while Docker was starting.
            # Failed admission still has to stop the workload before unlocking.
            pass
        if container and len(container) == 64 and all(c in '0123456789abcdef' for c in container):
            _stop_protected_container(container)
            wait_container(container, {'home': args.home, 'codex': args.codex_home,
                                       'workspace': args.workspace})
        return 2
    finally:
        if reservation:
            reservation.__exit__(None, None, None)
        if lock:
            lock.close()



def lease(args):
    lock = ProfileLock(args.codex_home, args.container, args.uid)
    if args.workspace:
        manifest = policy(args.home, args.codex_home, args.workspace, vars(args), uid=args.uid, target_home=args.target_home)
        for warning in monitor_warnings(manifest['codex']):
            print(warning, file=sys.stderr, flush=True)
    print('locked', flush=True)
    # Parent sends the immutable container ID after successful creation. EOF
    # before that releases the reservation without touching any container.
    container = sys.stdin.readline().strip()
    if len(container) != 64 or any(c not in '0123456789abcdef' for c in container):
        lock.close()
        return 1
    try:
        wait_container(container)
    finally:
        lock.close()
    return 0


def main():
    parser = argparse.ArgumentParser()
    # Keep Docker's arguments outside this parser (they may contain our flags).
    argv = sys.argv[1:]
    command_argv = []
    if '--' in argv:
        split = argv.index('--')
        argv, command_argv = argv[:split], argv[split + 1:]
    parser.add_argument('command', choices=('policy', 'plan', 'status', 'lease', 'launch'))
    parser.add_argument('--worker', action='store_true')
    parser.add_argument('--bind', action='append', default=[])
    parser.add_argument('--home', default=str(Path.home()))
    parser.add_argument('--codex-home', required=True)
    parser.add_argument('--workspace')
    parser.add_argument('--target-home')
    parser.add_argument('--generation')
    parser.add_argument('--skills', default='ro', choices=('ro', 'rw'))
    parser.add_argument('--settings', default='rw', choices=('rw',))
    parser.add_argument('--plugins', default='rw', choices=('rw',))
    parser.add_argument('--tsv', action='store_true')
    parser.add_argument('--container', default='nosh')
    parser.add_argument('--uid', type=int, default=os.getuid())
    args = parser.parse_args(argv)
    args.argv = command_argv
    try:
        if args.command == 'lease':
            return lease(args)
        if args.command == 'launch':
            return launch(args)
        if not args.workspace:
            raise ValueError('--workspace is required')
        result = policy(args.home, args.codex_home, args.workspace, vars(args),
                        uid=args.uid, target_home=args.target_home)
        validate_binds(result, args.bind)
        if args.tsv:
            for entry in result['resources']:
                print('\t'.join(entry[key] for key in ('source', 'target', 'mode')))
        else:
            print(json.dumps(result))
        return 0
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        emit(error, operation='Codex ' + args.command,
             next_steps=[shlex.join([sys.executable, __file__, 'status', '--home', args.home,
                         '--codex-home', args.codex_home, '--workspace', args.workspace or os.getcwd()])])
        return 2
    except KeyboardInterrupt:
        emit(LaunchDiagnostic('Codex launch interrupted',
             found=['The foreground caller was interrupted; its detached worker may still be running.'],
             why='Interrupting the caller does not prove the container or its monitor stopped.',
             next_steps=['docker ps -a'], expected='Inspect the resulting container state before retrying.'))
        return 130


if __name__ == '__main__':
    sys.exit(main())
