#!/usr/bin/env python3
"""Opt-in host orchestration; no host Node or package-manager commands."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import secrets
import shutil
import signal
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location('qemu_harness', ROOT / 'scripts/qemu/harness.py')
qemu = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(qemu)
from common import Error as MatrixError, make_manifest, validate_manifest, validate_worker_report, write_json, outcome
from diagnostics import collect as collect_diagnostics, summary as render_summary
Error = qemu.HarnessError


def arguments(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=('doctor', 'plan', 'run'), nargs='?', default='doctor')
    parser.add_argument('--backend', choices=('docker', 'qemu', 'both'), default='both')
    parser.add_argument('--seed', type=int)
    parser.add_argument('--rounds', type=int, default=1)
    parser.add_argument('--ref', default='HEAD')
    parser.add_argument('--accel', choices=('kvm', 'tcg'), default='kvm')
    parser.add_argument('--qemu-runtime-dir', type=Path, default=Path(tempfile.gettempdir()),
                        help='existing filesystem directory for disposable VM disks')
    parser.add_argument('--qemu-disk-gib', type=int, default=64)
    parser.add_argument('--qemu-memory-mib', type=int, default=4096, help='guest RAM in MiB (default: 4096)')
    parser.add_argument('--timeout', type=int, default=7200, help='per build/scenario deadline in seconds')
    parser.add_argument('--output-dir', type=Path, default=ROOT / '.release-audit/profile-matrix')
    args = parser.parse_args(argv)
    if not 1 <= args.rounds <= 100 or min(args.timeout, args.qemu_disk_gib, args.qemu_memory_mib) < 1:
        parser.error('rounds must be 1..100; timeout, qemu-disk-gib, and qemu-memory-mib must be positive')
    if args.seed is not None and not 0 <= args.seed < 2**64:
        parser.error('seed must be an unsigned 64-bit integer')
    return args


def doctor(args):
    checks = {'git': shutil.which('git') is not None,
              'linux-x86_64': sys.platform == 'linux' and os.uname().machine == 'x86_64',
              'unprivileged-owner': os.getuid() != 0}
    if args.backend in ('docker', 'both'):
        checks['docker'] = shutil.which('docker') is not None
        if checks['docker']:
            try:
                qemu.run_command(['docker', 'info'], 15)
                checks['docker-daemon'] = True
            except Error:
                checks['docker-daemon'] = False
        checks['cgroup-v2'] = Path('/sys/fs/cgroup/cgroup.controllers').is_file()
        checks['kernel-btf'] = Path('/sys/kernel/btf/vmlinux').is_file()
    if args.backend in ('qemu', 'both'):
        vm = qemu.doctor(qemu.parse_args(['doctor', '--accel', args.accel]))
        checks.update({f'qemu:{item["name"]}': item['ok'] for item in vm['checks']})
    return {'status': 'ready' if all(checks.values()) else 'blocked', 'checks': checks}


def stage_harness(destination):
    destination.mkdir(mode=0o700)
    for name in qemu.GUEST_FILES:
        shutil.copyfile(ROOT / 'scripts/qemu' / name, destination / name)
    shutil.copytree(ROOT / 'scripts/profile-matrix', destination / 'profile-matrix',
                    ignore=shutil.ignore_patterns('__pycache__', '*.pyc'))
    return {str(path.relative_to(destination)): qemu.sha256_file(path)
            for path in sorted(destination.rglob('*')) if path.is_file()}


def docker_pass(args, manifest, directory):
    directory.mkdir(mode=0o700)
    name = 'nosh-matrix-' + secrets.token_hex(8)
    network, volume, image = name + '-net', name + '-data', name + ':host'
    containerd_volume = name + '-containerd'
    label = 'io.notty.profile-matrix.run=' + name
    resources = [('container', name), ('network', network), ('volume', volume),
                 ('volume', containerd_volume), ('image', image)]
    failure = None
    with tempfile.TemporaryDirectory(prefix='nosh-matrix-') as temporary:
        temporary = Path(temporary)
        harness = temporary / 'harness'
        hashes = stage_harness(harness)
        write_json(harness / 'matrix-manifest.json', manifest)
        write_json(directory / 'harness-hashes.json', hashes)
        qemu.prepare_git_bundle(ROOT, manifest['commit'], None, temporary / 'source.bundle')
        build = temporary / 'build'
        build.mkdir()
        shutil.copyfile(Path(__file__).with_name('Dockerfile'), build / 'Dockerfile')
        pinned = json.loads(qemu.git(ROOT, 'show', manifest['commit'] + ':config/qemu-test.json'))
        write_json(build / 'qemu-test.json', pinned)

        def run(argv, stage, timeout=None):
            print(f'profile-matrix: docker stage {stage}: running', flush=True)
            started, status = time.monotonic(), 'failed'
            try:
                result = qemu.run_command(argv, timeout or args.timeout,
                                          log_path=directory / (stage + '.log'),
                                          on_line=(lambda line: qemu.forward_progress(line, 'docker'))
                                          if stage == 'matrix' else None)
                status = 'passed'
                return result
            except Error as error:
                error.stage = stage
                status = 'blocked' if error.status == 2 else 'failed'
                raise
            except KeyboardInterrupt:
                status = 'interrupted'
                raise
            finally:
                print(f'profile-matrix: docker stage {stage}: {status} '
                      f'({time.monotonic() - started:.3f}s)', flush=True)

        def inside(argv, stage, timeout=None, user='noshqemu'):
            return run(['docker', 'exec', '--user', user, '--env', 'HOME=/home/noshqemu',
                        '--env', f'NOSH_MATRIX_TIMEOUT={args.timeout}', name, *argv], stage, timeout)

        try:
            run(['docker', 'build', '--pull', '--label', label, '--build-arg',
                 'SNAPSHOT=' + pinned['guest']['aptSnapshot'], '-t', image, str(build)], 'host-build')
            run(['docker', 'image', 'inspect', image], 'host-image')
            prefix = secrets.token_hex(2)
            run(['docker', 'network', 'create', '--label', label, '--ipv6', '--subnet',
                 f'fd42:{prefix}:1::/64', network], 'network')
            run(['docker', 'volume', 'create', '--label', label, volume], 'volume')
            run(['docker', 'volume', 'create', '--label', label, containerd_volume], 'containerd-volume')
            run(['docker', 'run', '-d', '--name', name, '--label', label, '--privileged',
                 '--cgroupns', 'private', '--cpus', '4', '--memory', '4g', '--network', network,
                 '--sysctl', 'net.ipv6.conf.all.forwarding=1',
                 '--tmpfs', '/run', '--tmpfs', '/run/lock', '--tmpfs', '/tmp',
                 '--mount', f'type=volume,src={volume},dst=/var/lib/docker',
                 '--mount', f'type=volume,src={containerd_volume},dst=/var/lib/containerd', image], 'boot')
            for attempt in range(120):
                ready = subprocess.run(['docker', 'exec', name, 'systemctl', 'is-active', '--quiet', 'docker'],
                                       timeout=10, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                if ready.returncode == 0:
                    break
                time.sleep(0.5)
            else:
                raise Error('nested Docker/systemd or delegated cgroups unavailable; see boot logs', 2)
            # Query inside the disposable host: Docker volumes may use a different
            # filesystem from the invoking user's checkout and report directory.
            inside(['python3', '-c',
                    'import shutil,sys; paths=("/var/lib/docker","/var/lib/containerd"); '
                    'free={p:shutil.disk_usage(p).free for p in paths}; print(free,flush=True); '
                    'print("Required: at least 64 GiB free on each backing filesystem",flush=True); '
                    'sys.exit(0 if min(free.values()) >= 64*1024**3 else 2)'], 'storage-preflight')
            run(['docker', 'cp', str(harness), name + ':/home/noshqemu/harness'], 'copy-harness')
            run(['docker', 'cp', str(temporary / 'source.bundle'), name + ':/home/noshqemu/source.bundle'], 'copy-source')
            inside(['chown', '-R', 'noshqemu:noshqemu', '/home/noshqemu'], 'ownership', user='root')
            inside(['git', 'clone', '--branch', 'candidate', '/home/noshqemu/source.bundle',
                    '/home/noshqemu/candidate'], 'checkout')
            for action in ('install', 'smoke', 'matrix'):
                # Worker applies the per-case deadline. This is the whole matrix budget.
                timeout = args.timeout * (len(manifest['cases']) * 6 + 1) if action == 'matrix' else args.timeout
                inside(['bash', '/home/noshqemu/harness/guest.sh', action,
                        '/home/noshqemu/candidate', '/home/noshqemu/results'], action, timeout)
        except BaseException as error:
            failure = error
        finally:
            cleanup_errors, export_errors = [], []
            for command, stage, timeout in [
                    (['docker', 'cp', name + ':/home/noshqemu/results', str(directory / 'guest')], 'export', 60),
                    (['docker', 'logs', name], 'console', 15)]:
                try:
                    run(command, stage, timeout)
                except (Error, OSError, subprocess.SubprocessError) as error:
                    export_errors.append(str(error))
                    if failure is None:
                        failure = Error(f'could not export Docker evidence: {error}',
                                        log_path=directory / (stage + '.log'),
                                        exit_code=getattr(error, 'exit_code', None))
                        failure.stage = stage
            for kind, resource in resources:
                try:
                    inspected = qemu.run_command(['docker', kind, 'inspect', resource], 15)
                    data = json.loads(inspected.stdout)[0]
                except (Error, OSError, ValueError, subprocess.SubprocessError) as error:
                    if not any(message in str(error).lower() for message in ('no such', 'not found')):
                        cleanup_errors.append(f'could not establish cleanup state for {kind}: {error}')
                    continue
                labels = data.get('Labels') or data.get('Config', {}).get('Labels') or {}
                if labels.get('io.notty.profile-matrix.run') != name:
                    cleanup_errors.append(f'refused unowned {kind} {resource}')
                    continue
                command = ['docker', kind, 'rm']
                if kind in ('container', 'image'):
                    command.append('--force')
                try:
                    # Cleanup must work even when no new log file can be created.
                    print(f'profile-matrix: docker cleanup-{kind}: {resource}', flush=True)
                    qemu.run_command([*command, resource], 60)
                except (Error, OSError, subprocess.SubprocessError) as error:
                    cleanup_errors.append(str(error))
            try:
                write_json(directory / 'cleanup.json', {'errors': cleanup_errors, 'exportErrors': export_errors})
            except OSError as error:
                if failure is None:
                    failure = error
                failure.diagnostic_errors = [f'cleanup receipt unavailable: {error}',
                                             *[f'cleanup: {item}' for item in cleanup_errors],
                                             *[f'export: {item}' for item in export_errors]]
            if cleanup_errors and failure is None:
                raise Error('owned resource cleanup failed: ' + '; '.join(cleanup_errors))
            if cleanup_errors and isinstance(failure, Error):
                # Cleanup must still fail the backend, without losing the original error.
                failure.status = 1
        if failure:
            raise failure
        validate_worker_report(json.loads((directory / 'guest' / manifest['commit'] / 'matrix/report.json').read_text()), manifest)


def qemu_pass(args, manifest, directory):
    command = ['bash', str(ROOT / 'scripts/qemu-test.sh'), 'run', '--suite', 'matrix',
               '--ref', manifest['commit'], '--accel', args.accel, '--timeout', str(args.timeout),
               '--runtime-dir', str(args.qemu_runtime_dir), '--disk-gib', str(args.qemu_disk_gib),
               '--memory-mib', str(args.qemu_memory_mib),
               '--matrix-manifest', str(directory.parent / 'manifest.json'), '--output-dir', str(directory)]
    qemu.run_command(command, args.timeout * (len(manifest['cases']) * 6 + 8),
                     log_path=directory.parent / 'qemu.log',
                     on_line=lambda line: qemu.forward_progress(line, 'qemu'))
    reports = list(directory.glob('*/guest/' + manifest['commit'] + '/matrix/report.json'))
    if len(reports) != 1:
        raise Error('QEMU did not export exactly one matrix report')
    validate_worker_report(json.loads(reports[0].read_text()), manifest)


def main(argv=None):
    os.umask(0o077)
    args = arguments(argv)
    if args.command == 'doctor':
        result = doctor(args)
        print(json.dumps(result, indent=2))
        return 0 if result['status'] == 'ready' else 2
    commit = qemu.git(ROOT, 'rev-parse', '--verify', '--end-of-options', args.ref + '^{commit}').strip()
    catalog = json.loads(qemu.git(ROOT, 'show', commit + ':config/nosh-capabilities.json'))
    manifest = make_manifest(commit, args.seed if args.seed is not None else secrets.randbits(64),
                             args.rounds, [item['id'] for item in catalog['capabilities']])
    if args.command == 'plan':
        print(json.dumps(manifest, indent=2))
        return 0
    directory = qemu.secure_directory(args.output_dir / (time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())
                                                       + '-' + secrets.token_hex(4)))
    write_json(directory / 'manifest.json', manifest)
    report = {'version': 1, 'releaseCertification': False, 'manifest': manifest, 'backends': [], 'status': 'running'}
    print(f'profile-matrix: seed={manifest["seed"]}; report: {directory / "report.json"}', flush=True)
    interrupted = False
    try:
        for backend in (('docker', 'qemu') if args.backend == 'both' else (args.backend,)):
            entry = {'backend': backend, 'status': 'running'}
            report['backends'].append(entry)
            write_json(directory / 'report.json', report)
            selected = argparse.Namespace(**{**vars(args), 'backend': backend})
            started = time.monotonic()
            try:
                readiness = doctor(selected)
                entry['prerequisites'] = readiness
                if readiness['status'] != 'ready':
                    raise Error('missing prerequisites: ' + ', '.join(k for k, v in readiness['checks'].items() if not v), 2)
                (docker_pass if backend == 'docker' else qemu_pass)(args, manifest, directory / backend)
                entry['status'] = 'passed'
            except (Error, MatrixError) as error:
                entry.update(status='blocked' if error.status == 2 else 'failed', error=str(error))
                entry['diagnosticErrors'] = getattr(error, 'diagnostic_errors', [])
                for attribute, field in (('log_path', 'log'), ('exit_code', 'exitCode'), ('stage', 'stage')):
                    value = getattr(error, attribute, None)
                    if value is not None:
                        entry[field] = value
            except (OSError, ValueError, subprocess.SubprocessError) as error:
                entry.update(status='failed', error=str(error))
                entry['diagnosticErrors'] = getattr(error, 'diagnostic_errors', [])
            except KeyboardInterrupt:
                entry.update(status='interrupted', error='interrupted')
                raise
            finally:
                entry['seconds'] = round(time.monotonic() - started, 3)
                try:
                    collect_diagnostics(entry, manifest, directory)
                except (OSError, ValueError, TypeError) as error:
                    entry['diagnosticErrors'] = [f'could not summarize evidence: {error}']
                write_json(directory / 'report.json', report)
    except KeyboardInterrupt:
        interrupted = True
    report['status'], result = outcome([item['status'] for item in report['backends']])
    if interrupted:
        report['status'], result = 'interrupted', 130
    write_json(directory / 'report.json', report)
    summary = render_summary(report, directory)
    (directory / 'summary.txt').write_text(summary)
    print(summary, end='', flush=True)
    return result


if __name__ == '__main__':
    signal.signal(signal.SIGTERM, lambda *_: (_ for _ in ()).throw(KeyboardInterrupt()))
    try:
        sys.exit(main())
    except (Error, MatrixError) as error:
        print(f'profile-matrix: {error}', file=sys.stderr)
        sys.exit(error.status)
