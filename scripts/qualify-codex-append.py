#!/usr/bin/env python3
"""Bounded native append-inode probe. Retains only its disposable fixtures.

This does not qualify a production backend, BPF policy, dynamic log creation,
Codex compatibility, or a sharing transport. It never clears inode flags.
"""
import argparse
import errno
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import tempfile


OPERATIONS = ('overwrite', 'open-truncate', 'pwrite', 'noappend', 'truncate',
              'ftruncate', 'mmap', 'punch', 'zero', 'collapse', 'rename', 'replace',
              'unlink', 'clear-append', 'clear-flags')
DENIED = {errno.EPERM, errno.EACCES, errno.EROFS}
BODY = b'preserved-native-append-prefix\n' * 512
MARKER = b'append-fixture\n'


def classify(control, protected, unchanged, flags_preserved):
    if protected.get('phase') in ('unsafe-worker-identity', 'drop-privileges'):
        return 'unverified'
    if protected['result'] >= 0 or not unchanged or not flags_preserved:
        return 'failed'
    if control['result'] < 0:
        return 'unverified'
    return 'passed' if protected['errno'] in DENIED else 'unverified'


def backing_mount(path):
    candidates = []
    for line in Path('/proc/self/mountinfo').read_text().splitlines():
        before, after = line.split(' - ', 1)
        fields = before.split()
        target = Path(re.sub(r'\\([0-7]{3})', lambda match: chr(int(match[1], 8)), fields[4]))
        if path.is_relative_to(target):
            candidates.append({'mountId': fields[0], 'mountpoint': str(target),
                               'filesystemType': after.split()[0]})
    return max(candidates, key=lambda value: len(value['mountpoint'])) if candidates else None


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--directory', type=Path, required=True,
                        help='existing backing directory; creates a retained disposable child only')
    parser.add_argument('--workload-uid', type=int, default=os.getuid() if os.getuid() else 65534)
    parser.add_argument('--workload-gid', type=int, default=os.getgid() if os.getuid() else 65534)
    args = parser.parse_args(argv)
    backing = args.directory.resolve(strict=True)
    if not backing.is_dir():
        parser.error('--directory must be an existing directory')
    if args.workload_uid <= 0 or args.workload_gid < 0:
        parser.error('the workload must use a non-root uid and nonnegative gid')
    if os.getuid() != 0 and (args.workload_uid != os.getuid() or args.workload_gid != os.getgid()):
        parser.error('an unprivileged controller can only use its own uid/gid')
    root = Path(tempfile.mkdtemp(prefix='nosh-append-probe-', dir=backing))
    if os.getuid() == 0:
        os.chown(root, args.workload_uid, args.workload_gid)
    report = {'version': 1, 'scope': 'native-static-inodes-only', 'status': 'unverified',
              'backendQualified': False, 'fixtureDirectory': str(root),
              'kernel': platform.release(), 'machine': platform.machine(),
              'filesystemDevice': str(root.stat().st_dev), 'controllerUid': os.getuid(),
              'backingMount': backing_mount(root),
              'workloadUid': args.workload_uid, 'workloadGid': args.workload_gid,
              'cases': [], 'notQualified': ['dynamic trusted creation and races',
                  'pre-existing descriptors and mappings', 'hardlink alias publication',
                  'BPF authorization and controller loss', 'Codex versions and lifecycle',
                  'Docker, Guard and QEMU/virtiofs transport semantics'],
              'cleanup': 'Fixtures are retained; stop all writers before explicit operator maintenance. Flags are never cleared automatically.'}

    def finish(status, reason):
        report.update(status=status, reason=reason)
        (root / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
        print(json.dumps(report, indent=2))
        return 0 if status == 'native-static-probes-passed' else 1

    compiler = shutil.which('cc')
    if not compiler:
        return finish('unverified', 'Missing dependency: provide a C compiler (cc); no compiler was installed.')
    executable = root / 'probe'
    try:
        built = subprocess.run([compiler, '-O2', '-Wall', '-Wextra', '-Werror',
                                str(Path(__file__).with_suffix('.c')), '-o', str(executable)],
                               capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.SubprocessError) as error:
        return finish('unverified', 'Native compiler could not complete: ' + str(error))
    (root / 'compile.log').write_text(built.stdout + built.stderr)
    if built.returncode:
        return finish('unverified', 'Native probe compilation failed; inspect compile.log.')
    executable.chmod(0o755)

    def demote():
        if os.getuid() == 0:
            os.setgroups([])
            os.setgid(args.workload_gid)
            os.setuid(args.workload_uid)

    def invoke(mode, operation, path):
        try:
            result = subprocess.run([str(executable), mode, operation, str(path)],
                                    capture_output=True, text=True, timeout=20,
                                    preexec_fn=demote if mode == 'worker' else None)
        except (OSError, subprocess.SubprocessError) as error:
            return {'result': -1, 'errno': 0, 'phase': 'worker-process-error', 'error': str(error)}
        if result.returncode:
            return {'result': -1, 'errno': 0, 'phase': 'worker-process-error',
                    'exitCode': result.returncode, 'stderr': result.stderr}
        try:
            return json.loads(result.stdout)
        except ValueError:
            return {'result': -1, 'errno': 0, 'phase': 'invalid-worker-output'}

    def fixture(name):
        path = root / name
        path.write_bytes(BODY)
        path.chmod(0o600)
        if os.getuid() == 0:
            os.chown(path, args.workload_uid, args.workload_gid)
        return path

    positive = fixture('append-protected')
    preparation = invoke('controller', 'prepare', positive)
    report['preparation'] = preparation
    if preparation['result'] <= 0:
        return finish('unsupported', 'Backing filesystem or controller privileges cannot establish and verify FS_APPEND_FL.')
    appended = invoke('worker', 'append', positive)
    report['cases'].append({'operation': 'append', 'observed': appended,
                            'status': 'passed' if appended['result'] == len(MARKER)
                            and positive.read_bytes() == BODY + MARKER else 'failed'})
    for operation in OPERATIONS:
        control_path, protected_path = fixture(operation + '-control'), fixture(operation + '-protected')
        prepared = invoke('controller', 'prepare', protected_path)
        if prepared['result'] <= 0:
            report['cases'].append({'operation': operation, 'status': 'unverified', 'preparation': prepared})
            continue
        control = invoke('worker', operation, control_path)
        attack = invoke('worker', operation, protected_path)
        unchanged = protected_path.is_file() and protected_path.read_bytes() == BODY
        flags = invoke('controller', 'inspect', protected_path)
        status = classify(control, attack, unchanged, flags['result'] > 0)
        report['cases'].append({'operation': operation, 'status': status, 'control': control,
            'protected': attack, 'prefixUnchanged': unchanged, 'flagsPreserved': flags['result'] > 0,
            'baselineSha256': hashlib.sha256(BODY).hexdigest()})
    statuses = {case['status'] for case in report['cases']}
    status = 'failed' if 'failed' in statuses else 'unverified' if 'unverified' in statuses else 'native-static-probes-passed'
    return finish(status, 'This bounded result does not qualify a production append-only backend; see notQualified.')


if __name__ == '__main__':
    raise SystemExit(main())
