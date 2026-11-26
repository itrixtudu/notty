#!/usr/bin/env python3
"""Shared scenario scheduler, executed only inside disposable test hosts."""
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import time

from common import Error, outcome, validate_manifest, validate_worker_report, write_json


def run_command(argv, timeout, log, env=None, output=None):
    with open(log, 'ab') as errors:
        stdout = open(output, 'wb') if output else errors
        try:
            process = subprocess.Popen([str(value) for value in argv], env=env,
                                       stdout=stdout, stderr=errors, start_new_session=True)
            try:
                return process.wait(timeout=timeout)
            except BaseException:
                try:
                    os.killpg(process.pid, signal.SIGTERM)
                    process.wait(timeout=5)
                except (ProcessLookupError, subprocess.TimeoutExpired):
                    pass
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                process.wait()
                raise
        finally:
            if output:
                stdout.close()


def build_complete(value):
    return (value.get('status') == 0 and value.get('mode') == 'build-net-learn'
            and value.get('manifest', {}).get('complete') is True
            and bool(value.get('passes'))
            and all(p.get('status') == 0 and p.get('evidenceComplete') is True
                    and p.get('buildSucceeded') is True for p in value['passes']))


def main():
    os.umask(0o077)
    repo, results = map(Path, sys.argv[1:3])
    harness = Path(__file__).resolve().parents[1]
    manifest = validate_manifest(json.loads((harness / 'matrix-manifest.json').read_text()))
    actual = subprocess.check_output(['git', '-C', repo, 'rev-parse', 'HEAD'], text=True).strip()
    if actual != manifest['commit']:
        raise Error('worker source differs from manifest')
    if (os.getuid() == 0 or Path.home() != Path('/home/noshqemu')
            or not Path('/etc/nosh-profile-matrix/disposable').is_file()):
        raise Error('matrix worker requires its disposable noshqemu test host', 2)
    timeout = int(os.environ.get('NOSH_MATRIX_TIMEOUT', '7200'))
    output = results / actual / 'matrix'
    output.mkdir(mode=0o700, parents=True, exist_ok=True)
    report = {'version': 1, 'manifest': manifest, 'checks': [], 'status': 'running'}
    built = []

    def stage(name, command, env=None, capture=None, validate=None):
        entry = {'name': name, 'status': 'running', 'command': [str(arg) for arg in command],
                 'log': name + '.log'}
        report['checks'].append(entry)
        write_json(output / 'report.json', report)
        started = time.monotonic()
        print(f'profile-matrix: check {name}: running', flush=True)
        try:
            status = run_command(command, timeout, output / (name + '.log'), env, capture)
            entry['exitCode'] = status
            if status:
                raise Error(f'exit {status}; see {name}.log', 2 if status == 2 else 1)
            value = validate() if validate else None
            entry['status'] = 'passed'
            return value if validate else True
        except (Error, OSError, ValueError, subprocess.SubprocessError) as error:
            entry.update(status='blocked' if isinstance(error, Error) and error.status == 2 else 'failed',
                         error=str(error))
            return None
        except KeyboardInterrupt:
            entry.update(status='interrupted', error='interrupted')
            raise
        finally:
            entry['seconds'] = round(time.monotonic() - started, 3)
            write_json(output / 'report.json', report)
            print(f'profile-matrix: check {name}: {entry["status"]} ({entry["seconds"]}s)', flush=True)

    for case in manifest['cases']:
        case_id = case['id']
        tag = 'nosh-matrix:' + case_id
        env = {**os.environ, 'IMAGE_NAME': tag, 'NOSH_HOME': str(repo)}
        command = ['bash', repo / 'scripts/build-nosh.sh', '--capabilities', ','.join(case['capabilities']), '--target', 'local']
        capture = output / (case_id + '-build.json') if case['build'] == 'net-learn' else None
        command += (['net', 'learn', '--http-capture', 'none', '--no-review', '--private-json']
                    if capture else ['--pull', '--no-cache'])

        def verify_build():
            if capture:
                profile = json.loads(capture.read_text())
                if not build_complete(profile):
                    raise Error('build profile lacks complete successful evidence')
                bundle = Path(profile['bundleDir'])
                if not bundle.is_dir() or bundle.is_symlink() or Path.home() not in bundle.resolve().parents:
                    raise Error('build profile returned an unexpected evidence directory')
                shutil.copytree(bundle, output / (case_id + '-build-evidence'))
            inspected = json.loads(subprocess.check_output(['docker', 'image', 'inspect', tag], text=True))[0]
            image = inspected['Id']
            if not re.fullmatch(r'sha256:[a-f0-9]{64}', image):
                raise Error('build did not produce an immutable local image')
            if inspected['Config']['Labels'].get('io.notty.capabilities') != ','.join(case['capabilities']):
                raise Error('composed capability label differs from requested build')
            write_json(output / (case_id + '-image.json'), inspected)
            return image

        image = stage(case_id + '-build', command, env, capture, verify_build)
        if image is None:
            # A failed collector/builder teardown is not safe to share with later cases.
            report['status'], code = outcome([c['status'] for c in report['checks']])
            write_json(output / 'report.json', report)
            return code
        none_ok = False
        for mode in manifest['toolModes']:
            case_env = {**os.environ, 'NOSH_MATRIX_CASE_ID': case_id, 'NOSH_MATRIX_IMAGE': image,
                        'NOSH_MATRIX_TOOL_MODE': mode, 'NOSH_MATRIX_CAPABILITIES': ','.join(case['capabilities'])}
            passed = stage(case_id + '-' + mode,
                           ['bash', harness / 'guest.sh', 'matrix-case', repo, results], case_env)
            if mode == 'unapplied':
                none_ok = passed is True
            # A failed cleanup means later cases cannot safely share this test host.
            receipt = output / case_id / mode / 'cleanup.json'
            if not receipt.is_file() or json.loads(receipt.read_text()).get('complete') is not True:
                report['checks'].append({'name': case_id + '-cleanup', 'status': 'failed',
                                         'error': 'scenario cleanup not verified; environment stopped'})
                report['status'], code = outcome([c['status'] for c in report['checks']])
                write_json(output / 'report.json', report)
                return code
        built.append((case, image, none_ok))

    # External policy is exercised after the complete runtime matrix.
    for case, image, ready in built:
        if not ready:
            report['checks'].append({'name': case['id'] + '-gateway', 'status': 'blocked',
                                     'error': 'runtime review evidence unavailable'})
            continue
        stage(case['id'] + '-gateway', ['bash', harness / 'guest.sh', 'matrix-gateway', repo, results],
              {**os.environ, 'NOSH_MATRIX_CASE_ID': case['id'], 'NOSH_MATRIX_IMAGE': image,
               'NOSH_MATRIX_TOOL_MODE': 'unapplied'})
        gateway_directories = list((output / case['id'] / 'unapplied').glob('gateway*'))
        if not gateway_directories or any(
                not (directory / 'cleanup.json').is_file()
                or json.loads((directory / 'cleanup.json').read_text()).get('complete') is not True
                for directory in gateway_directories if directory.is_dir()):
            report['checks'].append({'name': case['id'] + '-gateway-cleanup', 'status': 'failed',
                                     'error': 'gateway cleanup not verified; environment stopped'})
            break
    report['status'], code = outcome([entry['status'] for entry in report['checks']])
    if code == 0:
        validate_worker_report(report, manifest)
    write_json(output / 'report.json', report)
    return code


if __name__ == '__main__':
    signal.signal(signal.SIGTERM, lambda *_: (_ for _ in ()).throw(KeyboardInterrupt()))
    try:
        sys.exit(main())
    except Error as error:
        print(str(error), file=sys.stderr)
        sys.exit(error.status)
    except KeyboardInterrupt:
        sys.exit(130)
