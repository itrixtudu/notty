#!/usr/bin/env python3
"""Operator-only container image builds. No Docker daemon is used by builders."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'lib'))

from nosh.image_build import coordinator
from nosh.image_build.artifacts import validate_archive
from nosh.image_build.contract import BuildError
from nosh.image_build.execution import clean_environment
from nosh.image_build.storage import read_json
from nosh.diagnostics import LaunchDiagnostic, emit, render


def parser():
    result = argparse.ArgumentParser(prog='nosh image', description=__doc__)
    commands = result.add_subparsers(dest='command', required=True,
                                    metavar='{doctor,build,prepare,status,logs,cancel,import}')
    for name, help_text in [('doctor', 'report isolation prerequisites without changing them'),
                            ('build', 'export the saved BUILD container-image output'),
                            ('prepare', 'explicitly provision the pinned QEMU builder'),
                            ('status', 'show a build result'), ('logs', 'show bounded build logs'),
                            ('cancel', 'cancel a running image build'),
                            ('import', 'separately authorize an archive import; never runs it')]:
        command = commands.add_parser(name, help=help_text)
        command.add_argument('--workdir', default=os.getcwd())
        if name in ('status', 'logs', 'cancel', 'import'):
            command.add_argument('build_id')
        if name == 'prepare':
            command.add_argument('backend', choices=['qemu'])
        if name in ('doctor', 'status'):
            command.add_argument('--json', action='store_true')
        if name == 'build':
            command.add_argument('--config-json', help=argparse.SUPPRESS)
        if name == 'import':
            command.add_argument('--tag', help='local destination tag for OCI import')
    worker = commands.add_parser('_worker')
    worker.add_argument('build_id')
    return result


def import_image(build_id, tag=None, confirm=input):
    directory = coordinator.run_directory(build_id)
    manifest = read_json(directory / 'manifest.json')
    if manifest.get('status') != 'succeeded' or manifest.get('cleanup') != 'complete' or len(manifest.get('artifacts', [])) != 1:
        raise BuildError('only successfully validated image artifacts with complete cleanup may be imported')
    expected = manifest['artifacts'][0]
    name = 'image.oci.tar' if manifest['format'] == 'oci' else 'image.docker.tar'
    if expected.get('name') != name:
        raise BuildError('invalid canonical artifact identity')
    artifact = directory / name
    actual = validate_archive(artifact, manifest['format'], expected['size'])
    if actual != expected:
        raise BuildError('artifact differs from its accepted manifest')
    if not shutil.which('docker'):
        raise BuildError('install the Docker CLI on the operator host to import images')
    endpoint = subprocess.run(['docker', 'context', 'inspect', '--format', '{{json .Endpoints.docker.Host}}'],
                              env=clean_environment(), capture_output=True, text=True, timeout=10)
    if endpoint.returncode:
        raise BuildError('cannot resolve the operator Docker context')
    address = json.loads(endpoint.stdout)
    if not isinstance(address, str) or not address.startswith('unix:///') or '\n' in address:
        raise BuildError('image import requires a local Unix-socket Docker context')
    if manifest['format'] == 'oci':
        import re
        tag = tag or (actual['tags'][0] if len(actual['tags']) == 1 else None)
        if not tag or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._:/-]{0,254}', tag):
            raise BuildError('OCI import requires an explicit valid --tag when the archive has no unique tag')
        if not shutil.which('skopeo'):
            raise BuildError('install Skopeo for OCI archive import, or select Docker format in BUILD setup')
    elif tag is not None:
        raise BuildError('Docker archives retain their recorded tags; --tag is only for OCI imports')
    print(f"Import {build_id}\nFormat: {actual['format']}\nBytes: {actual['size']}\n"
          f"SHA-256: {actual['sha256']}\nTags: {tag or ', '.join(actual['tags']) or '(untagged)'}\n"
          f'Destination: {address}\nThis imports the image; it does not run it.')
    if confirm is input and not sys.stdin.isatty():
        raise BuildError('image import requires an interactive operator confirmation')
    if confirm('Type import to authorize this image import: ').strip() != 'import':
        coordinator.audit(directory, 'import-declined', {'sha256': actual['sha256']})
        return 1
    fd = os.open(artifact, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size != expected['size']:
            raise BuildError('artifact identity changed before import')
        digest = hashlib.sha256()
        while True:
            chunk = os.read(fd, 1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
        if digest.hexdigest() != expected['sha256']:
            raise BuildError('artifact content changed before import')
        os.lseek(fd, 0, os.SEEK_SET)
        source = f'/proc/self/fd/{fd}'
        if manifest['format'] == 'docker':
            command = ['docker', '--host', address, 'load', '--input', source]
        else:
            command = ['skopeo', 'copy', '--dest-daemon-host', address,
                       'oci-archive:' + source, 'docker-daemon:' + tag]
        coordinator.audit(directory, 'import-authorized', {'sha256': expected['sha256'], 'tag': tag, 'destination': address})
        result = subprocess.run(command, env=clean_environment(), pass_fds=(fd,), timeout=1800)
        coordinator.audit(directory, 'import-finished', {'sha256': expected['sha256'], 'exitCode': result.returncode})
        return result.returncode
    finally:
        os.close(fd)


def main(argv=None):
    options = parser().parse_args(argv)
    if options.command == '_worker':
        return coordinator.worker(options.build_id)
    if options.command == 'doctor':
        result = coordinator.doctor(options.workdir)
        if options.json:
            print(json.dumps(result, indent=2))
        else:
            for name, value in [('Resource containment', result['resources']), *result['backends'].items()]:
                print(f"{name}: {'available' if value['available'] else 'unavailable'}")
                for reason in value.get('reasons', []):
                    print(f'  {reason}')
            print(f"Minimum isolation: {result['minimumIsolation']}")
        return 0
    if options.command in ('build', 'prepare'):
        return coordinator.build(options.workdir, prepare=options.command == 'prepare',
                                 config_override=json.loads(options.config_json)
                                 if options.command == 'build' and options.config_json else None)
    directory = coordinator.run_directory(options.build_id)
    if options.command == 'status':
        manifest = read_json(directory / 'manifest.json')
        if options.json:
            print(json.dumps(manifest, indent=2))
        else:
            print(f"{manifest['buildId']}: {manifest['status']} ({manifest['backend']})\nArtifacts: {directory}")
            if manifest.get('error'):
                failure = (LaunchDiagnostic.from_dict(manifest['diagnostic']) if manifest.get('diagnostic')
                           else coordinator.failure_diagnostic(ValueError(manifest['error']), directory, manifest))
                print(render(failure, operation='image build'))
        return 0
    if options.command == 'logs':
        fd = os.open(directory / 'build.log', os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, 'rb') as source:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise BuildError('invalid build log')
            shutil.copyfileobj(source, sys.stdout.buffer, 65536)
        return 0
    if options.command == 'cancel':
        manifest = read_json(directory / 'manifest.json')
        if manifest['status'] not in ('preparing', 'running'):
            raise BuildError('image build is already finished')
        try:
            fd = os.open(directory / 'cancel', os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            os.close(fd)
        except FileExistsError:
            pass
        coordinator.audit(directory, 'cancel-requested', {})
        print('Cancellation requested.')
        return 0
    return import_image(options.build_id, options.tag)


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (BuildError, OSError, ValueError, subprocess.SubprocessError) as error:
        emit(error, operation='image build', next_steps=['Run nosh image doctor in this workspace to inspect backend prerequisites.'])
        raise SystemExit(1)
