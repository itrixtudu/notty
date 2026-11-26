#!/usr/bin/env python3
"""Observe a BUILD command in dedicated BuildKit, exporting only declared outputs.

No development homes, policy authority, or host credentials are mounted. Local
images must have a registry manifest digest: the dedicated collector builder
cannot consume the ordinary Docker daemon's image configuration IDs as FROM.
"""
from __future__ import annotations

import argparse
import csv
import ctypes
import errno
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import subprocess
import sys
import tempfile

DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")
MANIFEST = re.compile(r"[a-z0-9][a-z0-9._:/-]*@sha256:[0-9a-f]{64}\Z")
EXCLUDED_NAMES = frozenset((".nosh", ".codex", ".claude", ".gemini", ".agy", ".antigravity", ".ollama", ".aws", ".ssh", ".gnupg", ".kube", ".docker", ".npmrc", ".pypirc", ".netrc", ".git-credentials"))


def digest_file(path):
    value = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            value.update(chunk)
    return "sha256:" + value.hexdigest()


def artifact_paths(workspace, values):
    if not isinstance(values, list) or not values:
        raise ValueError("BUILD command observation requires explicit artifactPaths")
    result = []
    for value in values:
        if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_./-]+", value):
            raise ValueError("artifact paths must use literal relative path names (no globs)")
        path = PurePosixPath(value)
        if (path.is_absolute() or str(path) != value or any(part in (".", "..") for part in path.parts)
                or not path.parts or path.parts[0] in EXCLUDED_NAMES or path.parts[0] == '.git'):
            raise ValueError(f"unsafe artifact path: {value}")
        if any(path == other or path in other.parents or other in path.parents for other in result):
            raise ValueError("artifact paths overlap")
        candidate = workspace / value
        for parent in (candidate, *candidate.parents):
            if parent == workspace:
                break
            if parent.is_symlink():
                raise ValueError(f"artifact destination contains a symlink: {value}")
            if parent != candidate and parent.exists() and not parent.is_dir():
                raise ValueError(f"artifact destination parent is not a directory: {value}")
        if candidate.exists():
            raise ValueError(f"artifact destination already exists: {value}; choose a new output or move the old artifact")
        result.append(path)
    return result


def image_identity(image, run):
    reference = image.get("reference") if isinstance(image, dict) else None
    if not isinstance(reference, str) or not reference or reference.startswith('-') or any(c.isspace() for c in reference):
        raise ValueError("select and build an image before observing a BUILD command")
    def inspect(value):
        process = run(["docker", "image", "inspect", "--", value], capture_output=True,
                      text=True, timeout=10, check=False)
        if process.returncode:
            raise ValueError("BUILD image must already exist locally; create/build or pull it first")
        rows = json.loads(process.stdout)
        if not isinstance(rows, list) or len(rows) != 1 or not isinstance(rows[0], dict):
            raise ValueError("invalid Docker image inspection")
        return rows[0]
    record = inspect(reference)
    if not DIGEST.fullmatch(str(record.get("Id", ""))):
        raise ValueError("Docker did not return an exact BUILD image identity")
    candidates = [value for value in record.get("RepoDigests", []) if isinstance(value, str) and MANIFEST.fullmatch(value)]
    if not candidates:
        raise ValueError("BUILD command observation requires an image with a registry manifest digest; push the built image and pull its repository@sha256 digest first (local image IDs are unavailable to the dedicated BuildKit collector)")
    pinned = reference if reference in candidates else sorted(candidates)[0]
    if inspect(pinned).get("Id") != record["Id"]:
        raise ValueError("BUILD image manifest does not resolve to the selected local image")
    platform = '/'.join(filter(None, (record.get("Os"), record.get("Architecture"), record.get("Variant"))))
    if not re.fullmatch(r"linux/[a-z0-9_]+(?:/[a-z0-9_]+)?", platform):
        raise ValueError("BUILD image must identify one supported Linux platform")
    for entry in record.get("Config", {}).get("Env", []):
        key, _, value = entry.partition('=')
        if value and (key.endswith(('_API_KEY', '_ACCESS_TOKEN', '_SECRET_ACCESS_KEY')) or key in ('ANTHROPIC_AUTH_TOKEN', 'OPENAI_API_KEY')):
            raise ValueError("BUILD image contains credential environment values; use a credential-free image")
    return {"reference": pinned, "imageId": record["Id"], "platform": platform}


def dockerfile(identity, command, paths, working_directory="", http_capture="none"):
    if not isinstance(command, list) or not command or not command[0] or any(not isinstance(v, str) or '\0' in v for v in command):
        raise ValueError("BUILD observation requires a nonempty argv command")
    directory = PurePosixPath(working_directory or '/workspace')
    if (not directory.is_absolute() or '..' in directory.parts
            or not (directory == PurePosixPath('/workspace') or PurePosixPath('/workspace') in directory.parents)):
        raise ValueError("observed BUILD workingDirectory must be /workspace or a descendant")
    if http_capture not in ('none', 'mitmproxy', 'burp'):
        raise ValueError('httpCapture must be none, mitmproxy, or burp')
    lines = (['# nosh-http-capture-ca-secret=v1'] if http_capture == 'mitmproxy' else [])
    lines += [f'FROM {identity["reference"]} AS nosh-build',
             'USER root', 'WORKDIR /workspace', 'COPY . /workspace/',
             'ENV HOME=/tmp/nosh-build-home',
             'WORKDIR ' + json.dumps(str(directory))]
    if http_capture == 'mitmproxy':
        # Both files live in ephemeral BuildKit mounts. Preserve argv exactly;
        # the shell interprets only this fixed trust setup, never command text.
        setup = (
            'test -r /etc/ssl/certs/ca-certificates.crt || '
            '{ echo "HTTP(S) capture requires /etc/ssl/certs/ca-certificates.crt in the BUILD image; provide an image with CA certificates" >&2; exit 1; }; '
            'cat /etc/ssl/certs/ca-certificates.crt /run/secrets/nosh-http-ca '
            '> /run/nosh-http-trust/ca-certificates.crt; '
            'export SSL_CERT_FILE=/run/nosh-http-trust/ca-certificates.crt; '
            'export REQUESTS_CA_BUNDLE="$SSL_CERT_FILE" CURL_CA_BUNDLE="$SSL_CERT_FILE" '
            'GIT_SSL_CAINFO="$SSL_CERT_FILE" npm_config_cafile="$SSL_CERT_FILE"; '
            'export NODE_EXTRA_CA_CERTS=/run/secrets/nosh-http-ca NODE_USE_ENV_PROXY=1; '
            'printf \'Acquire::https::CaInfo "/run/nosh-http-trust/ca-certificates.crt";\\n\' '
            '> /run/nosh-http-trust/apt.conf; '
            'export APT_CONFIG=/run/nosh-http-trust/apt.conf; '
            'exec "$@"'
        )
        lines.append('RUN --mount=type=secret,id=nosh-http-ca,required=true '
                     '--mount=type=tmpfs,target=/run/nosh-http-trust '
                     + json.dumps(['/bin/sh', '-ec', setup, 'nosh-http-capture', *command]))
    else:
        lines.append('RUN ' + json.dumps(command))
    lines.append('FROM scratch AS nosh-artifacts')
    for path in paths:
        lines.append('COPY --from=nosh-build ' + json.dumps(['/workspace/' + str(path), '/' + str(path)]))
    return '\n'.join(lines) + '\n'


def private_run_directory(workspace):
    root = Path(os.environ.get('XDG_STATE_HOME') or Path.home() / '.local/state')
    if not root.is_absolute():
        raise ValueError('XDG_STATE_HOME must be absolute')
    if root.resolve().is_relative_to(workspace):
        raise ValueError('BUILD observation state must be outside the source workspace')
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    for directory in (root, root / 'nosh', root / 'nosh/setup', root / 'nosh/setup/build-observe'):
        directory.mkdir(mode=0o700, exist_ok=True)
        info = directory.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o022:
            raise ValueError('BUILD observation state must be a private, user-owned directory')
    return Path(tempfile.mkdtemp(prefix='run-', dir=root / 'nosh/setup/build-observe'))


def snapshot(workspace, destination, paths):
    # Keep ordinary source symlinks as symlinks, never follow them into host
    # credential directories. Docker COPY cannot dereference outside its context.
    def ignore(directory, names):
        relative = Path(directory).relative_to(workspace)
        ignored = set()
        for name in names:
            path = PurePosixPath(relative.as_posix()) / name
            if name in EXCLUDED_NAMES or name.startswith('.env') or path in paths:
                ignored.add(name)
            # Repository configuration/hooks can carry credential URLs or code;
            # objects, refs and HEAD remain available for normal version lookup.
            if '.git' in path.parts and name in ('config', 'hooks', 'logs'):
                ignored.add(name)
        return ignored
    shutil.copytree(workspace, destination, symlinks=True, ignore=ignore)
    ignore_file = destination / '.dockerignore'
    if ignore_file.is_symlink():
        raise ValueError('workspace .dockerignore must not be a symlink')
    content = ignore_file.read_text() if ignore_file.exists() else ''
    excluded = sorted(EXCLUDED_NAMES) + ['.env*', '.git/config', '.git/hooks', '.git/logs']
    mandatory = [f'**/{value}' for value in excluded] + [str(path) for path in paths]
    ignore_file.write_text(content + '\n# Nosh BUILD credential/output exclusions\n' + '\n'.join(mandatory) + '\n')


def manifest(export, paths):
    files = []
    allowed = [PurePosixPath(str(p)) for p in paths]
    for path in export.rglob('*'):
        relative = PurePosixPath(path.relative_to(export).as_posix())
        if not any(relative == p or p in relative.parents or relative in p.parents for p in allowed):
            raise ValueError(f'undeclared artifact export: {relative}')
        info = path.lstat()
        if stat.S_ISLNK(info.st_mode) or not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode)):
            raise ValueError(f'artifact export contains a symlink or special file: {relative}')
        if stat.S_ISREG(info.st_mode):
            if info.st_nlink != 1:
                raise ValueError(f'artifact export contains a hard-linked file: {relative}')
            files.append({'path': str(relative), 'digest': digest_file(path)})
    for path in paths:
        if not (export / str(path)).exists():
            raise ValueError(f'declared artifact was not exported: {path}')
    if not files:
        raise ValueError('BUILD command produced no regular artifact files')
    return sorted(files, key=lambda entry: entry['path'])


def rename_noreplace(source, destination):
    """Publish atomically without replacing a file created after preflight.

    Linux renameat2 is required. An existence check followed by ordinary rename
    is not an equivalent fallback and must never be used here.
    """
    if not sys.platform.startswith('linux'):
        raise OSError(errno.ENOSYS, 'artifact publication requires Linux renameat2(RENAME_NOREPLACE)')
    library = ctypes.CDLL(None, use_errno=True)
    try:
        rename = library.renameat2
    except AttributeError as error:
        raise OSError(errno.ENOSYS, 'artifact publication requires renameat2(RENAME_NOREPLACE)') from error
    rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    rename.restype = ctypes.c_int
    # -100 is AT_FDCWD; 1 is RENAME_NOREPLACE on Linux.
    if rename(-100, os.fsencode(source), -100, os.fsencode(destination), 1):
        number = ctypes.get_errno()
        if number in (errno.ENOSYS, errno.EINVAL, errno.EOPNOTSUPP):
            raise OSError(number, 'filesystem does not support atomic no-replace artifact publication', str(destination))
        raise OSError(number, os.strerror(number), str(destination))


def payload_signature(path):
    """Identify our exact published tree, including in-place content edits."""
    paths = [path]
    if path.is_dir() and not path.is_symlink():
        paths.extend(sorted(path.rglob('*')))
    result = []
    for entry in paths:
        info = entry.lstat()
        content = None
        if stat.S_ISREG(info.st_mode):
            content = digest_file(entry)
        elif stat.S_ISLNK(info.st_mode):
            content = os.readlink(entry)
        result.append((str(entry.relative_to(path)), info.st_dev, info.st_ino, info.st_mode, content))
    return result


def publish(export, workspace, paths):
    # Preflight the whole publication before changing any destination. The
    # source is never mounted writable into the build or touched on build failure.
    artifact_paths(workspace, [str(p) for p in paths])
    completed, created = [], []
    try:
        for path in paths:
            destination = workspace / str(path)
            missing = []
            parent = destination.parent
            while parent != workspace and not parent.exists():
                missing.append(parent)
                parent = parent.parent
            for parent in reversed(missing):
                parent.mkdir()
                created.append(parent)
            source = export / str(path)
            # Stage beside the destination, making the final publication a
            # same-filesystem rename even when XDG state is on another device.
            staging = Path(tempfile.mkdtemp(prefix='.nosh-artifact-', dir=destination.parent))
            try:
                payload = staging / 'payload'
                if source.is_dir():
                    shutil.copytree(source, payload)
                else:
                    shutil.copy2(source, payload)
                artifact_paths(workspace, [str(path)])
                signature = payload_signature(payload)
                rename_noreplace(payload, destination)
                completed.append((destination, signature))
            finally:
                shutil.rmtree(staging)
    except Exception:
        for destination, signature in reversed(completed):
            # Move first, then inspect the captured object. Inspect-then-unlink
            # could delete a user's replacement arriving between those calls.
            recovery = Path(tempfile.mkdtemp(prefix='.nosh-artifact-rollback-', dir=workspace))
            captured = recovery / 'payload'
            try:
                try:
                    rename_noreplace(destination, captured)
                except FileNotFoundError:
                    continue
                except OSError:
                    print(f'Partial publication: artifact retained at {destination}; rollback could not capture it', file=sys.stderr)
                    continue
                try:
                    unchanged = payload_signature(captured) == signature
                except OSError:
                    unchanged = False
                if not unchanged:
                    try:
                        rename_noreplace(captured, destination)
                        print(f'Partial publication: concurrent artifact changes preserved at {destination}', file=sys.stderr)
                    except OSError:
                        print(f'Partial publication: concurrent artifact changes preserved for recovery at {captured}', file=sys.stderr)
                    continue
                if captured.is_dir():
                    shutil.rmtree(captured)
                else:
                    captured.unlink()
            finally:
                if not captured.exists() and not captured.is_symlink():
                    recovery.rmdir()
        for parent in reversed(created):
            try:
                parent.rmdir()
            except OSError:
                # A concurrently added user file must keep its parent intact.
                pass
        raise


def output_spec(destination):
    buffer = io.StringIO()
    csv.writer(buffer, lineterminator='').writerow(['type=local', 'dest=' + str(destination)])
    return buffer.getvalue()


def observe(repo, workspace, workload, *, run=subprocess.run):
    workspace, repo = Path(workspace).resolve(strict=True), Path(repo).resolve(strict=True)
    if workload.get('agentState'):
        raise ValueError('BUILD observation never accepts agent state')
    if workload.get('mode') not in ('observe', None):
        raise ValueError('this adapter supports BUILD observation only')
    paths = artifact_paths(workspace, workload.get('artifactPaths'))
    http_capture = workload.get('httpCapture', 'none')
    if http_capture not in ('none', 'mitmproxy', 'burp'):
        raise ValueError('httpCapture must be none, mitmproxy, or burp')
    identity = image_identity(workload.get('image'), run)
    recipe = dockerfile(identity, workload.get('command'), paths,
                        workload.get('workingDirectory', ''), http_capture)
    directory = private_run_directory(workspace)
    receipt = {'schemaVersion': 1, 'kind': 'NoshSetupBuildCommandObservation',
               'workspace': str(workspace), 'image': identity,
               'command': workload['command'], 'artifactPaths': [str(p) for p in paths],
               'policyInputs': workload.get('policyInputs', []),
               'policyInputStatus': 'review-material-only', 'enforced': False,
               'httpCapture': http_capture,
               'dockerfileDigest': 'sha256:' + hashlib.sha256(recipe.encode()).hexdigest(),
               'status': 'failed'}
    try:
        snapshot(workspace, directory / 'context', paths)
        (directory / 'Dockerfile').write_text(recipe)
        export = directory / 'export'
        argv = ['bash', str(repo / 'scripts/nosh.sh'), 'build', 'net', 'learn',
                '--file', str(directory / 'Dockerfile'), '--target', 'nosh-artifacts',
                '--platform', identity['platform'], '--http-capture', http_capture, '--no-load',
                '--output', output_spec(export), '--private-json', str(directory / 'context')]
        with (directory / 'collector.json').open('w') as output:
            result = run(argv, cwd=workspace, stdout=output, check=False)
        receipt['collectorExitCode'] = result.returncode
        report = directory / 'collector.json'
        evidence = None
        try:
            if report.stat().st_size > 16 * 1024 * 1024:
                raise ValueError('collector result exceeds the receipt limit')
            evidence = json.loads(report.read_text())
        except (OSError, ValueError):
            if not result.returncode:
                raise
        captures = evidence.get('captures', []) if isinstance(evidence, dict) else []
        if isinstance(captures, list) and captures:
            receipt['captures'] = captures
        if result.returncode:
            if receipt.get('captures'):
                print(json.dumps({'buildObservationReceipt': str(directory / 'receipt.json'),
                                  'captures': captures, 'enforced': False}, sort_keys=True))
            return result.returncode if result.returncode > 0 else 128 - result.returncode
        if not isinstance(evidence, dict) or not isinstance(evidence.get('bundleDir'), str):
            raise ValueError('collector returned no attributable build evidence')
        receipt['evidenceDirectory'] = evidence['bundleDir']
        receipt['artifacts'] = manifest(export, paths)
        publish(export, workspace, paths)
        receipt['status'] = 'observed'
        print(json.dumps({'buildObservationReceipt': str(directory / 'receipt.json'),
                          'artifacts': receipt['artifacts'], 'enforced': False,
                          **({'captures': captures} if receipt.get('captures') else {})}, sort_keys=True))
        return 0
    finally:
        (directory / 'receipt.json').write_text(json.dumps(receipt, indent=2) + '\n')
        os.chmod(directory / 'receipt.json', 0o600)
        shutil.rmtree(directory / 'context', ignore_errors=True)
        shutil.rmtree(directory / 'export', ignore_errors=True)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repo', required=True, type=Path)
    parser.add_argument('--workdir', required=True, type=Path)
    parser.add_argument('--workload-json', required=True)
    args = parser.parse_args(argv)
    workload = json.loads(args.workload_json)
    if not isinstance(workload, dict):
        raise ValueError('BUILD workload must be an object')
    return observe(args.repo, args.workdir, workload)


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        print(f'nosh setup BUILD observe: {error}', file=sys.stderr)
        raise SystemExit(2)
