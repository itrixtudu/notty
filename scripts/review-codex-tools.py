#!/usr/bin/env python3
"""Open a saved Codex tool audit in the localhost setup workspace."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import stat
import subprocess
import sys

INPUT_FILES = ('allow.json', 'not-yet.json', 'rules-review.json',
               'planning.config.toml', 'implementation.config.toml')
MAX_INPUT_BYTES = 25 * 1024 * 1024


def private_path(path, directory=False):
    if path.is_symlink() or path.resolve() != path.absolute():
        raise ValueError('Review paths must not traverse symlinks')
    info = path.stat()
    valid_type = stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode)
    if not valid_type or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise ValueError('Review inputs and directories must be private and owned by the current user')
    if not directory and info.st_nlink != 1:
        raise ValueError('Review inputs must not be hard linked')
    if any(character in str(path) for character in (',', '\n', '\r')):
        raise ValueError('Unsupported character in Docker mount path')
    return path


def snapshot_digest(directory):
    hashes, size = [], 0
    for name in INPUT_FILES:
        file = private_path(directory / name)
        size += file.stat().st_size
        if size > MAX_INPUT_BYTES:
            raise ValueError('Audit inputs exceed the 25 MiB review limit')
        with file.open('rb') as stream:
            data = stream.read(MAX_INPUT_BYTES + 1)
        if len(data) > MAX_INPUT_BYTES:
            raise ValueError('Audit input exceeds the review limit')
        hashes.append(name + '\0' + hashlib.sha256(data).hexdigest() + '\n')
    return 'sha256:' + hashlib.sha256(''.join(hashes).encode()).hexdigest()


def launch(directory, open_browser=True, workspace=None):
    directory = private_path(directory.expanduser().absolute(), directory=True)
    digest = snapshot_digest(directory)
    inputs = {name: json.loads((directory / name).read_text()) for name in ('allow.json', 'not-yet.json')}
    evidence = inputs['allow.json'].get('request_evidence')
    if evidence is not None or inputs['allow.json'].get('schema_version') == 2:
        spec = importlib.util.spec_from_file_location('tool_policy', Path(__file__).with_name('nosh-tool-policy.py'))
        policy = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(policy)
        try:
            evidence = policy.validate_request_evidence(directory, inputs, os.getuid())
        except policy.sqlite3.Error:
            raise ValueError('Invalid request evidence database') from None
    repo = Path(__file__).resolve().parents[1]
    sys.path.insert(0, str(repo / 'lib'))
    from nosh.setup.web_reviews import ensure_connection, register, open_review
    connection = ensure_connection(Path(workspace or Path.cwd()), repo)
    item = register('tools', directory)
    open_review(item, connection, open_browser)
    print('Saving a proposal does not change active permissions.')
    return 0


def main(argv=None):
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('report_dir', type=Path)
    parser.add_argument('--no-browser', action='store_true')
    parser.add_argument('--workdir', type=Path, default=Path.cwd())
    args = parser.parse_args(argv)
    try:
        return launch(args.report_dir, not args.no_browser, args.workdir)
    except (OSError, ValueError, subprocess.TimeoutExpired) as error:
        message = str(error) if isinstance(error, ValueError) and not isinstance(error, json.JSONDecodeError) else type(error).__name__
        print('Tool review: ' + message, file=sys.stderr)
        return 1
    except (EOFError, KeyboardInterrupt):
        return 130


if __name__ == '__main__':
    sys.exit(main())
