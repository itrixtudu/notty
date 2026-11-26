"""Resolve the home supplied by a local image, independently of the host HOME."""

import json
from pathlib import PurePosixPath
import subprocess


def image_home(reference, *, run=None):
    run = run or subprocess.run
    result = run(['docker', 'image', 'inspect', '--format', '{{json .Config}}', '--', reference],
                 capture_output=True, text=True, check=False, timeout=10)
    if result.returncode:
        raise ValueError(f'Cannot inspect local image {reference}; provide it before planning host resource mounts')
    try:
        config = json.loads(result.stdout)
        environment = dict(value.split('=', 1) for value in config.get('Env', []) if '=' in value)
        home = environment.get('HOME', '')
    except (AttributeError, TypeError, ValueError) as error:
        raise ValueError('Image returned invalid home metadata') from error
    path = PurePosixPath(home)
    if (not home or not path.is_absolute() or str(path) != home or '..' in path.parts
            or home == '/' or any(character in home for character in ':,\n\r\t\0')):
        raise ValueError('Selected image must define an absolute, mount-safe HOME for its container account')
    return home
