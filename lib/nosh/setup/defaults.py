"""Personal DEV commands, kept outside portable project configuration."""

import copy
import json
import os
import re
from pathlib import Path
import tempfile

from nosh.setup.aliases import format_definitions
from nosh.terminal import session_command as terminal_session_command


def path():
    root = Path(os.environ.get('XDG_CONFIG_HOME') or Path.home() / '.config')
    if not root.is_absolute():
        raise ValueError('XDG_CONFIG_HOME must be absolute')
    return root / 'nosh/defaults.json'


def validate(value):
    if not isinstance(value, dict) or not {'devCommand'} <= set(value) <= {'devCommand', 'devImage'}:
        raise ValueError('expected an object containing devCommand')
    image = value.get('devImage', '')
    if not isinstance(image, str) or (image and not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._/:@-]*', image)):
        raise ValueError('devImage must be an image reference or empty')
    command = value['devCommand']
    if (not isinstance(command, list)
            or any(not isinstance(arg, str) or '\0' in arg for arg in command)
            or (command and not command[0])):
        raise ValueError('devCommand must be a JSON argument array with a nonempty executable')
    return copy.deepcopy(value)


def load():
    target = path()
    try:
        return validate(json.loads(target.read_text(encoding='utf-8')))
    except FileNotFoundError:
        return {'devCommand': []}
    except (OSError, ValueError) as error:
        raise ValueError(f'{target}: {error}') from error


def save(value):
    value = validate(value)
    target = path()
    target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    descriptor, temporary = tempfile.mkstemp(prefix='.defaults-', dir=target.parent)
    try:
        with os.fdopen(descriptor, 'w', encoding='utf-8') as stream:
            json.dump(value, stream, indent=2)
            stream.write('\n')
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, target)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)
    return value


def resolve(workload, *, shell=False):
    if shell:
        return ['/bin/bash'], 'shell override'
    if workload.get('command'):
        return list(workload['command']), 'project'
    command = load()['devCommand']
    return command, 'personal' if command else 'image default'


def session_command(command, source, *, aliases=None):
    return terminal_session_command(command, source, definitions=format_definitions(aliases or {}))


def resolve_image(workload):
    result = copy.deepcopy(workload)
    image = result['image']
    if image['source'] == 'existing' and not image['reference']:
        image['reference'] = load().get('devImage', '')
        if not image['reference']:
            raise ValueError('No project or global DEV image selected; run nosh setup and choose an image.')
    return result


def image_selection(workload, graph=None):
    if workload['image']['source'] == 'managed':
        node = next((item for item in (graph or {}).get('nodes', [])
                     if item['id'] == workload['image']['nodeId']), None)
        workload = {**workload, 'image': {'source': 'existing', 'reference': node['tag'] if node else ''}}
    reference = workload['image']['reference']
    if reference:
        return {'reference': reference, 'source': 'project'}
    reference = load().get('devImage', '')
    return {'reference': reference, 'source': 'global' if reference else 'unset'}
