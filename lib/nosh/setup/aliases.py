"""Personal and project Bash aliases for interactive DEV sessions."""

import json
import os
from pathlib import Path
import re
import shlex
import tempfile

from nosh.schema_changes import mismatch

KIND = 'NoshAliases'
SCHEMA_VERSION = 1


def path(workspace=None):
    if workspace is not None:
        return Path(workspace) / '.nosh/aliases.json'
    root = Path(os.environ.get('XDG_CONFIG_HOME') or Path.home() / '.config')
    if not root.is_absolute():
        raise ValueError('XDG_CONFIG_HOME must be absolute')
    return root / 'nosh/aliases.json'


def validate(value):
    if not isinstance(value, dict):
        raise ValueError('aliases must be an object mapping names to Bash commands')
    for name, command in value.items():
        if not isinstance(name, str) or not re.fullmatch(r'[A-Za-z0-9_.][A-Za-z0-9_.-]*', name):
            raise ValueError(f'invalid alias name: {name!r}')
        if not isinstance(command, str) or '\0' in command or '\n' in command or '\r' in command:
            raise ValueError(f'alias {name} must contain a single-line Bash command')
    return dict(value)


def load(workspace=None):
    target = path(workspace)
    try:
        return decode(target.read_bytes(), target)
    except FileNotFoundError:
        return {}
    except (OSError, ValueError) as error:
        raise ValueError(f'{target}: {error}') from error


def save(value, workspace=None):
    value = validate(value)
    document = {'kind': KIND, 'schemaVersion': SCHEMA_VERSION, 'aliases': value}
    _write(path(workspace), (json.dumps(document, indent=2) + '\n').encode('utf-8'))
    return value


def decode(content, target):
    document = json.loads(content)
    version = document.get('schemaVersion') if isinstance(document, dict) else None
    if type(version) is not int or version != SCHEMA_VERSION:
        raise ValueError(str(mismatch(KIND, version, SCHEMA_VERSION, path=target)))
    if set(document) != {'kind', 'schemaVersion', 'aliases'} or document['kind'] != KIND:
        raise ValueError('Expected a NoshAliases document with kind, schemaVersion, and aliases')
    return validate(document['aliases'])


def _write(target, content):
    target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    descriptor, temporary = tempfile.mkstemp(prefix='.aliases-', dir=target.parent)
    try:
        with os.fdopen(descriptor, 'wb') as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, target)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def load_scopes(workspace):
    if workspace is None:
        raise ValueError('Choose a project before editing aliases.')
    if path(workspace).resolve() == path().resolve():
        raise ValueError('Project and global aliases must use separate files.')
    return {'project': load(workspace), 'global': load()}


def scoped_rows(snapshot):
    """Combine identical definitions without hiding project overrides."""
    project = validate(snapshot['project'])
    personal = validate(snapshot['global'])
    rows = []
    for name in sorted(project.keys() | personal.keys(), key=lambda item: (item.casefold(), item)):
        if name in project and name in personal and project[name] == personal[name]:
            rows.append({'name': name, 'command': project[name], 'scope': 'both'})
        else:
            for scope, values in (('project', project), ('global', personal)):
                if name in values:
                    rows.append({'name': name, 'command': values[name], 'scope': scope})
    return rows


def _scopes(scope):
    if scope not in ('project', 'global', 'both'):
        raise ValueError('Alias scope must be Project, Global, or Both.')
    return ('project', 'global') if scope == 'both' else (scope,)


def save_scoped(workspace, expected, *, original=None, name=None, command=None, scope=None, delete=False):
    """Apply one table edit, detecting stale data and restoring partial writes."""
    current = load_scopes(workspace)
    if current != expected:
        raise ValueError('Aliases changed outside this dialog. Reload before editing.')
    updated = {key: dict(value) for key, value in current.items()}
    if original is not None:
        if original not in scoped_rows(current):
            raise ValueError('This alias changed. Reload before editing.')
        for source in _scopes(original['scope']):
            del updated[source][original['name']]
    if delete:
        if original is None:
            raise ValueError('Choose an alias to delete.')
    else:
        validate({name: command})
        for destination in _scopes(scope):
            existing = updated[destination].get(name)
            if existing is not None and (original is None or existing != command):
                raise ValueError(f'Alias {name!r} already exists in {destination.title()}. Edit that entry first.')
            updated[destination][name] = command

    workspaces = {'project': workspace, 'global': None}
    changed = [key for key in ('project', 'global') if updated[key] != current[key]]
    before = {}
    for key in changed:
        target = path(workspaces[key])
        try:
            before[key] = target.read_bytes()
        except FileNotFoundError:
            before[key] = None
        observed = {} if before[key] is None else decode(before[key], target)
        if observed != current[key]:
            raise ValueError('Aliases changed outside this dialog. Reload before editing.')

    written = []
    try:
        for key in changed:
            if load(workspaces[key]) != current[key]:
                raise ValueError('Aliases changed outside this dialog. Reload before editing.')
            save(updated[key], workspaces[key])
            written.append(key)
    except (OSError, ValueError) as error:
        failures = []
        for key in reversed(written):
            try:
                if load(workspaces[key]) != updated[key]:
                    raise ValueError('file changed again; it was not overwritten')
                target = path(workspaces[key])
                if before[key] is None:
                    target.unlink()
                else:
                    _write(target, before[key])
            except (OSError, ValueError) as failure:
                failures.append(f'{key}: {failure}')
        if failures:
            raise ValueError(f'Alias update failed: {error}. Could not restore ' + '; '.join(failures)
                             + '. Reload and review both scopes.') from error
        raise ValueError(f'Alias update failed: {error}. Previous definitions were preserved.') from error
    return updated


def effective(workspace=None):
    personal = load()
    return {**personal, **load(workspace)} if workspace is not None else personal


def parse(text):
    result = {}
    for number, line in enumerate(text.splitlines(), 1):
        try:
            words = shlex.split(line, comments=True)
        except ValueError as error:
            raise ValueError(f'Line {number}: {error}') from error
        if not words:
            continue
        if len(words) != 2 or words[0] != 'alias' or '=' not in words[1]:
            raise ValueError(f"Line {number}: use one definition, such as alias c='codex resume'")
        name, command = words[1].split('=', 1)
        validate({name: command})
        if name in result:
            raise ValueError(f'Line {number}: duplicate alias {name}')
        result[name] = command
    return result


def format_definitions(value):
    return '\n'.join(f'alias {name}={shlex.quote(command)}'
                     for name, command in validate(value).items())
