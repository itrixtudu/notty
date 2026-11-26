"""Project menu transfers. Importing files never activates policy or runs commands."""
import copy
import json
from pathlib import Path
import shutil
import uuid

from nosh.setup import host, model, policy_library as library, portable, tool_transfer, workflow


CATEGORIES = ('settings', 'ci', 'net', 'tools')
LOCAL_HOST_FIELDS = frozenset(('reviews', 'toolReport', 'toolPolicyDigest'))
MAX_JSON_BYTES = 32 * 1024 * 1024


def filename(path, workspace):
    path = Path(path).expanduser()
    return path if path.is_absolute() else Path(workspace) / path


def snapshot(category, workspace):
    """Return the revision token used by an open import/export dialog."""
    if category in ('settings', 'tools'):
        return host.open_profile(workspace, create=True)[3]
    if category == 'ci':
        document = model.load_document(workspace, create=False)
        return document['revision'] if document else 0
    if category == 'net':
        return None
    raise ValueError('Unknown transfer category')


def settings_profile(profile):
    host.validate_profile(profile)
    return {'settings': copy.deepcopy(profile['settings']),
            'host': {key: copy.deepcopy(value) for key, value in profile['host'].items()
                     if key not in LOCAL_HOST_FIELDS}}


def export(category, workspace, repo, path):
    path = filename(path, workspace)
    if category == 'ci':
        portable.export_settings(workspace, path)
    elif category == 'settings':
        document = host.open_profile(workspace, create=True)[3]
        workflow.write_export(path, {'kind': 'NoshProjectSettings', 'schemaVersion': 1,
                                    'profile': settings_profile(document['profile'])})
    elif category == 'net':
        document = model.load_document(workspace, create=False)
        if document is None:
            raise ValueError('Configure the project before exporting NET Policy')
        value = library.export_inputs(portable.references(document))
        if len(json.dumps(value, indent=2, sort_keys=True).encode()) + 1 > MAX_JSON_BYTES:
            raise ValueError('NET inputs exceed the 32 MiB transfer limit')
        workflow.write_export(path, value)
    elif category == 'tools':
        document = host.open_profile(workspace, create=True)[3]
        report = document['profile']['host']['toolReport']
        if not report:
            raise ValueError('Select a saved tool report in Project → Tools Policy first')
        tool_transfer.export_report(report, path)
    else:
        raise ValueError('Unknown transfer category')
    return {'message': f'Exported {category} to {path}', 'path': str(path)}


def import_(category, workspace, repo, path, *, expected=None):
    path = filename(path, workspace)
    if category == 'ci':
        document = portable.import_settings(path, workspace, repo, expected_revision=expected)
        return {'message': 'Imported CI configuration and pinned NET inputs.', 'document': document}
    if category == 'net':
        value = host.read_json(path, private=False, maximum=MAX_JSON_BYTES)
        references = library.import_inputs(value)
        return {'message': f'Imported {len(references)} NET inputs. Select them in Project → NET Policy.',
                'references': references}
    if category == 'settings':
        value = host.read_json(path, private=False, maximum=MAX_JSON_BYTES)
        if (not isinstance(value, dict) or set(value) != {'kind', 'schemaVersion', 'profile'}
                or value['kind'] != 'NoshProjectSettings' or type(value['schemaVersion']) is not int
                or value['schemaVersion'] != 1):
            raise ValueError('Expected NoshProjectSettings v1')
        incoming = value['profile']
        prototype = settings_profile(host.defaults())
        if (not isinstance(incoming, dict) or set(incoming) != {'settings', 'host'}
                or not isinstance(incoming['host'], dict)
                or set(incoming['host']) != set(prototype['host'])):
            raise ValueError('Settings must contain editable values without local review selections')
        # Validate before creating or changing a saved host profile.
        candidate = host.defaults()
        candidate['settings'] = copy.deepcopy(incoming['settings'])
        candidate['host'].update(copy.deepcopy(incoming['host']))
        host.validate_profile(candidate)
        current = host.open_profile(workspace, create=True)[3]
        candidate['host'].update({key: copy.deepcopy(current['profile']['host'][key])
                                  for key in LOCAL_HOST_FIELDS})
        document = host.save_profile(workspace, candidate, expected if expected is not None else current)
        return {'message': 'Imported project settings. Local review selections are unchanged.',
                'document': document}
    if category == 'tools':
        _, state, _, current = host.open_profile(workspace, create=True)
        if expected is not None and current != expected:
            raise ValueError('Project settings changed. Reopen the transfer dialog before importing.')
        destination = state / ('tools-report-' + uuid.uuid4().hex)
        tool_transfer.import_report(path, destination)
        try:
            profile = copy.deepcopy(current['profile'])
            profile['host']['toolReport'] = str(destination)
            profile['host']['toolPolicyDigest'] = ''
            document = host.save_profile(workspace, profile, current)
        except BaseException:
            shutil.rmtree(destination)
            raise
        return {'message': 'Imported Tools Policy evidence and drafts. Open Project → Tools Policy to review.',
                'document': document, 'reportPath': str(destination)}
    raise ValueError('Unknown transfer category')
