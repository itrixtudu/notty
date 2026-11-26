"""Source-owned schema history and actionable version mismatch explanations."""

import json
from pathlib import Path

from nosh.diagnostics import LaunchDiagnostic

ROOT = Path(__file__).resolve().parents[2]


def catalogue(source_root=ROOT):
    path = Path(source_root) / 'config/nosh-schema-changes.json'
    value = json.loads(path.read_text(encoding='utf-8'))
    if (not isinstance(value, dict) or value.get('kind') != 'NoshSchemaChanges'
            or value.get('schemaVersion') != 1 or not isinstance(value.get('documents'), dict)):
        raise ValueError('invalid source-owned Nosh schema change catalogue')
    for kind, document in value['documents'].items():
        if (not isinstance(kind, str) or not isinstance(document, dict)
                or type(document.get('supportedVersion')) is not int
                or not isinstance(document.get('changes'), list)):
            raise ValueError('invalid schema catalogue document')
        for change in document['changes']:
            if (not isinstance(change, dict) or type(change.get('version')) is not int
                    or change.get('compatibility') not in ('compatible', 'breaking')
                    or not isinstance(change.get('summary'), str)):
                raise ValueError('invalid schema catalogue change')
    return value


def describe(kind, saved_version, supported_version, *, exists=True, source_root=ROOT):
    entry = catalogue(source_root)['documents'].get(kind)
    if entry is None or entry['supportedVersion'] != supported_version:
        raise ValueError(f'source schema catalogue disagrees with {kind} supported version')
    return {'kind': kind, 'savedVersion': saved_version, 'supportedVersion': supported_version,
            'status': 'absent' if not exists else 'supported' if type(saved_version) is int and saved_version == supported_version else 'unsupported',
            'changes': entry['changes']}


def mismatch(kind, saved_version, supported_version, *, workspace=None, path=None):
    report = describe(kind, saved_version, supported_version)
    found = [f'{kind}: saved schemaVersion={saved_version!r}; supported schemaVersion={supported_version}']
    if path is not None:
        found.append(f'Configuration: {str(path)!r}')
    return LaunchDiagnostic('Unsupported host profile' if kind == 'NoshRepositoryProfile' else 'Unsupported project configuration schema',
                            found=found,
                            why='This installation cannot interpret that schema safely. ' + ' '.join(change['summary'] for change in report['changes']),
                            next_steps=('Use a Nosh installation that supports the saved version, or review the format changes in config/nosh-schema-changes.json before explicitly updating this file.',),
                            expected='The configuration remains unchanged. Reset and startup do not convert or replace preserved project files.')
