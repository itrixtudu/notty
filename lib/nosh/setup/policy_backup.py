"""Frozen schema context for raw policy backups; never validates or converts data."""
import hashlib
import json
from pathlib import Path
from urllib.parse import urljoin, urldefrag


VALIDATORS = {
    'tools': ('scripts/nosh-tool-policy.py', 'lib/nosh/setup/tool_transfer.py',
              'policy-review/modules/command-policy/model.js',
              'policy-review/modules/command-policy/catalogue.json'),
    'net': ('lib/nosh/setup/policy_library.py', 'lib/guardd/net-profile-store.js',
            'lib/guardd/egress-policy.js'),
}
IDENTIFIERS = ('$schema', 'kind', 'schemaVersion', 'schema_version', 'apiVersion', 'version')


def resource(path, repo):
    data = path.read_bytes()
    return {'path': str(path.relative_to(repo)), 'sha256': hashlib.sha256(data).hexdigest(),
            'content': data.decode('utf-8')}


def references(value):
    if isinstance(value, dict):
        if isinstance(value.get('$ref'), str):
            yield value['$ref']
        for child in value.values():
            yield from references(child)
    elif isinstance(value, list):
        for child in value:
            yield from references(child)


def snapshot(category, records, repo):
    repo = Path(repo)
    schemas = {}
    identifiers = {}
    for path in sorted((repo / 'config/nosh-guard/schemas').rglob('*.schema.json')):
        value = json.loads(path.read_bytes())
        schemas[path] = value
        if isinstance(value.get('$id'), str):
            identifiers[value['$id']] = path
    included = {}
    unresolved = set()

    def include(path):
        key = str(path.relative_to(repo))
        if key in included:
            return key
        included[key] = resource(path, repo)
        document = schemas[path]
        for reference in references(document):
            target, _ = urldefrag(reference)
            if not target:
                continue
            resolved = urljoin(document.get('$id', ''), target)
            dependency = identifiers.get(resolved)
            if dependency is None:
                candidate = (path.parent / target).resolve()
                if candidate in schemas:
                    dependency = candidate
            if dependency is not None:
                include(dependency)
            else:
                unresolved.add(resolved or target)
        return key

    files = []
    for record in records:
        metadata = {'identifiers': {}, 'resources': [], 'status': 'unavailable'}
        try:
            value = json.loads(record['content'])
        except (ValueError, RecursionError):
            value = None
            metadata['status'] = 'not-json'
        if isinstance(value, dict):
            metadata['identifiers'] = {key: value[key] for key in IDENTIFIERS if key in value}
            for path, schema in schemas.items():
                properties = schema.get('properties', {})
                declared = value.get('$schema') == schema.get('$id') and '$schema' in value
                kind = properties.get('kind', {}).get('const')
                matches = kind is not None and kind == value.get('kind')
                # A current schema is not evidence of an older format. Match
                # every version discriminator before labeling it captured.
                for field in ('schemaVersion', 'apiVersion'):
                    expected = properties.get(field, {}).get('const')
                    if expected is not None and value.get(field) != expected:
                        matches = False
                        declared = False
                if declared or matches:
                    metadata['resources'].append(include(path))
            if metadata['resources']:
                metadata['status'] = 'captured'
            elif isinstance(value.get('$schema'), str):
                unresolved.add(value['$schema'])
        files.append({**record, 'schema': metadata})
    validators = [resource(repo / path, repo) for path in VALIDATORS[category]]
    return {'kind': 'NoshRawPolicyBackup', 'schemaVersion': 1, 'category': category,
            'files': files, 'schemas': [included[key] for key in sorted(included)],
            'validatorSources': validators, 'unresolvedSchemaRefs': sorted(unresolved)}
