"""Project image inheritance, declarations and read-only build previews.

Dockerfile analysis is deliberately declarative. RUN instructions are never
executed or treated as evidence that software is installed.
"""
import copy
import hashlib
import json
from pathlib import Path
import re
import shlex
import sys

from nosh.configuration import compose
from nosh.setup import docker

ROOT = Path(__file__).resolve().parents[3]
PROVENANCE = 'io.notty.image-graph'
MAX_NODES = 128
MAX_BYTES = 65536
NODE_ID = re.compile(r'[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}\Z')
ARG_NAME = re.compile(r'[A-Za-z_][A-Za-z0-9_]*\Z')
VARIABLE = re.compile(r'\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)')


def empty():
    return {'version': 1, 'nodes': []}


def _text(value, name, maximum=1024, blank=False):
    if (not isinstance(value, str) or (not value and not blank) or len(value) > maximum
            or any(ord(char) < 32 or ord(char) == 127 for char in value)):
        raise ValueError(f'{name} must be a printable string (up to {maximum} characters)')
    return value


def project_path(workspace, relative, *, directory=False, exists=True):
    _text(relative, 'Image path')
    path = Path(relative)
    if path.is_absolute() or '..' in path.parts or (not directory and path == Path('.')):
        raise ValueError('Image paths must be relative to the workspace without traversal')
    if workspace is None and not exists:
        return path
    root = Path(workspace).resolve()
    current = root
    for part in path.parts:
        current /= part
        if current.is_symlink():
            raise ValueError(f'Image path contains a symlink: {relative}')
    if exists and (not current.is_dir() if directory else not current.is_file()):
        raise ValueError(f'Provide the missing {"context directory" if directory else "Dockerfile"}: {relative}')
    return current


def validate(graph, workspace=None, repo=ROOT, *, compatibility=True):
    if (not isinstance(graph, dict) or set(graph) - {'version', 'nodes', 'positions'}
            or type(graph.get('version')) is not int or graph['version'] != 1
            or not isinstance(graph.get('nodes'), list) or len(graph['nodes']) > MAX_NODES
            or len(json.dumps(graph).encode()) > MAX_BYTES):
        raise ValueError('Expected imageGraph version 1 with at most 128 nodes and 64 KiB of configuration')
    features = {item['id']: item for item in compose.catalog(repo)}
    nodes, tags = {}, set()
    for original in graph['nodes']:
        if not isinstance(original, dict):
            raise ValueError('Each image node must be an object')
        node = copy.deepcopy(original)
        kind = _text(node.get('kind'), 'Image kind', 32)
        fields = {'id', 'label', 'tag', 'kind'}
        fields |= {'recipe': {'target'}, 'feature': {'feature', 'parentId'},
                   'dockerfile': {'dockerfile', 'context', 'target'}, 'existing': set()}.get(kind, set())
        if kind == 'dockerfile' and 'parentId' in node:
            fields |= {'parentId', 'baseArg'}
        if kind not in ('recipe', 'feature', 'dockerfile', 'existing') or set(node) != fields:
            raise ValueError('Image node fields do not match its kind')
        identifier = _text(node['id'], 'Node ID', 64)
        if not NODE_ID.fullmatch(identifier) or identifier in nodes:
            raise ValueError('Image node IDs must be unique letters, numbers, underscores or hyphens')
        _text(node['label'], 'Image label', 128)
        tag = _text(node['tag'], 'Image tag', 256)
        if not docker.IMAGE_NAME.fullmatch(tag) or docker.IMAGE_ID.fullmatch(tag):
            raise ValueError(f'{node["label"]}: enter a local image name and optional tag')
        canonical = tag if ':' in tag.rsplit('/', 1)[-1] else tag + ':latest'
        if canonical in tags:
            raise ValueError(f'Duplicate image tag: {tag}')
        tags.add(canonical)
        if 'parentId' in node:
            _text(node['parentId'], 'Parent node ID', 64)
        if kind == 'feature':
            feature = _text(node['feature'], 'Feature', 128)
            if compatibility and feature not in features:
                raise ValueError(f'{node["label"]} ({identifier}): feature {feature!r} is no longer in the Nosh catalog; replace or remove this node')
        if kind in ('recipe', 'dockerfile'):
            _text(node['target'], 'Dockerfile stage', 128, blank=kind == 'dockerfile')
            if node['target'] and not re.fullmatch(r'[A-Za-z0-9_.-]+', node['target']):
                raise ValueError('Invalid Dockerfile stage')
        if kind == 'recipe' and compatibility:
            analyze(read_source(Path(repo) / 'docker/Dockerfile.nosh'), node['target'])
        if kind == 'dockerfile':
            for name in ('dockerfile', 'context'):
                project_path(workspace, node[name], directory=name == 'context', exists=False)
            if 'parentId' in node and not ARG_NAME.fullmatch(_text(node['baseArg'], 'Base argument', 128)):
                raise ValueError('Invalid parent-image build argument')
        nodes[identifier] = node
    for node in nodes.values():
        if node.get('parentId') and node['parentId'] not in nodes:
            raise ValueError(f'{node["label"]}: parent image is missing')
        lineage(nodes, node['id'])
    result = {'version': 1, 'nodes': list(nodes.values())}
    if 'positions' in graph:
        positions = graph['positions']
        if not isinstance(positions, dict) or positions.keys() - nodes.keys():
            raise ValueError('Image graph positions must be keyed by existing node IDs')
        for identifier, point in positions.items():
            if (not isinstance(point, dict) or set(point) != {'x', 'y'}
                    or not all(type(value) in (int, float) and abs(value) <= sys.float_info.max
                               for value in point.values())):
                raise ValueError(f'Image graph position for {identifier} must contain finite x and y coordinates')
        result['positions'] = copy.deepcopy(positions)
    return result


def validate_selection(graph, identifier, workspace=None, repo=ROOT):
    """Validate execution dependencies without rejecting unrelated saved nodes."""
    graph = validate(graph, workspace, repo, compatibility=False)
    selected = lineage({node['id']: node for node in graph['nodes']}, identifier)
    return validate({'version': 1, 'nodes': selected}, workspace, repo)


def lineage(nodes, identifier):
    result, seen = [], set()
    while identifier:
        if identifier in seen:
            raise ValueError('Image inheritance cannot contain a cycle')
        if identifier not in nodes:
            raise ValueError(f'Unknown image node: {identifier}')
        seen.add(identifier)
        node = nodes[identifier]
        result.append(node)
        identifier = node.get('parentId')
    return list(reversed(result))


def read_source(path):
    with path.open('rb') as source:
        content = source.read(docker.MAX_DOCKERFILE_SIZE + 1)
    if len(content) > docker.MAX_DOCKERFILE_SIZE:
        raise ValueError('Dockerfile exceeds the 2 MiB analysis limit')
    return content.decode('utf-8')


def instructions(source):
    """Read logical instructions, skipping heredoc bodies and all comments."""
    if re.search(r'(?im)^\s*#\s*escape\s*=\s*`', source):
        raise ValueError('Image analysis requires the standard Dockerfile backslash escape')
    pending, heredocs = '', []
    for line in source.splitlines():
        if heredocs:
            if line.strip() == heredocs[0]:
                heredocs.pop(0)
            continue
        if line.lstrip().startswith('#'):
            continue
        pending += line
        if pending.endswith('\\'):
            pending = pending[:-1] + ' '
            continue
        logical, pending = pending.strip(), ''
        if not logical:
            continue
        parts = logical.split(None, 1)
        command, body = parts[0].upper(), parts[1] if len(parts) == 2 else ''
        if command in ('RUN', 'COPY', 'ADD'):
            heredocs = re.findall(r"<<-?\s*['\"]?([A-Za-z_][A-Za-z0-9_]*)['\"]?", body)
        yield command, body.strip()
    if pending or heredocs:
        raise ValueError('Unterminated Dockerfile continuation or heredoc')


def expand(value, arguments):
    return VARIABLE.sub(lambda match: arguments.get(match[1] or match[2], match[0]), value)


def analyze(source, target='', overrides=None):
    arguments, stages, aliases = {}, [], {}
    for command, body in instructions(source):
        if command == 'ARG' and not stages:
            name, separator, default = body.partition('=')
            name = name.strip()
            if ARG_NAME.fullmatch(name):
                arguments[name] = (overrides or {}).get(name, expand(default.strip().strip('"\''), arguments) if separator else '')
        elif command == 'FROM':
            if len(stages) >= 256:
                raise ValueError('Dockerfile exceeds the 256-stage analysis limit')
            tokens = shlex.split(body)
            if tokens and tokens[0].startswith('--platform='):
                tokens = tokens[1:]
            if len(tokens) not in (1, 3) or (len(tokens) == 3 and tokens[1].upper() != 'AS'):
                raise ValueError('Cannot identify Dockerfile FROM stages')
            base = expand(tokens[0], arguments)
            alias = tokens[2].lower() if len(tokens) == 3 else str(len(stages))
            if alias in aliases:
                raise ValueError('Duplicate Dockerfile stage name')
            stage = {'base': base, 'rawBase': tokens[0], 'parent': aliases.get(base.lower()),
                     'name': alias, 'labels': {}, 'arguments': dict(arguments), 'dependencies': []}
            stages.append(stage)
            aliases[alias] = stage
        elif command == 'LABEL' and stages:
            tokens = shlex.split(body)
            if tokens and '=' not in tokens[0]:
                tokens = [tokens[0] + '=' + ' '.join(tokens[1:])]
            for token in tokens:
                name, separator, value = token.partition('=')
                if separator:
                    stages[-1]['labels'][name] = value
        elif command in ('COPY', 'RUN') and stages:
            flags = re.match(r'(?:--[^\s]+\s+)*', body)[0]
            if command == 'COPY':
                stages[-1]['dependencies'].extend(re.findall(r'--from=([^\s]+)', flags))
            else:
                stages[-1]['dependencies'].extend(re.findall(r'--mount=[^\s]*\bfrom=([^,\s]+)', flags))
    if not stages:
        raise ValueError('Dockerfile has no FROM instruction')
    chosen = aliases.get(target.lower()) if target else stages[-1]
    if chosen is None:
        raise ValueError(f'Unknown Dockerfile stage: {target}')
    chain, current = [], chosen
    while current is not None:
        chain.append(current)
        current = current['parent']
    labels = {}
    for stage in reversed(chain):
        labels.update(stage['labels'])
    root = chain[-1]
    base_args = [match[1] or match[2] for match in VARIABLE.finditer(root['rawBase'])]
    external, visited = set(), set()
    def visit(stage):
        if stage['name'] in visited:
            return
        visited.add(stage['name'])
        if stage['parent']:
            visit(stage['parent'])
        else:
            external.add(stage['base'])
        for dependency in stage['dependencies']:
            if dependency.lower() in aliases:
                visit(aliases[dependency.lower()])
            elif dependency.isdigit() and int(dependency) < len(stages):
                visit(stages[int(dependency)])
            elif dependency not in ('nosh-tool-cache', 'nosh-feature-resources'):
                external.add(expand(dependency, arguments))
    visit(chosen)
    return {'labels': labels, 'base': root['base'], 'baseArgs': base_args,
            'arguments': arguments, 'stages': [stage['name'] for stage in stages if not stage['name'].isdigit()],
            'externalBases': sorted(external)}


def features_from_labels(labels):
    result = {}
    for name, value in labels.items():
        for prefix in ('io.notty.feature.', 'io.notty.capability.'):
            if name.startswith(prefix):
                result[name[len(prefix):]] = str(value)
    for name in labels.get('io.notty.capabilities', '').split(','):
        if name:
            result.setdefault('zig' if name == 'zig-0-17' else name, 'declared')
    return result


def changes(parent, direct):
    effective = dict(parent)
    delta = {'added': {}, 'overridden': {}, 'disabled': {}, 'inherited': dict(parent)}
    for name, value in direct.items():
        if value.lower() in ('false', '0', 'disabled'):
            effective.pop(name, None)
            delta['inherited'].pop(name, None)
            delta['disabled'][name] = value
        elif parent.get(name) != value:
            delta['added' if name not in parent else 'overridden'][name] = value
            delta['inherited'].pop(name, None)
            effective[name] = value
    return effective, delta


def source_for(node, workspace, repo):
    if node['kind'] == 'existing':
        return None, None
    if node['kind'] == 'recipe':
        path = Path(repo) / 'docker/Dockerfile.nosh'
    elif node['kind'] == 'feature':
        path = Path(repo) / f'docker/Dockerfile.nosh-{node["feature"]}'
    else:
        path = project_path(workspace, node['dockerfile'])
        project_path(workspace, node['context'], directory=True)
    return path, read_source(path)


def definition(node, workspace, repo, parent_fingerprint=''):
    path, source = source_for(node, workspace, repo)
    encoded = json.dumps([node, source, parent_fingerprint], sort_keys=True).encode()
    return 'sha256:' + hashlib.sha256(encoded).hexdigest()


def inspect_declaration(node, workspace, repo):
    _, source = source_for(node, workspace, repo)
    if source is None:
        return {}
    details = analyze(source, node.get('target', ''))
    if node.get('parentId'):
        base_arg = node.get('baseArg', 'NOSH_IMAGE')
        if (base_arg not in details['baseArgs'] or base_arg not in details['arguments']
                or details['baseArgs'] != [base_arg]
                or details['base'] != details['arguments'][base_arg]):
            raise ValueError(f'{node["label"]}: declare ARG {base_arg} before FROM and use '
                             f'FROM ${{{base_arg}}} in the selected target ancestry')
    return details


def resolve_workload(workload, graph):
    result = copy.deepcopy(workload)
    if result['image']['source'] != 'managed':
        return result
    identifier = result['image']['nodeId']
    validate_selection(graph, identifier)
    node = next((node for node in graph['nodes'] if node['id'] == identifier), None)
    if node is None:
        raise ValueError(f'Unknown managed image: {identifier}')
    features = []
    entries = {entry['id']: entry for entry in compose.catalog(ROOT)}
    for item in lineage({node['id']: node for node in graph['nodes']}, identifier):
        if item['kind'] == 'feature':
            name = item['feature']
            features = [value for value in features if value != name and value not in entries[name].get('conflicts', [])]
            features.append(name)
        elif item['kind'] == 'recipe' and item['target'] == 'service':
            features = ['collab', 'notty-mcp']
    result['image'] = {'source': 'managed', 'nodeId': identifier, 'reference': node['tag'],
                       'features': features, 'dockerfile': '', 'context': '.', 'target': ''}
    result['_imageGraph'] = {'version': graph['version'], 'nodes': graph['nodes']}
    result['_noshDerived'] = lineage({item['id']: item for item in graph['nodes']}, identifier)[0]['kind'] == 'recipe'
    return result


def preview(graph, workspace, repo=ROOT, images=()):
    graph = validate(graph, workspace, repo, compatibility=False)
    nodes = {node['id']: node for node in graph['nodes']}
    inventory = {}
    for image in images:
        for tag in image.references:
            inventory[tag] = image
            if tag.endswith(':latest'):
                inventory[tag[:-7]] = image
    results = {}
    for node in sorted(nodes.values(), key=lambda item: len(lineage(nodes, item['id']))):
        parent = results.get(node.get('parentId'), {})
        local = inventory.get(node['tag'])
        labels = dict(local.labels) if local else {}
        entry = {'id': node['id'], 'status': 'Not built', 'imageId': local.image_id if local else '',
                 'features': {}, 'added': {}, 'inherited': {}, 'overridden': {}, 'disabled': {},
                 'featureKnowledge': 'declared', 'ancestry': 'configured' if parent else 'unknown',
                 'reportedFeatures': changes({}, features_from_labels(labels))[0], 'warnings': []}
        try:
            validate_selection(graph, node['id'], workspace, repo)
            details = inspect_declaration(node, workspace, repo)
            direct = features_from_labels(details.get('labels', {}))
            inherited = parent.get('features', {})
            if node['kind'] == 'existing':
                direct = features_from_labels(labels)
                entry['featureKnowledge'] = 'reported' if direct else 'unknown'
                entry['status'] = 'Available' if local else 'Missing local image'
            elif not parent:
                base = inventory.get(details.get('base', ''))
                if base:
                    inherited = changes({}, features_from_labels(base.labels))[0]
                elif details.get('base') != 'scratch':
                    entry['warnings'].append('Base features are unknown until its local labels can be inspected.')
            entry['fingerprint'] = definition(node, workspace, repo, parent.get('fingerprint', ''))
            entry['features'], delta = changes(inherited, direct)
            entry.update(delta)
            entry['baseArgs'] = details.get('baseArgs', [])
            entry['stages'] = details.get('stages', [])
            entry['base'] = details.get('base', '')
            if node['kind'] != 'existing' and local:
                try:
                    stamp = json.loads(labels.get(PROVENANCE, '{}'))
                except ValueError:
                    stamp = {}
                known = isinstance(stamp, dict) and stamp.get('version') == 1 and stamp.get('nodeId') == node['id']
                entry['status'] = ('Built' if known and stamp.get('definition') == entry['fingerprint']
                                   and stamp.get('parentImageId', '') == parent.get('imageId', '')
                                   else 'Definition changed' if known else 'Untracked local image')
                entry['builtParentImageId'] = stamp.get('parentImageId', '') if known else ''
            if not direct and not inherited:
                entry['featureKnowledge'] = 'unknown'
            if parent.get('status') in ('Invalid definition', 'Missing local image'):
                entry['warnings'].append('The parent must be supplied or corrected before Compose.')
        except (ValueError, OSError, UnicodeError) as error:
            entry['status'] = 'Invalid definition'
            entry['warnings'].append(str(error))
        results[node['id']] = entry
    return {'nodes': [results[node['id']] for node in graph['nodes']]}
