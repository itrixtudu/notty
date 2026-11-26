"""Build a graph branch through local Docker, publishing successful nodes only."""
import json
import hashlib
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import subprocess
import sys
import tempfile

from nosh.configuration import compose
from nosh.setup import docker, image_graph as graph


def inspect(reference, run=subprocess.run):
    result = docker._bounded_run(run, ['docker', 'image', 'inspect', '--format',
                                      '{{json .}}', '--', reference])
    if result.returncode:
        raise ValueError(f'Provide local image {reference} before Compose: {docker._docker_error(result)}')
    try:
        value = json.loads(result.stdout)
    except ValueError as error:
        raise ValueError(f'Invalid Docker inspection for {reference}') from error
    if not isinstance(value, dict) or not docker.IMAGE_ID.fullmatch(value.get('Id', '')):
        raise ValueError(f'Docker did not return an exact image identity for {reference}')
    return value


def username(record):
    value = record.get('Config', {}).get('User', '').split(':', 1)[0]
    if value == 'root' or not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_.-]*\$?', value):
        raise ValueError('Nosh feature images require a base with a named non-root USER')
    return value


def output_identity(reference, owner, run):
    if ':' not in reference.rsplit('/', 1)[-1]:
        reference += ':latest'
    result = docker._bounded_run(run, ['docker', 'image', 'ls', '--no-trunc', '--quiet',
                                      '--filter', 'reference=' + reference])
    if result.returncode:
        raise ValueError(f'Cannot inspect output tag {reference}: {docker._docker_error(result)}')
    if not result.stdout.strip():
        return ''
    record = inspect(reference, run)
    try:
        stamp = json.loads((record.get('Config', {}).get('Labels') or {}).get(graph.PROVENANCE, '{}'))
    except ValueError:
        stamp = {}
    if isinstance(stamp, dict) and stamp.get('workspaceKey') and stamp['workspaceKey'] != owner:
        raise ValueError(f'{reference} belongs to another workspace. Choose a different output tag in the image inspector.')
    return record['Id']


def execute(value, selected, workspace, repo=graph.ROOT, *, run=subprocess.run):
    workspace, repo = Path(workspace).resolve(), Path(repo).resolve()
    value = graph.validate_selection(value, selected, workspace, repo)
    nodes = {node['id']: node for node in value['nodes']}
    chain = graph.lineage(nodes, selected)
    declarations, fingerprints, records, temporary_tags, outputs = {}, {}, {}, [], {}
    owner = hashlib.sha256(str(workspace).encode()).hexdigest()
    catalog = {entry['id']: entry for entry in compose.catalog(repo)}
    # Inspect the whole branch before starting any build. Missing prerequisites
    # never trigger registry acquisition through this coordinator.
    for node in chain:
        identifier = node['id']
        declarations[identifier] = graph.inspect_declaration(node, workspace, repo)
        fingerprints[identifier] = graph.definition(node, workspace, repo,
                                                    fingerprints.get(node.get('parentId'), ''))
        if node['kind'] == 'existing':
            records[identifier] = inspect(node['tag'], run)
        else:
            outputs[identifier] = output_identity(node['tag'], owner, run)
            external = declarations[identifier]
            if node.get('parentId'):
                _, source = graph.source_for(node, workspace, repo)
                external = graph.analyze(source, node.get('target', ''),
                                         {node.get('baseArg', 'NOSH_IMAGE'): 'nosh-graph-parent-placeholder'})
            for base in external.get('externalBases', []):
                if node.get('parentId') and base == 'nosh-graph-parent-placeholder':
                    continue
                if base == 'scratch':
                    continue
                if not base or '$' in base:
                    raise ValueError(f'{node["label"]}: provide a literal default for external base {base!r}')
                inspect(base, run)
        if node['kind'] == 'feature':
            ancestors = graph.lineage(nodes, identifier)[:-1]
            lean = any(item['kind'] == 'recipe' and item['target'] in ('base', 'service') for item in ancestors)
            if lean and catalog[node['feature']].get('category') != 'service':
                raise ValueError('The lean runtime base cannot include development features; choose feature-base')
            if any(item['kind'] == 'dockerfile' for item in ancestors) and catalog[node['feature']].get('category') == 'service':
                raise ValueError('Project Dockerfile extensions cannot include companion services')

    token = secrets.token_hex(12)
    build_env = {**os.environ, 'BUILDX_BUILDER': 'default', 'DOCKER_BUILDKIT': '1'}

    def invoke(argv, **kwargs):
        result = run(argv, cwd=workspace, check=False, **kwargs)
        if result.returncode:
            raise ValueError(f'Image action failed (exit {result.returncode}); descendants were not built')
        return result

    try:
        for position, node in enumerate(chain, 1):
            identifier = node['id']
            if node['kind'] == 'existing':
                print(f'[{position}/{len(chain)}] Using {node["tag"]}', flush=True)
                continue
            print(f'[{position}/{len(chain)}] Composing {node["label"]} → {node["tag"]}', flush=True)
            parent = records.get(node.get('parentId'))
            parent_id = parent['Id'] if parent else ''
            parent_tag = f'nosh-graph-parent-{token}:{identifier}'
            pending_tag = f'nosh-graph-build-{token}:{identifier}'
            temporary_tags.append(pending_tag)
            if parent:
                # A private reference pins the exact parent while public tags may move.
                temporary_tags.append(parent_tag)
                invoke(['docker', 'image', 'tag', parent_id, parent_tag])
            if graph.definition(node, workspace, repo, fingerprints.get(node.get('parentId'), '')) != fingerprints[identifier]:
                raise ValueError('Dockerfile changed during Compose; reload the graph and retry')
            stamp = {'version': 1, 'nodeId': identifier, 'workspaceKey': owner, 'definition': fingerprints[identifier],
                     'parentImageId': parent_id,
                     'features': graph.features_from_labels(declarations[identifier].get('labels', {}))}
            label_args = ['--label', graph.PROVENANCE + '=' + json.dumps(stamp, separators=(',', ':'))]
            with tempfile.TemporaryDirectory(prefix='nosh-image-graph-') as temporary:
                if node['kind'] == 'recipe':
                    command = ['bash', str(repo / 'scripts/build-nosh.sh'), '--target', node['target'],
                               '--pull=false', *label_args]
                    invoke(command, env={**build_env, 'IMAGE_NAME': pending_tag, 'NOSH_HOME': str(repo)})
                else:
                    source_path, source = graph.source_for(node, workspace, repo)
                    context = repo if node['kind'] == 'feature' else graph.project_path(workspace, node['context'], directory=True)
                    build_args = []
                    if parent:
                        build_args += ['--build-arg', f'{node.get("baseArg", "NOSH_IMAGE")}={parent_tag}']
                        if node['kind'] == 'feature' or (node.get('baseArg') != 'USERNAME'
                                and re.search(r'(?im)^\s*ARG\s+USERNAME(?:=|\s|$)', source)):
                            build_args += ['--build-arg', 'USERNAME=' + username(parent)]
                        if node['kind'] == 'feature':
                            labels = parent.get('Config', {}).get('Labels') or {}
                            if labels.get(docker.RUNNER_ABI_LABEL) != docker.RUNNER_ABI:
                                raise ValueError('Bundled Nosh features require a compatible Nosh base image')
                            if catalog[node['feature']].get('category') == 'service':
                                effective, _ = graph.changes(graph.features_from_labels(labels), stamp['features'])
                                services = [entry['id'] for entry in catalog.values()
                                            if entry.get('category') == 'service' and entry['id'] in effective]
                                source += '\nCMD ' + json.dumps(['node', '/app/scripts/nosh-services.mjs',
                                                                 '--services', ','.join(services), '--']) + '\n'
                    else:
                        build_args.extend(docker._derived_username_arguments(source_path))
                    generated = Path(temporary) / 'Dockerfile'
                    generated.write_text(source)
                    ignore = Path(str(source_path) + '.dockerignore')
                    if ignore.exists():
                        if ignore.is_symlink() or not ignore.is_file():
                            raise ValueError('Dockerfile ignore file must be a regular file')
                        shutil.copyfile(ignore, Path(str(generated) + '.dockerignore'))
                    command = ['docker', 'buildx', 'build', '--builder', 'default', '--load', '--pull=false',
                               '--file', str(generated), '--tag', pending_tag, *label_args, *build_args]
                    if node.get('target'):
                        command += ['--target', node['target']]
                    command.append(str(context))
                    from nosh.tool_cache import required_tools
                    if required_tools(generated, node.get('target', '')):
                        command = [sys.executable, '-I', '-S', str(repo / 'scripts/nosh-cache.py'),
                                   'run', '--file', str(generated), '--target', node.get('target', ''), '--', *command]
                    invoke(command, env=build_env)
            if graph.definition(node, workspace, repo, fingerprints.get(node.get('parentId'), '')) != fingerprints[identifier]:
                raise ValueError('Dockerfile changed during the build; output tag was not published. Reload and retry.')
            built = inspect(pending_tag, run)
            if output_identity(node['tag'], owner, run) != outputs[identifier]:
                raise ValueError(f'Output tag {node["tag"]} changed during Compose; it was preserved. Refresh and retry.')
            invoke(['docker', 'image', 'tag', built['Id'], node['tag']])
            records[identifier] = built
            print(f'Published {node["tag"]} ({built["Id"]})', flush=True)
        return 0
    finally:
        for tag in reversed(temporary_tags):
            try:
                run(['docker', 'image', 'rm', '--', tag], capture_output=True,
                    text=True, timeout=10, check=False)
            except (OSError, subprocess.SubprocessError):
                print(f'Could not remove temporary tag {tag}; remove it with docker image rm {tag}', file=sys.stderr)


def main():
    import argparse
    from nosh.setup import model, state
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--workdir', required=True, type=Path)
    parser.add_argument('--node', required=True)
    parser.add_argument('--graph-json')
    args = parser.parse_args()
    state.check_source_binding(args.workdir, graph.ROOT)
    document = model.load_document(args.workdir, create=False)
    expected = os.environ.get('NOSH_SETUP_EXPECTED_REVISION')
    if expected is not None and (document is None or str(document['revision']) != expected):
        raise ValueError('Project settings changed before Compose; reload and retry')
    value = json.loads(args.graph_json) if args.graph_json else (document or {}).get('imageGraph', graph.empty())
    # Setup sends SIGINT before escalating; SIGTERM also unwinds temporary tags.
    def interrupted(*_):
        raise KeyboardInterrupt()
    signal.signal(signal.SIGTERM, interrupted)
    return execute(value, args.node, args.workdir)
