#!/usr/bin/env python3
"""Host Docker acceptance for reusable image chains; no pulls or package installs.

Creates only uniquely tagged scratch fixtures, then removes those tags. Requires
Python 3, Docker access, and the default Docker Buildx builder already provided.
"""
import json
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'lib'))
from nosh.setup import image_graph as graph, image_graph_build as builder


def check(condition, message):
    if not condition:
        raise RuntimeError(message)


def main():
    if not shutil.which('docker'):
        raise ValueError('Provide Docker before running this smoke test. No changes have started.')
    for command in (['docker', 'info'], ['docker', 'buildx', 'inspect', 'default']):
        result = subprocess.run(command, capture_output=True, text=True, check=False)
        if result.returncode:
            raise ValueError('Provide Docker daemon access and its default Buildx builder. '
                             'No changes have started. Diagnostic: ' + ' '.join(command))
    prefix = 'nosh-graph-smoke-' + secrets.token_hex(8)
    tags = [prefix + ':' + name for name in ('base', 'node', 'python', 'zig')]
    try:
        with tempfile.TemporaryDirectory(prefix='nosh-image-graph-smoke-') as directory:
            workspace = Path(directory)
            (workspace / 'base-marker').write_text('base\n')
            (workspace / 'Dockerfile.base').write_text('FROM scratch\nCOPY base-marker /base-marker\n'
                                                      'LABEL io.notty.feature.core="true"\n')
            for feature in ('node', 'python', 'zig'):
                (workspace / ('Dockerfile.' + feature)).write_text('ARG BASE_IMAGE\nFROM ${BASE_IMAGE}\n'
                    f'LABEL io.notty.feature.{feature}="true"\n')
            nodes = [{'id': 'base', 'label': 'Base', 'kind': 'dockerfile', 'tag': tags[0],
                      'dockerfile': 'Dockerfile.base', 'context': '.', 'target': ''}]
            for index, (feature, parent) in enumerate((('node', 'base'), ('python', 'node'), ('zig', 'base')), 1):
                nodes.append({'id': feature, 'label': feature, 'kind': 'dockerfile', 'tag': tags[index],
                              'parentId': parent, 'baseArg': 'BASE_IMAGE', 'dockerfile': 'Dockerfile.' + feature,
                              'context': '.', 'target': ''})
            value = {'version': 1, 'nodes': nodes}
            builder.execute(value, 'python', workspace)
            builder.execute(value, 'zig', workspace)
            records = {node['id']: builder.inspect(node['tag']) for node in nodes}
            for node in nodes:
                record = records[node['id']]
                labels = record['Config']['Labels']
                stamp = json.loads(labels[graph.PROVENANCE])
                check(stamp['nodeId'] == node['id'], 'Wrong provenance node identity')
                if node.get('parentId'):
                    check(stamp['parentImageId'] == records[node['parentId']]['Id'], 'Wrong parent image identity')
                check(labels['io.notty.feature.core'] == 'true', 'Base feature was not inherited')
            python_labels = records['python']['Config']['Labels']
            check(python_labels['io.notty.feature.node'] == 'true', 'Node feature was not inherited')
            check(python_labels['io.notty.feature.python'] == 'true', 'Python feature missing')
            check('io.notty.feature.node' not in records['zig']['Config']['Labels'], 'A sibling inherited unrelated features')
            old_python = records['python']['Id']
            (workspace / 'Dockerfile.python').write_text('ARG BASE_IMAGE\nFROM ${BASE_IMAGE}\nCOPY missing-fixture /missing\n')
            try:
                builder.execute(value, 'python', workspace)
            except ValueError:
                pass
            else:
                raise RuntimeError('The intentionally invalid build unexpectedly succeeded')
            check(builder.inspect(tags[2])['Id'] == old_python, 'A failed build replaced the prior output tag')
            print('PASS: branching inheritance, reusable tags, exact parents, and failed-build preservation.')
    finally:
        subprocess.run(['docker', 'image', 'rm', '--', *reversed(tags)], capture_output=True, check=False)


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        print(f'nosh image graph smoke: {error}', file=sys.stderr)
        raise SystemExit(1)
