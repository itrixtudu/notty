"""Reusable image graph planning, feature evidence, and publication contracts."""
import copy
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'lib'))
from nosh.setup import actions, docker, image_graph as graph, image_graph_build as builder, model, portable, web_backend


def existing(identifier='base', tag='fixture:base'):
    return {'id': identifier, 'label': identifier, 'kind': 'existing', 'tag': tag}


def extension(identifier, parent='base', filename='Dockerfile'):
    return {'id': identifier, 'label': identifier, 'kind': 'dockerfile', 'tag': f'fixture:{identifier}',
            'parentId': parent, 'baseArg': 'BASE_IMAGE', 'dockerfile': filename, 'context': '.', 'target': ''}


def local(tag, labels, letter='a'):
    return docker.LocalImage(tag, 'sha256:' + letter * 64, (tag,), labels, 'compatible', '')


class FakeDocker:
    """Fake Docker's identity and tag boundary; builds never execute instructions."""
    def __init__(self):
        self.calls, self.builds, self.published = [], [], []
        self.records = {'fixture:base': {'Id': 'sha256:' + 'a' * 64, 'Config': {
            'User': 'developer', 'Labels': {docker.RUNNER_ABI_LABEL: '1', 'io.notty.feature.node': 'true'}}}}
        self.fail_at = None
        self.interrupt_at = None

    def __call__(self, argv, **kwargs):
        self.calls.append(argv)
        if argv[:3] == ['docker', 'image', 'ls']:
            tag = argv[-1].removeprefix('reference=')
            record = self.records.get(tag)
            return subprocess.CompletedProcess(argv, 0, record['Id'] if record else '', '')
        if argv[:3] == ['docker', 'image', 'inspect']:
            value = self.records.get(argv[-1])
            return subprocess.CompletedProcess(argv, 0 if value else 1, json.dumps(value) if value else '', 'missing' if not value else '')
        if argv[:3] == ['docker', 'image', 'tag']:
            identity, tag = argv[-2:]
            record = next(record for record in self.records.values() if record['Id'] == identity)
            self.records[tag] = copy.deepcopy(record)
            if tag.startswith('fixture:'):
                self.published.append(tag)
            return subprocess.CompletedProcess(argv, 0)
        if argv[:3] == ['docker', 'image', 'rm']:
            self.records.pop(argv[-1], None)
            return subprocess.CompletedProcess(argv, 0)
        if argv[:3] == ['docker', 'buildx', 'build']:
            output = argv[argv.index('--tag') + 1]
            self.builds.append(output)
            if len(self.builds) == self.interrupt_at:
                raise KeyboardInterrupt()
            if len(self.builds) == self.fail_at:
                return subprocess.CompletedProcess(argv, 19)
            label = argv[argv.index('--label') + 1]
            name, _, value = label.partition('=')
            stamp = json.loads(value)
            parent = next(record for record in self.records.values() if record['Id'] == stamp['parentImageId'])
            labels = {**parent['Config']['Labels'], **{'io.notty.feature.' + key: value for key, value in stamp['features'].items()}, name: value}
            self.records[output] = {'Id': 'sha256:' + f'{len(self.builds) + 10:064x}',
                                    'Config': {'User': 'developer', 'Labels': labels}}
            return subprocess.CompletedProcess(argv, 0)
        raise AssertionError(f'Unexpected Docker action: {argv}')


class ImageGraphTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.workspace = Path(temporary.name)
        self.source = self.workspace / 'Dockerfile'
        self.source.write_text('ARG BASE_IMAGE\nFROM ${BASE_IMAGE} AS development\nLABEL io.notty.feature.python="true"\n')
        self.graph = {'version': 1, 'nodes': [existing(), extension('python'), extension('child', 'python'), extension('sibling')]}

    def test_graph_validation_and_branch_order(self):
        value = graph.validate(self.graph, self.workspace)
        self.assertEqual(value, self.graph)
        nodes = {node['id']: node for node in value['nodes']}
        self.assertEqual([node['id'] for node in graph.lineage(nodes, 'child')], ['base', 'python', 'child'])
        for change, message in (
            (lambda nodes: nodes[1].update(parentId='child'), 'cycle'),
            (lambda nodes: nodes[1].update(parentId='absent'), 'missing'),
            (lambda nodes: nodes[1].update(tag='fixture:base'), 'Duplicate'),
            (lambda nodes: nodes[1].update(dockerfile='../Dockerfile'), 'relative'),
            (lambda nodes: nodes[1].update(baseArg='BASE; echo broken'), 'argument'),
            (lambda nodes: nodes[1].update(id='base'), 'unique'),
        ):
            value = copy.deepcopy(self.graph)
            change(value['nodes'])
            with self.subTest(message=message), self.assertRaisesRegex(ValueError, message):
                graph.validate(value, self.workspace)
        self.graph['nodes'][0]['tag'] = 'base'
        self.graph['nodes'][1]['tag'] = 'base:latest'
        with self.assertRaisesRegex(ValueError, 'Duplicate'):
            graph.validate(self.graph)

    def test_symlinked_context_and_dockerfile_are_rejected(self):
        (self.workspace / 'linked').symlink_to(self.workspace, target_is_directory=True)
        self.graph['nodes'][1]['dockerfile'] = 'linked/Dockerfile'
        with self.assertRaisesRegex(ValueError, 'symlink'):
            graph.validate(self.graph, self.workspace)

    def test_feature_evidence_and_unknown_ancestry(self):
        self.source.write_text('ARG BASE_IMAGE\nFROM ${BASE_IMAGE}\n'
                               'LABEL io.notty.feature.node="false" io.notty.feature.zig="0.17.0"\n')
        images = [local('fixture:base', {'io.notty.feature.node': 'true', 'io.notty.feature.zig': '0.16.0'})]
        result = graph.preview(self.graph, self.workspace, images=images)['nodes']
        self.assertEqual(result[0]['ancestry'], 'unknown')
        child = result[1]
        self.assertEqual(child['features'], {'zig': '0.17.0'})
        self.assertEqual(child['overridden'], {'zig': '0.17.0'})
        self.assertEqual(child['disabled'], {'node': 'false'})
        self.assertEqual(child['added'], {})
        unknown = graph.preview({'version': 1, 'nodes': [existing()]}, self.workspace)['nodes'][0]
        self.assertEqual(unknown['featureKnowledge'], 'unknown')
        self.assertEqual(unknown['status'], 'Missing local image')

    def test_target_ancestry_ignores_copy_and_heredoc_features(self):
        source = ('ARG BASE_IMAGE=fixture:base\nFROM ${BASE_IMAGE} AS base\n'
                  'LABEL io.notty.feature.node="true"\n'
                  'RUN <<EOF\nFROM unrelated\nLABEL io.notty.feature.fake=true\nEOF\n'
                  'FROM base AS dev\nLABEL io.notty.feature.python=true\n'
                  'FROM scratch AS artifact\nCOPY --from=dev /app /app\n')
        dev = graph.analyze(source, 'dev')
        self.assertEqual(dev['baseArgs'], ['BASE_IMAGE'])
        self.assertEqual(graph.features_from_labels(dev['labels']), {'node': 'true', 'python': 'true'})
        artifact = graph.analyze(source, 'artifact')
        self.assertEqual(artifact['labels'], {})
        self.assertEqual(artifact['base'], 'scratch')
        self.assertEqual(artifact['externalBases'], ['fixture:base', 'scratch'])
        with self.assertRaisesRegex(ValueError, 'Unknown'):
            graph.analyze(source, 'absent')

    def test_custom_parent_must_parameterize_selected_stage(self):
        self.source.write_text('ARG BASE_IMAGE=fixture:base\nFROM ${BASE_IMAGE} AS builder\nFROM scratch AS result\n')
        node = self.graph['nodes'][1]
        with self.assertRaisesRegex(ValueError, 'selected target ancestry'):
            graph.inspect_declaration(node, self.workspace, ROOT)
        node['target'] = 'builder'
        self.assertEqual(graph.inspect_declaration(node, self.workspace, ROOT)['baseArgs'], ['BASE_IMAGE'])
        self.source.write_text('FROM fixture:base\n')
        with self.assertRaises(ValueError):
            graph.inspect_declaration(node, self.workspace, ROOT)

    def test_model_roundtrip_uses_node_references_and_revision_conflicts(self):
        document = model.default_document(self.workspace)
        document['imageGraph'] = self.graph
        document['workloads']['dev']['image'] = {'source': 'managed', 'nodeId': 'child'}
        saved = model.save_document(self.workspace, document, 0)
        loaded = model.load_document(self.workspace)
        self.assertEqual(loaded, saved)
        self.assertEqual(loaded['workloads']['dev']['image'], {'source': 'managed', 'nodeId': 'child'})
        self.assertEqual(model.to_ref(loaded).as_dict(), loaded)
        self.assertEqual(loaded['imageGraph'], self.graph)
        with self.assertRaises(model.RevisionConflictError):
            model.save_document(self.workspace, document, 0)
        document['imageGraph']['nodes'] = [existing()]
        with self.assertRaisesRegex(model.DocumentValidationError, 'nodeId'):
            model.validate_document(document, self.workspace)

    def test_saved_positions_preserve_fingerprints_and_compose_command(self):
        positions = {'base': {'x': -152.25, 'y': 0}, 'child': {'x': 101, 'y': 42.5}}
        document = model.default_document(self.workspace)
        document['imageGraph'] = {**self.graph, 'positions': positions}
        workload = document['workloads']['build']
        workload['image'] = {'source': 'managed', 'nodeId': 'child'}
        model.save_document(self.workspace, document, 0)
        loaded = model.load_document(self.workspace)['imageGraph']
        self.assertEqual(loaded, {**self.graph, 'positions': positions})

        original = graph.preview(self.graph, self.workspace)['nodes']
        moved = graph.preview(loaded, self.workspace)['nodes']
        self.assertEqual([node['fingerprint'] for node in moved], [node['fingerprint'] for node in original])
        original_workload = graph.resolve_workload(workload, self.graph)
        moved_workload = graph.resolve_workload(workload, loaded)
        self.assertEqual(actions.plan_actions(ROOT, self.workspace, 'build', moved_workload, 'compose'),
                         actions.plan_actions(ROOT, self.workspace, 'build', original_workload, 'compose'))

    def test_positions_require_known_nodes_and_finite_xy(self):
        self.assertEqual(graph.validate({**self.graph, 'positions': {}})['positions'], {})
        invalid_positions = [None, [], {'unknown': {'x': 1, 'y': 1}}, {'base': []},
                             {'base': {'x': 1}}, {'base': {'x': 1, 'y': 2, 'z': 3}}]
        invalid_coordinates = (True, None, '1', float('nan'), float('inf'), float('-inf'), 10 ** 1000)
        invalid_positions.extend({'base': {'x': value, 'y': 0}} for value in invalid_coordinates)
        for positions in invalid_positions:
            with self.subTest(positions=positions), self.assertRaisesRegex(ValueError, 'position'):
                graph.validate({**self.graph, 'positions': positions}, self.workspace)

    def test_portable_configuration_preserves_graph_and_assignments(self):
        document = model.default_document(self.workspace)
        document['imageGraph'] = self.graph
        document['workloads']['build']['image'] = {'source': 'managed', 'nodeId': 'child'}
        with patch.object(portable.library, 'export_inputs', return_value={'fixture': True}), \
                patch.object(portable.library, 'validate_export'):
            result = portable.portable(document)
        self.assertEqual(result['project']['imageGraph'], self.graph)
        self.assertEqual(result['project']['workloads']['build']['image']['nodeId'], 'child')

    def test_compose_and_run_resolve_the_same_graph_selection(self):
        document = model.default_document(self.workspace)
        document['imageGraph'] = self.graph
        workload = document['workloads']['build']
        workload['image'] = {'source': 'managed', 'nodeId': 'child'}
        workload['command'] = ['make']
        resolved = graph.resolve_workload(workload, self.graph)
        compose_command = actions.plan_actions(ROOT, self.workspace, 'build', resolved, 'compose')[0]
        self.assertIn(str(ROOT / 'scripts/nosh-setup-image-graph.py'), compose_command)
        self.assertEqual(json.loads(compose_command[compose_command.index('--graph-json') + 1]), self.graph)
        commands = actions.plan_actions(ROOT, self.workspace, 'build', resolved, 'build')
        self.assertEqual(commands[0], compose_command)
        self.assertIn('fixture:child', commands[1])
        self.assertEqual(commands[1][-1], 'make')
        self.assertEqual(workload['image'], {'source': 'managed', 'nodeId': 'child'})

    def test_build_pins_parents_publishes_only_branch_and_records_provenance(self):
        fake = FakeDocker()
        self.assertEqual(builder.execute(self.graph, 'child', self.workspace, run=fake), 0)
        self.assertEqual(fake.published, ['fixture:python', 'fixture:child'])
        self.assertEqual(len(fake.builds), 2)
        self.assertFalse(any(name.startswith('nosh-graph-') for name in fake.records))
        stamp = json.loads(fake.records['fixture:child']['Config']['Labels'][graph.PROVENANCE])
        self.assertEqual(stamp['parentImageId'], fake.records['fixture:python']['Id'])
        self.assertEqual(stamp['nodeId'], 'child')
        build_calls = [argv for argv in fake.calls if argv[:3] == ['docker', 'buildx', 'build']]
        for argv in build_calls:
            self.assertIn('--pull=false', argv)
            self.assertTrue(any(arg.startswith('BASE_IMAGE=nosh-graph-parent-') for arg in argv))
        images = [local(tag, record['Config']['Labels']) for tag, record in fake.records.items()]
        images = [docker.LocalImage(item.reference, fake.records[item.reference]['Id'], item.references,
                                  item.labels, item.status, item.reason) for item in images]
        self.assertEqual(graph.preview(self.graph, self.workspace, images=images)['nodes'][2]['status'], 'Built')
        self.source.write_text(self.source.read_text() + '\nLABEL io.notty.feature.node=false\n')
        self.assertEqual(graph.preview(self.graph, self.workspace, images=images)['nodes'][2]['status'], 'Definition changed')

    def test_failed_or_cancelled_build_preserves_prior_tags_and_stops_descendants(self):
        for interrupted in (False, True):
            with self.subTest(interrupted=interrupted):
                fake = FakeDocker()
                old = copy.deepcopy(fake.records['fixture:base'])
                fake.records['fixture:python'] = old
                if interrupted:
                    fake.interrupt_at = 1
                else:
                    fake.fail_at = 1
                with self.assertRaises(KeyboardInterrupt if interrupted else ValueError):
                    builder.execute(self.graph, 'child', self.workspace, run=fake)
                self.assertEqual(fake.records['fixture:python'], old)
                self.assertEqual(len(fake.builds), 1)
                self.assertEqual(fake.published, [])
                self.assertFalse(any(name.startswith('nosh-graph-') for name in fake.records))

    def test_missing_dependency_stops_before_building(self):
        fake = FakeDocker()
        fake.records.clear()
        with self.assertRaisesRegex(ValueError, 'Provide local image'):
            builder.execute(self.graph, 'child', self.workspace, run=fake)
        self.assertEqual(fake.builds, [])
        self.assertFalse(any('pull' in argv for argv in fake.calls))

    def test_other_workspace_output_is_preserved_before_any_build(self):
        fake = FakeDocker()
        fake.records['fixture:python'] = {'Id': 'sha256:' + 'b' * 64, 'Config': {
            'Labels': {graph.PROVENANCE: json.dumps({'version': 1, 'workspaceKey': 'another-workspace'})}}}
        with self.assertRaisesRegex(ValueError, 'another workspace'):
            builder.execute(self.graph, 'child', self.workspace, run=fake)
        self.assertEqual(fake.builds, [])
        self.assertEqual(fake.records['fixture:python']['Id'], 'sha256:' + 'b' * 64)

    def test_source_change_during_build_does_not_publish_output(self):
        fake = FakeDocker()
        old = copy.deepcopy(fake.records['fixture:base'])
        fake.records['fixture:python'] = old
        def run(argv, **kwargs):
            result = fake(argv, **kwargs)
            if argv[:3] == ['docker', 'buildx', 'build']:
                self.source.write_text(self.source.read_text() + '\nLABEL modified=true\n')
            return result
        with self.assertRaisesRegex(ValueError, 'changed during the build'):
            builder.execute(self.graph, 'child', self.workspace, run=run)
        self.assertEqual(fake.published, [])
        self.assertEqual(fake.records['fixture:python'], old)

    def test_bundled_feature_retains_base_user_and_version_overrides(self):
        value = {'version': 1, 'nodes': [existing(), {'id': 'node', 'kind': 'feature',
            'label': 'Node', 'feature': 'node', 'parentId': 'base', 'tag': 'fixture:node'}]}
        fake = FakeDocker()
        builder.execute(value, 'node', self.workspace, run=fake)
        command = next(argv for argv in fake.calls if argv[:3] == ['docker', 'buildx', 'build'])
        self.assertIn('USERNAME=developer', command)
        value['nodes'] += [
            {'id': 'zig', 'kind': 'feature', 'label': 'Zig', 'feature': 'zig', 'parentId': 'node', 'tag': 'fixture:zig'},
            {'id': 'zig17', 'kind': 'feature', 'label': 'Zig 17', 'feature': 'zig-0-17', 'parentId': 'zig', 'tag': 'fixture:zig17'},
        ]
        workload = model.default_document(self.workspace)['workloads']['dev']
        workload['image'] = {'source': 'managed', 'nodeId': 'zig17'}
        self.assertEqual(graph.resolve_workload(workload, value)['image']['features'], ['node', 'zig-0-17'])
        preview = graph.preview(value, self.workspace)['nodes'][-1]
        self.assertEqual(preview['overridden']['zig'], '0.17.0')

    def test_shell_text_is_not_treated_as_a_copy_dependency(self):
        result = graph.analyze('FROM scratch\nRUN echo --from=not-an-image --mount=from=also-not-an-image\n')
        self.assertEqual(result['externalBases'], ['scratch'])

    def test_removed_unused_feature_remains_editable_without_blocking_other_nodes(self):
        value = copy.deepcopy(self.graph)
        value['nodes'].append({'id': 'retired', 'kind': 'feature', 'label': 'Old tool',
            'feature': 'retired-feature', 'parentId': 'base', 'tag': 'fixture:retired'})
        document = model.default_document(self.workspace)
        document['imageGraph'] = value
        model.save_document(self.workspace, document, 0, compatibility=False)
        loaded = model.load_document(self.workspace)
        self.assertEqual(loaded['imageGraph'], value)
        issues = model.compatibility_diagnostics(loaded, self.workspace)
        self.assertIn('retired-feature', issues['nodes']['retired'][0]['message'])
        self.assertEqual(issues['workloads']['dev'], [])
        self.assertEqual(graph.preview(value, self.workspace)['nodes'][-1]['status'], 'Invalid definition')
        fake = FakeDocker()
        self.assertEqual(builder.execute(value, 'child', self.workspace, run=fake), 0)

    def test_managed_companion_services_require_recipe_ancestry_and_refuse_host_access(self):
        for feature in ('collab', 'notty-mcp'):
            value = {'version': 1, 'nodes': [
                {'id': 'base', 'kind': 'recipe', 'label': 'Base', 'tag': 'fixture:base', 'target': 'feature-base'},
                {'id': 'service', 'kind': 'feature', 'label': feature, 'tag': 'fixture:service',
                 'parentId': 'base', 'feature': feature}]}
            workload = model.default_document(self.workspace)['workloads']['dev']
            workload['image'] = {'source': 'managed', 'nodeId': 'service'}
            resolved = graph.resolve_workload(workload, value)
            resolved['networkReview'] = {'revision': 'fixture', 'deploymentDigest': 'sha256:' + 'a' * 64}
            for mode in ('unmanaged', 'observe', 'audit', 'enforce'):
                resolved['mode'] = mode
                argv = docker.action_argv(ROOT, self.workspace, 'dev', resolved, 'start')
                self.assertIn('--services', argv)
                self.assertIn(feature, argv)
            resolved['mode'] = 'unmanaged'
            for key in ('x11', 'hostIpc', 'dri'):
                with self.subTest(feature=feature, host=key), self.assertRaisesRegex(ValueError, 'Companion services cannot'):
                    docker.action_argv(ROOT, self.workspace, 'dev', {**resolved, key: True}, 'start')
            value['nodes'][0] = existing()
            resolved = graph.resolve_workload(workload, value)
            with self.assertRaisesRegex(ValueError, 'Nosh-derived'):
                docker.action_argv(ROOT, self.workspace, 'dev', resolved, 'start')

    def test_preview_api_is_read_only_and_jobs_are_typed(self):
        with patch.dict(os.environ, {'XDG_STATE_HOME': str(self.workspace / 'state'), 'XDG_CONFIG_HOME': str(self.workspace / 'config')}):
            backend = web_backend.Backend(self.workspace, repo=ROOT, state_dir=self.workspace / 'jobs')
            self.addCleanup(backend.shutdown)
            with patch.object(web_backend.shutil, 'which', return_value=None):
                result = backend.dispatch('POST', '/api/setup/image-graph', {'graph': self.graph})
            self.assertEqual(len(result['nodes']), 4)
            self.assertIn('Docker', result['imageError'])
            self.assertFalse((self.workspace / '.nosh').exists())
            document = model.default_document(self.workspace)
            document['imageGraph'] = self.graph
            model.save_document(self.workspace, document, 0)
            argv = backend._command('compose-image', 'dev', {'nodeId': 'child'})
            self.assertEqual(argv[-2:], ['--node', 'child'])
            for options in ({'nodeId': 'absent'}, {'nodeId': 'child', 'command': ['arbitrary']}):
                with self.assertRaises(ValueError):
                    backend._command('compose-image', 'dev', options)


if __name__ == '__main__':
    unittest.main()
