"""Portable Setup settings and CI execution using the normal BUILD planner."""
import copy
import json
import os
from pathlib import Path
import subprocess

from nosh.setup import actions, host, model, policy_library as library, state, workflow

KIND = 'NoshSetupSettings'
MAX_BYTES = 32 * 1024 * 1024


def references(document):
    return [reference for workload in document['workloads'].values()
            for reference in workload['policyInputs'] if reference['type'] == 'net']


def portable(document, *, policy_library=None):
    project = model.validate_document(document)
    project['revision'] = 1
    for workload in project['workloads'].values():
        workload['agentState'] = []
        workload['hostMounts'] = []
        workload['networkReview'] = None
    if policy_library is None:
        policy_library = library.export_inputs(references(project))
    library.validate_export(policy_library, references(project))
    return {'kind': KIND, 'schemaVersion': 2, 'project': project,
            'policyLibrary': copy.deepcopy(policy_library)}


def read_bundle(filename, workspace):
    value = host.read_json(filename, private=False, maximum=MAX_BYTES)
    if (not isinstance(value, dict) or set(value) != {'kind', 'schemaVersion', 'project', 'policyLibrary'}
            or value['kind'] != KIND or type(value['schemaVersion']) is not int
            or value['schemaVersion'] != 2):
        raise ValueError('Expected NoshSetupSettings v2 with pinned NET inputs')
    document = model.validate_document(value['project'], workspace)
    return portable(document, policy_library=value['policyLibrary'])


def read_settings(filename, workspace):
    return read_bundle(filename, workspace)['project']


def export_settings(workspace, output):
    document = model.load_document(workspace, create=False)
    if document is None:
        raise ValueError('Configure the project with nosh setup first')
    value = portable(document)
    if len(json.dumps(value, indent=2, sort_keys=True).encode()) + 1 > MAX_BYTES:
        raise ValueError('CI configuration and NET inputs exceed the 32 MiB transfer limit')
    workflow.write_export(output, value)


def import_settings(filename, workspace, repo, *, expected_revision=None):
    bundle = read_bundle(filename, workspace)
    document = bundle['project']
    old = model.load_document(workspace, create=False)
    revision = old['revision'] if old else 0
    if expected_revision is not None and expected_revision != revision:
        raise model.RevisionConflictError(expected_revision, revision)
    state.check_source_binding(workspace, repo)
    library.import_inputs(bundle['policyLibrary'], references=references(document))
    return model.save_document(workspace, document, revision)


def ci_capture(filename, workspace, output_dir, repo):
    bundle = read_bundle(filename, workspace)
    document = bundle['project']
    workload = copy.deepcopy(document['workloads']['build'])
    from nosh.setup import image_graph
    workload = image_graph.resolve_workload(workload, document.get('imageGraph', image_graph.empty()))
    # Construct before creating output; unsupported modes fail without a run.
    commands = actions.plan_actions(repo, workspace, 'build', workload, 'build')
    output = Path(output_dir).absolute()
    if output.resolve() != output or output.exists():
        raise ValueError('CI output must be a new directory without symlinked parents')
    output.mkdir(mode=0o700)
    result = {'kind': 'NoshSetupCIResult', 'schemaVersion': 1,
              'settingsDigest': host.digest(bundle), 'startedAt': host.now(),
              'status': 'failed', 'exitCode': 1, 'approved': False, 'artifacts': []}
    try:
        with (output / 'build.log').open('x', encoding='utf-8') as log:
            os.chmod(output / 'build.log', 0o600)
            def run(argv, **kwargs):
                return subprocess.run(argv, **kwargs, stdin=subprocess.DEVNULL,
                    stdout=log, stderr=subprocess.STDOUT,
                    env={**os.environ, 'NOSH_BUILD_NONINTERACTIVE': '1'})
            result['exitCode'] = actions.run_actions(commands, workspace, run=run)
        if result['exitCode'] == 0:
            if not workload.get('containerImage', {}).get('enabled'):
                result['artifacts'] = actions.artifact_manifest(workspace, workload.get('artifactPaths', []))
            result['status'] = 'completed'
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        result['error'] = str(error)
        result['exitCode'] = 1
    except KeyboardInterrupt:
        result.update(status='interrupted', exitCode=130)
    result['finishedAt'] = host.now()
    host.write_json(output / 'result.json', result)
    print(json.dumps(result, indent=2))
    return result['exitCode']
