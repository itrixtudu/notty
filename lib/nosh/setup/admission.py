"""Guard availability and reviewed-policy recovery for setup workload startup.

Status is a preflight only. The launcher and Guard still verify admission on
every run; a local selection or a successful status read grants no authority.
"""

import copy
import hashlib
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys

from nosh.policy.manager import private_json
from nosh.setup import docker, model, workflow


def guard_command(repo, *, run):
    result = run(['bash', str(Path(repo) / 'scripts/install-nosh-launchers.sh'), '--check-json'],
                 capture_output=True, text=True, check=False)
    if result.returncode not in (0, 1):
        raise ValueError('Cannot verify the Guard installation; run nosh install and retry')
    report = json.loads(result.stdout)
    prefix = report.get('guardPrefix') if isinstance(report, dict) else None
    if (not isinstance(report, dict) or report.get('guardReady') is not True or not isinstance(prefix, str)
            or not Path(prefix).is_absolute()):
        raise ValueError('Guard is not installed or ready; run nosh install before starting with enforcement')
    command = [str(Path(prefix) / 'bin/nosh-guard')]
    return command if os.geteuid() == 0 else ['sudo', '--', *command]


def deployment_status(command, workspace, phase, *, run, role=None):
    result = run([*command, 'ebpf', 'status', '--workload', phase,
                  *(['--role', role] if role else []),
                  '--workdir', str(workspace), '--json'],
                 stdout=subprocess.PIPE, text=True, check=False)
    if result.returncode:
        raise ValueError('Guard policy status check failed; repair Guard before retrying')
    value = json.loads(result.stdout)
    if (not isinstance(value, dict) or value.get('kind') != 'NoshGuardEbpfActivationStatus'
            or value.get('schemaVersion') != 1 or 'activation' not in value
            or (value['activation'] is not None and not isinstance(value['activation'], dict))):
        raise ValueError('Guard returned an invalid policy status; repair Guard before retrying')
    return value['activation']


def matches(active, review, workspace, image):
    info = workspace.stat()
    return (active is not None
            and active.get('leafBundleDigest') == review['deploymentDigest']
            and active.get('learnRevision') == review['revision']
            and active.get('imageDigest') == image
            and active.get('workspaceKey') == hashlib.sha256(str(workspace).encode()).hexdigest()
            and active.get('workspaceIdentity') == {
                'canonicalPath': str(workspace), 'dev': str(info.st_dev), 'ino': str(info.st_ino)})


def verify_service_role(guard, active, workspace, phase, *, run):
    binding = active.get('roleBinding') or {}
    if (binding.get('role') != 'workload'
            or not isinstance(binding.get('pairDigest'), str)
            or not workflow.DIGEST.fullmatch(binding['pairDigest'])):
        raise ValueError('The workload policy does not authorize the selected service pair; learn and review both roles')
    companion = deployment_status(guard, workspace, phase, run=run, role='service')
    service_image = workflow.inspect_image(os.environ.get('NOSH_SERVICE_IMAGE') or 'nosh-service:latest', run=run)['imageId']
    if (not companion or companion.get('roleBinding') != {'role': 'service', 'pairDigest': binding['pairDigest']}
            or companion.get('imageDigest') != service_image
            or companion.get('workspaceKey') != active.get('workspaceKey')
            or companion.get('workspaceIdentity') != active.get('workspaceIdentity')):
        raise ValueError('Guard needs the matching service-role policy for this image and workspace. '
                         'Review it with nosh net review --role service, then apply that saved review before starting')


def start(repo, workspace, phase, workload, *, run=subprocess.run, ask=input, interactive=None):
    from nosh.setup.defaults import resolve_image
    workload = resolve_image(workload) if phase == 'dev' else copy.deepcopy(workload)
    # Validate all launch options before inspecting privileged state or asking
    # to activate anything. Never fall back to another execution mode.
    if phase not in ('dev', 'run') or workload.get('mode') != 'enforce':
        raise ValueError('Guard recovery requires an enforced DEV or RUN workload')
    command = docker.action_argv(repo, workspace, phase, workload, 'start')
    guard = guard_command(repo, run=run)
    image = workflow.inspect_image(workload['image']['reference'], run=run)['imageId']
    paired = any(name in ('collab', 'notty-mcp') for name in workload['image'].get('features', []))
    primary_role = 'workload' if paired else None
    active = deployment_status(guard, workspace, phase, run=run, role=primary_role)
    review = workload['networkReview']
    if active is not None and not matches(active, review, workspace, image):
        raise ValueError('Guard has a different policy, image, or workspace binding. '
                         'Review and activate the intended policy in nosh setup before starting')
    if active is None:
        if interactive is None:
            interactive = sys.stdin.isatty() and sys.stderr.isatty()
        guidance = (f'nosh setup activate {phase} --workdir {shlex.quote(str(workspace))} '
                    '--review SESSION --decision-digest SHA256')
        if not interactive:
            raise ValueError('The selected policy is missing from Guard. Activate the saved review first: ' + guidance)
        print(f'Guard has no active {phase.upper()} policy for this workspace.\n'
              f'Selected revision: {review["revision"]}\n'
              f'Deployment: {review["deploymentDigest"]}\n'
              'Recovery uses your saved review and rechecks its workspace, image, and policy inputs.\n'
              'After a full purge, missing signing setup or trusted captures must be recreated.', file=sys.stderr)
        if ask('Install and activate this project’s reviewed policy in Guard? [y/N]: ').strip().lower() not in ('y', 'yes'):
            raise ValueError('Policy activation declined; enforcement remains selected')
        session_path = ask('Saved review session directory: ').strip()
        if not session_path:
            raise ValueError('No saved review selected; open Policies in nosh setup to review again')
        session = Path(session_path).expanduser().resolve(strict=True)
        metadata, _ = workflow.read_json(session / 'runtime/review-session.json')
        if (not isinstance(metadata, dict) or metadata.get('revision') != review['revision']
                or metadata.get('workdir') != str(workspace) or metadata.get('imageDigest') != image):
            raise ValueError('Saved review does not match the selected revision, workspace, and image; review again')
        # An applied receipt is only a hint for the decision digest. Activation
        # revalidates the review, source inventory, signatures, and Guard trust.
        digest = None
        try:
            applied = private_json(session / 'decisions/applied.json')
            if (applied.get('leafBundleDigest') == review['deploymentDigest']
                    and applied.get('learnRevision') == review['revision']
                    and applied.get('imageDigest') == image):
                digest = applied.get('decisionDigest')
        except (OSError, ValueError):
            pass
        if not isinstance(digest, str) or not workflow.DIGEST.fullmatch(digest):
            digest = ask('Saved decision digest (sha256:…): ').strip()
        document = model.load_document(workspace, create=False)
        selected = {key: value for key, value in workload.items() if not key.startswith('_')}
        saved = document['workloads'][phase] if document else None
        if saved is not None and saved['image']['source'] == 'managed':
            from nosh.setup.image_graph import resolve_workload
            saved = {key: value for key, value in resolve_workload(saved, document['imageGraph']).items()
                     if not key.startswith('_')}
        if saved is not None and phase == 'dev':
            saved = resolve_image(saved)
        if saved is None or {**saved, 'mode': workload['mode']} != selected:
            raise ValueError('Project settings changed; restart the workload from the current setup')
        # Keep apply's concrete projected-policy confirmation: the preliminary
        # offer is not approval of a different or newly projected policy.
        result = workflow.activate_review(repo, workspace, phase, session, digest, run=run)
        if result:
            raise ValueError('Policy activation failed. Restore signing setup and trusted captures, '
                             'or profile and review again in nosh setup')
        updated = model.load_document(workspace, create=False)
        current = updated['workloads'][phase] if updated else None
        if current is not None and current['image']['source'] == 'managed':
            from nosh.setup.image_graph import resolve_workload
            current = {key: value for key, value in resolve_workload(current, updated['imageGraph']).items()
                       if not key.startswith('_')}
        if current is not None and phase == 'dev':
            current = resolve_image(current)
        if (current is None or current['mode'] != document['workloads'][phase]['mode']
                or {**current, 'networkReview': review, 'mode': workload['mode']} != selected):
            raise ValueError('Project settings changed during activation; restart from the current setup')
        workload['networkReview'] = current['networkReview']
        active = deployment_status(guard, workspace, phase, run=run, role=primary_role)
        if not matches(active, workload['networkReview'], workspace, image):
            raise ValueError('Guard did not confirm the selected deployment after activation; inspect nosh setup')
        command = docker.action_argv(repo, workspace, phase, workload, 'start')
    if paired:
        verify_service_role(guard, active, workspace, phase, run=run)
    from nosh.setup.actions import run_launch
    return run_launch(command, workspace, run=run, operation='Guarded startup').returncode
