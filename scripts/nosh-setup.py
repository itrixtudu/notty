#!/usr/bin/env python3
"""Host CLI for Nosh project setup."""

import argparse
import copy
import json
import os
from pathlib import Path
import sys
import subprocess

SCRIPT_DIR = Path(__file__).resolve().parent
sys.dont_write_bytecode = True
sys.path.insert(0, str(SCRIPT_DIR.parent / 'lib'))
import nosh.setup.defaults as defaults
import nosh.setup.model as model
import nosh.setup.state as state
import nosh.setup.actions as actions
import nosh.setup.policy_library as library
import nosh.setup.workflow as workflow
from nosh.diagnostics import emit, LaunchDiagnostic


REPO = SCRIPT_DIR.parent
WEB_LAUNCHER = REPO / 'scripts/nosh-setup-web.py'
PHASES = ('dev', 'build', 'run')
RUNTIME_PHASES = ('dev', 'run')
MODES = ('unmanaged', 'observe', 'audit', 'enforce')
PROFILE_KINDS = ('net', 'tools', 'exec')


class SetupCliError(Exception):
    """A concise command-line error that does not need a traceback."""


def source_default_document(workspace):
    document = model.default_document(workspace)
    document["workloads"]["dev"]["image"].update(source="existing", reference="", target="")
    return document


def add_workdir(parser, default=argparse.SUPPRESS):
    parser.add_argument(
        '--workdir',
        default=default,
        metavar='PATH',
        help='project workspace (default: current directory)',
    )


def build_parser():
    parser = argparse.ArgumentParser(
        prog='nosh setup',
        description='Configure and run Nosh environments. With no subcommand, stop this workspace\'s setup service and launch it again.',
    )
    add_workdir(parser, os.getcwd())
    commands = parser.add_subparsers(dest='command')

    opened = commands.add_parser('open', help='open the localhost project setup web UI')
    add_workdir(opened)
    opened.add_argument('--no-browser', action='store_true')
    for operation in ('web-status', 'web-stop'):
        service = commands.add_parser(operation, help='inspect or stop the local setup service')
        add_workdir(service)

    commands.add_parser('rebuild', help='rebuild the setup UI image without restarting running setup sessions')

    refresh = commands.add_parser('refresh', help='refresh host and workload status')
    add_workdir(refresh)
    refresh.add_argument('--privileged', action='store_true')
    settings = commands.add_parser('settings', help='import or export portable project settings')
    setting_commands = settings.add_subparsers(dest='settings_command', required=True)
    for operation in ('import', 'export'):
        sub = setting_commands.add_parser(operation)
        add_workdir(sub)
        sub.add_argument('--profile' if operation == 'import' else '--output', required=True, type=Path)
    ci = commands.add_parser('ci', help='execute BUILD from portable Setup settings')
    add_workdir(ci)
    ci.add_argument('--profile', required=True, type=Path)
    ci.add_argument('--output-dir', required=True, type=Path)

    adoption = commands.add_parser('adopt-source', help='explicitly bind this project to the active Nosh installation')
    add_workdir(adoption)

    status = commands.add_parser('status', help='show the saved project setup')
    add_workdir(status)
    status.add_argument('--json', action='store_true', help='emit machine-readable status')

    build = commands.add_parser('build', help='build an image or execute the BUILD workload command')
    build.add_argument('phase', choices=PHASES)
    build.add_argument('--mode', choices=MODES, help='override the saved mode for this invocation')
    add_workdir(build)

    compose = commands.add_parser('compose', help='prepare the selected environment image without running its command')
    compose.add_argument('phase', choices=PHASES)
    add_workdir(compose)

    start = commands.add_parser('start', help='start a runtime workload')
    start.add_argument('phase', choices=RUNTIME_PHASES)
    start.add_argument('--mode', choices=MODES, help='override the saved mode for this invocation')
    start.add_argument('--shell', action='store_true', help='open Bash for this DEV session')
    start.add_argument('--http-inspection', choices=('none', 'mitmproxy', 'burp'),
                       help='set the HTTP inspection provider for this start')
    start.add_argument('--inspection-failure-mode', choices=('best-effort', 'required'),
                       help='continue or stop the workload if HTTP inspection fails')
    start.add_argument('--attach-only', action='store_true', help=argparse.SUPPRESS)
    add_workdir(start)

    profile = commands.add_parser('profile', help='capture policy evidence for a workload')
    profile.add_argument('phase', choices=PHASES)
    profile.add_argument('--kind', required=True, choices=PROFILE_KINDS,
                         help='evidence kind to capture')
    profile.add_argument('--duration', type=int, help='headless runtime capture in seconds (1..86400)')
    profile.add_argument('--http-capture', choices=('none', 'mitmproxy', 'burp'),
                         help='override saved HTTP(S) capture for this net/exec profile')
    add_workdir(profile)

    export = commands.add_parser('export', help='export pinned images, policies, and artifact digests for CI review')
    export.add_argument('--output', required=True, type=Path)
    add_workdir(export)

    review = commands.add_parser('review', help='review an exact learned runtime revision')
    review.add_argument('phase', choices=RUNTIME_PHASES)
    review.add_argument('--revision', required=True)
    add_workdir(review)
    activate = commands.add_parser('activate', help='activate an explicitly reviewed network decision')
    activate.add_argument('phase', choices=RUNTIME_PHASES)
    activate.add_argument('--review', required=True, type=Path)
    activate.add_argument('--decision-digest', required=True)
    activate.add_argument('--yes', action='store_true')
    add_workdir(activate)

    policies = commands.add_parser('policies', help='manage reusable NET review inputs')
    add_workdir(policies)
    policy_commands = policies.add_subparsers(dest='policy_command', required=True)
    listing = policy_commands.add_parser('list', help='list exact named revisions')
    add_workdir(listing)
    imported = policy_commands.add_parser('import', help='import NET input or captured network observations')
    imported.add_argument('file', type=Path)
    imported.add_argument('--name')
    imported.add_argument('--revision')
    imported.add_argument('--kind', choices=('image-build', 'agent-runtime', 'mcp-runtime', 'dev-runtime', 'build-runtime', 'run-runtime'), default='dev-runtime')
    imported.add_argument('--include', action='append', default=[], metavar='NAME@REVISION')
    add_workdir(imported)
    for action in ('attach', 'detach', 'compose'):
        command = policy_commands.add_parser(action)
        command.add_argument('phase', choices=PHASES)
        if action != 'compose':
            command.add_argument('--name', required=True)
            command.add_argument('--revision', required=True)
        add_workdir(command)
    mcp = policy_commands.add_parser('mcp', help='create opt-in internal MCP review inputs; publishes no ports')
    mcp.add_argument('--name', default='NOSH-DEV-MCP-NET')
    mcp.add_argument('--revision', required=True)
    mcp.add_argument('--collab', action='store_true')
    mcp.add_argument('--notty', action='store_true')
    mcp.add_argument('--destination', default='127.0.0.1')
    mcp.add_argument('--topology', choices=('same-container', 'container', 'host', 'external'), default='same-container')
    mcp.add_argument('--direction', choices=('egress', 'ingress'), default='egress')
    add_workdir(mcp)
    return parser


def resolve_workspace(value):
    workspace = Path(value).expanduser().resolve()
    if not workspace.is_dir():
        raise SetupCliError(f'workspace directory does not exist: {workspace}')
    return workspace


def ensure_source_binding(workspace):
    try:
        return state.check_source_binding(workspace, REPO)
    except state.SourceBindingMismatch as error:
        if not (sys.stdin.isatty() and sys.stderr.isatty()):
            raise
        status = error.status
        print('nosh setup: Setup source or workspace identity changed.', file=sys.stderr)
        for key, label in (('source', 'Source'), ('workspace', 'Workspace')):
            previous, current = status['bound'][key], status[key]
            if previous != current:
                print(f'  {label}: {json.dumps(previous.get("path"))} -> {json.dumps(current["path"])}',
                      file=sys.stderr)
                if previous.get('path') == current['path']:
                    print('    Directory identity or source kind changed.', file=sys.stderr)
        print('Nosh remembers which source and workspace directories you approved. Even when the paths\n'
              'are unchanged, replacing or restoring a directory, changing its filesystem, or switching\n'
              'between installed and development sources can change that identity. This check asks\n'
              'you to confirm that setup is still using the directories you intended.\n'
              'Yes saves the current identities and continues; no stops setup so you can check them.\n'
              'If this change was expected, yes is the usual choice.', file=sys.stderr)
        print('Adopt this source and workspace and continue? [y/N]: ', end='', file=sys.stderr, flush=True)
        try:
            answer = sys.stdin.readline().strip().lower()
        except (EOFError, KeyboardInterrupt):
            print(file=sys.stderr)
            answer = ''
        if answer not in ('y', 'yes'):
            raise SetupCliError(f'Source adoption cancelled. {error}') from None
        adopted = state.check_source_binding(workspace, REPO, adopt=True, expected=status)
        print(f'Project source adopted: {REPO}', file=sys.stderr)
        return adopted


def status_payload(workspace):
    document = model.load_document(workspace, create=False)
    configured = document is not None
    if document is None:
        document = source_default_document(workspace)
    else:
        document = model.validate_document(document, workspace, compatibility=False)
    return {
        'effectiveDevImage': defaults.image_selection(document['workloads']['dev'], document.get('imageGraph')),
        'configured': configured,
        'path': str(model.document_path(workspace)),
        'document': document,
        'compatibility': model.compatibility_diagnostics(document, workspace),
        'sourceBinding': state.source_binding_status(workspace, REPO),
        'controls': {
            phase: ('Upstream-managed / not requested' if workload['mode'] == 'unmanaged'
                    else 'Requested mode only; live enforcement is not verified by setup')
            for phase, workload in document['workloads'].items()
        },
    }


def print_status(payload):
    document = payload['document']
    state = 'configured' if payload['configured'] else 'not configured'
    print(f"Setup: {state}")
    print(f"Configuration: {payload['path']}")
    print(f"Revision: {document['revision']}")
    print(f"Source binding: {payload['sourceBinding']['status']} ({REPO})")
    for phase in PHASES:
        workload = document['workloads'][phase]
        image = workload['image']
        reference = image.get('reference') or image.get('dockerfile') or 'not selected'
        print(f"{phase}: mode={workload['mode']} image={reference}")
        print(f"  HTTP(S) profiling: {workload['httpCapture']}")
        if phase in RUNTIME_PHASES:
            inspection = workload['runtimeHttpInspection']
            print(f"  Runtime HTTP inspection: {inspection['provider']} ({inspection['failureMode']})")
        output = workload.get('containerImage')
        if output and output['enabled']:
            print(f"  Container image output: backend={output['backend']} format={output['format']} "
                  f"context={output['context']} dockerfile={output['dockerfile']} network={output['network']}")
        print(f"  Controls: {payload['controls'][phase]}")


def open_web(workspace, *, no_browser=False, operation=None):
    # Opening the browser does not save settings or adopt a changed source.
    arguments = [sys.executable, '-I', '-S', str(WEB_LAUNCHER), '--workdir', str(workspace)]
    if no_browser:
        arguments.append('--no-browser')
    if operation:
        arguments.append('--' + operation)
    try:
        os.execv(sys.executable, arguments)
    except OSError as error:
        raise SetupCliError(f'cannot launch setup web service: {error.strerror}') from error


def load_workload(workspace, phase, mode_override=None):
    document = model.load_document(workspace, create=False)
    if document is None:
        if phase != 'dev':
            raise SetupCliError('Configure the project with nosh setup first')
        document = source_default_document(workspace)
    document = model.validate_document(document, workspace, compatibility=False)
    expected_revision = os.environ.get('NOSH_SETUP_EXPECTED_REVISION')
    if expected_revision is not None and str(document['revision']) != expected_revision:
        raise SetupCliError('project settings changed before execution; reload setup and retry')
    ensure_source_binding(workspace)
    workload = copy.deepcopy(document['workloads'][phase])
    from nosh.setup import image_graph
    workload = image_graph.resolve_workload(workload, document.get('imageGraph', image_graph.empty()))
    if phase == 'dev':
        from nosh.setup.defaults import resolve_image
        workload = resolve_image(workload)
    if mode_override is not None:
        workload['mode'] = mode_override
    validate_mode(phase, workload['mode'])
    model.validate_workload_for_execution(workspace, phase, workload, document.get('imageGraph'))
    return workload


def validate_mode(phase, mode):
    allowed = MODES if phase in RUNTIME_PHASES else MODES[:2]
    if mode not in allowed:
        choices = ', '.join(allowed)
        raise SetupCliError(f'{phase} mode must be one of: {choices}')


def planned_commands(command, workspace, phase, mode_override=None, kind=None, duration=None, shell=False, attach_only=False, http_capture=None,
                     http_inspection=None, inspection_failure_mode=None):
    if command == 'build' and phase != 'build' and mode_override is not None:
        raise SetupCliError('--mode on build is available only for the build workload')
    if mode_override is not None:
        validate_mode(phase, mode_override)
    workload = load_workload(workspace, phase, mode_override)
    if http_inspection is not None or inspection_failure_mode is not None:
        if command != 'start' or phase not in RUNTIME_PHASES:
            raise SetupCliError('HTTP inspection overrides require a DEV or RUN start')
        from nosh.inspection import normalize
        inspection = dict(workload.get('runtimeHttpInspection', {}))
        if http_inspection is not None:
            inspection['provider'] = http_inspection
        if inspection_failure_mode is not None:
            inspection['failureMode'] = inspection_failure_mode
        workload['runtimeHttpInspection'] = normalize(inspection)
    if http_capture is not None:
        if command != 'profile' or kind == 'tools' or http_capture not in ('none', 'mitmproxy', 'burp'):
            raise SetupCliError('--http-capture requires net/exec profiling and none, mitmproxy, or burp')
        workload['httpCapture'] = http_capture
    if duration is not None:
        if command != 'profile' or phase == 'build' or kind == 'tools' or not 1 <= duration <= 86400:
            raise SetupCliError('--duration requires runtime net/exec profiling, from 1 to 86400 seconds')
        workload['_observationSeconds'] = duration
    if command == 'profile' and kind == 'tools':
        if phase != 'dev':
            raise SetupCliError('agent tool history is available only for DEV')
        return ([str(REPO / 'scripts/nosh.sh'), 'tools', 'init', '--workdir', str(workspace),
                 '--scope', 'repo', '--no-prompt'],), workload
    # Kernel executable inventory is collected alongside runtime network
    # observation. It does not grant or deny executable permission.
    if command == 'profile' and kind == 'exec' and phase == 'build':
        raise SetupCliError('BUILD executable profiling is not available through setup yet')
    if command == 'profile':
        if workload['mode'] == 'enforce':
            raise SetupCliError('Profiling with enforcement is not currently implemented.')
        workload['mode'] = 'observe'
    if command not in ('compose', 'build', 'start', 'profile'):
        raise SetupCliError(f'unsupported command: {command}')
    return actions.plan_actions(REPO, workspace, phase, workload, command,
                                shell=shell, attach_only=attach_only), workload


def main(argv=None):
    args = build_parser().parse_args(argv)
    command = args.command or 'open'
    if command == 'rebuild':
        return subprocess.run(['bash', str(REPO / 'scripts/build-nosh-setup.sh')], check=False).returncode
    workspace = resolve_workspace(args.workdir)
    if command in ('open', 'web-status', 'web-stop'):
        open_web(workspace, no_browser=getattr(args, 'no_browser', False),
                 operation='restart' if args.command is None else
                 {'web-status': 'status', 'web-stop': 'stop'}.get(command))
        return 0
    if command == 'refresh':
        from nosh.setup import host
        host.refresh(*host.open_profile(workspace, create=True), privileged=args.privileged)
        return 0
    if command in ('settings', 'ci'):
        from nosh.setup import portable
        if command == 'ci':
            return portable.ci_capture(args.profile, workspace, args.output_dir, REPO)
        if args.settings_command == 'export':
            portable.export_settings(workspace, args.output)
        else:
            ensure_source_binding(workspace)
            portable.import_settings(args.profile, workspace, REPO)
        return 0
    if command == 'adopt-source':
        state.check_source_binding(workspace, REPO, adopt=True)
        print(f'Project source adopted: {REPO}')
        return 0
    if command == 'status':
        payload = status_payload(workspace)
        if args.json:
            json.dump(payload, sys.stdout, sort_keys=True, separators=(',', ':'))
            sys.stdout.write('\n')
        else:
            print_status(payload)
        return 0
    if command == 'policies':
        operation = args.policy_command
        if operation == 'list':
            value = library.list_inputs()
        elif operation == 'import':
            value = workflow.import_network(args.file, name=args.name, revision=args.revision, kind=args.kind,
                                            includes=workflow.selected_includes(args.include))
        elif operation == 'mcp':
            value = library.put(workflow.mcp_input(args.name, args.revision, collab=args.collab,
                notty=args.notty, destination=args.destination, topology=args.topology, direction=args.direction))
        else:
            document = model.load_document(workspace, create=False)
            if document is None:
                raise SetupCliError('configure the project with nosh setup first')
            if operation == 'compose':
                value = library.compose(document['workloads'][args.phase]['policyInputs'])
            else:
                ensure_source_binding(workspace)
                reference = workflow.find_input(args.name, args.revision)
                if operation == 'attach':
                    value = workflow.attach_input(workspace, args.phase, reference)
                else:
                    inputs = document['workloads'][args.phase]['policyInputs']
                    inputs[:] = [ref for ref in inputs if ref != reference]
                    value = model.save_document(workspace, document, document['revision'])
        print(json.dumps(value, indent=2, sort_keys=True))
        return 0
    if command == 'export':
        ensure_source_binding(workspace)
        workflow.write_export(args.output, workflow.export_composition(workspace, REPO))
        print(f'Exported review-only CI composition: {args.output}')
        return 0
    if command == 'review':
        workload = load_workload(workspace, args.phase)
        return subprocess.run(workflow.review_command(REPO, workspace, args.phase, args.revision,
                              workload['image']['reference']), check=False).returncode
    if command == 'activate':
        ensure_source_binding(workspace)
        return workflow.activate_review(REPO, workspace, args.phase, args.review, args.decision_digest, yes=args.yes)
    commands, workload = planned_commands(
        command, workspace, args.phase,
        getattr(args, 'mode', None), getattr(args, 'kind', None),
        getattr(args, 'duration', None),
        shell=getattr(args, 'shell', False),
        attach_only=getattr(args, 'attach_only', False),
        http_capture=getattr(args, 'http_capture', None),
        http_inspection=getattr(args, 'http_inspection', None),
        inspection_failure_mode=getattr(args, 'inspection_failure_mode', None),
    )
    result = actions.run_actions(commands, workspace)
    if (result == 0 and command == 'build' and args.phase == 'build'
            and not workload.get('containerImage', {}).get('enabled')):
        artifacts = actions.artifact_manifest(workspace, workload.get('artifactPaths', []))
        if artifacts:
            print(json.dumps({'artifacts': artifacts}, sort_keys=True))
    return result


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        emit(LaunchDiagnostic('Setup action interrupted',
                              found=('Received Ctrl+C; final container state has not been verified.',),
                              why='The caller stopped waiting for this action.',
                              next_steps=('Run docker ps -a to check whether a container was created before retrying.',),
                              expected='The previous launch state is known before another attempt.'), operation='setup')
        raise SystemExit(130)
    except (SetupCliError, ValueError, OSError, subprocess.SubprocessError) as error:
        emit(error, operation='setup', next_steps=('Run nosh status --no-prompt in this workspace to inspect the selected configuration.',))
        raise SystemExit(2)
