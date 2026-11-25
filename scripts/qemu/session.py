#!/usr/bin/env python3
"""Persistent, user-owned QEMU sessions. Host state is never copied into a disk."""
import argparse
from contextlib import ExitStack
import fcntl
import hashlib
import http.client
import importlib.util
import json
import os
from pathlib import Path
import re
import secrets
import select
import shlex
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import uuid

import harness as vm

sys.path.insert(0, str(vm.REPOSITORY / 'lib'))
from nosh import qemu_paths, qemu_cache
from nosh.qemu_tools import virtiofs_binary, verify_virtiofs
from nosh.setup.defaults import session_command
from nosh.terminal import terminal_environment
from nosh.diagnostics import LaunchDiagnostic, describe, emit, render, safe

spec = importlib.util.spec_from_file_location('codex_state', vm.REPOSITORY / 'scripts/codex-state.py')
codex = importlib.util.module_from_spec(spec)
spec.loader.exec_module(codex)
GUEST_HOME = Path('/home/noshqemu')
AUDIT_GUEST_SOCKET = GUEST_HOME / '.nosh' / 'audit.sock'
AUDIT_CONTAINER_SOCKET = '/run/nosh-audit.sock'
AUDIT_TRANSPORT = 'ssh-streamlocal-v1'
CODEX_STATE_EXPORT = Path('/run/nosh-codex-state')
CODEX_ASSET_EXPORT = Path('/run/nosh-codex-assets')
CODEX_PROFILE_NAME = 'qemu-codex-protected'
CODEX_PROJECTION_RECORD = Path('/run/nosh-codex-projection.json')
GUARD_INSTALL_RECEIPT = Path('/etc/nosh-guard-install-layout.conf')
GUARD_RECEIPT_KEYS = {
    'SCHEMA_VERSION', 'NOSH_GUARD_PREFIX', 'MANIFEST_SHA256'}
GUARD_DISALLOWED_PREFIXES = {
    '/', '/bin', '/boot', '/dev', '/etc', '/home', '/lib', '/lib64',
    '/media', '/mnt', '/opt', '/proc', '/root', '/run', '/sbin', '/srv',
    '/sys', '/tmp', '/usr', '/var',
}


def session_command_hint(args, command):
    return shlex.join(['nosh', '--qemu', command, '--name', args.name,
                       '--workdir', args.workdir, '--state-dir', str(args.state_dir)])


def startup_failure(args, state, current, summary, elapsed):
    saved = current.get('diagnostic')
    details = (LaunchDiagnostic.from_dict(saved).to_dict() if saved else
               dict(summary=summary, found=[current['error']] if current.get('error') else []))
    details['stage'] = current.get('stage', 'startup')
    details['found'] = [*details.get('found', []),
                        f'Session: {args.name}; state: {current.get("status", "unknown")}',
                        f'Elapsed: {elapsed}s; state directory: {state}']
    details['why'] = details.get('why') or 'The session did not reach its ready state. The recorded stage and logs are needed to establish the cause.'
    details['next_steps'] = [*details.get('next_steps', []), session_command_hint(args, 'status'),
                             shlex.join(['tail', '-n', '80', '--', str(state / 'session.log')])]
    details['expected'] = details.get('expected') or 'Status shows the last recorded stage and failure; the session log identifies the failed operation. Resolve that failure before starting the same session again.'
    return LaunchDiagnostic.from_dict(details)


def wait_for_session(args, state, child):
    """Expose the supervisor's existing stages while retaining its deadlines."""
    started = time.monotonic()
    maximum = args.boot_timeout + args.timeout + 300
    deadline = started + maximum
    last_stage, next_update = None, started
    current = {}
    while time.monotonic() < deadline:
        current = live_status(state)
        if current['status'] == 'running':
            return current
        elapsed = int(time.monotonic() - started)
        stage = current.get('stage', 'starting supervisor')
        if stage != last_stage or time.monotonic() >= next_update:
            print(f'nosh-qemu: {safe(args.name)}: {safe(stage)} ({elapsed}s elapsed; startup deadline {maximum}s)',
                  file=sys.stderr, flush=True)
            last_stage, next_update = stage, time.monotonic() + 10
        if child.poll() is not None:
            current = live_status(state)
            raise startup_failure(args, state, current,
                                  f'QEMU session startup failed (supervisor exit {child.returncode})', elapsed)
        time.sleep(1)
    failure = startup_failure(args, state, current, 'QEMU session startup deadline exceeded',
                              int(time.monotonic() - started))
    details = failure.to_dict()
    details['next_steps'].append('If the session is still starting and you want to end it: ' + session_command_hint(args, 'stop'))
    raise LaunchDiagnostic.from_dict(details)


class UnixHTTPConnection(http.client.HTTPConnection):
    """Small stdlib-only HTTP client for the host audit capability socket."""

    def __init__(self, socket_path, timeout=5):
        super().__init__('localhost', timeout=timeout)
        self.socket_path = str(socket_path)

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.socket_path)


def sha256_file(filename):
    digest = hashlib.sha256()
    with open(filename, 'rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(chunk)
    return digest.hexdigest()


def validate_trusted_file(filename, expected_uid, expected_mode, label):
    try:
        metadata = filename.lstat()
    except OSError as error:
        raise ValueError(f'{label} cannot be inspected: {error}') from error
    if (not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1
            or metadata.st_uid != expected_uid
            or stat.S_IMODE(metadata.st_mode) != expected_mode):
        raise ValueError(
            f'{label} must be a singly linked regular file owned by uid '
            f'{expected_uid} with mode {expected_mode:04o}')
    return metadata


def validate_trusted_directory(filename, expected_uid, label):
    try:
        metadata = filename.lstat()
    except OSError as error:
        raise ValueError(f'{label} cannot be inspected: {error}') from error
    if (not stat.S_ISDIR(metadata.st_mode) or metadata.st_uid != expected_uid
            or metadata.st_mode & 0o022):
        raise ValueError(
            f'{label} must be a non-writable directory owned by uid {expected_uid}')


def parse_guard_install_receipt(filename, expected_uid=0):
    metadata = validate_trusted_file(
        filename, expected_uid, 0o644, 'Nosh Guard install receipt')
    if metadata.st_size > 4096:
        raise ValueError('Nosh Guard install receipt exceeds 4 KiB')
    try:
        source = filename.read_text(encoding='utf-8')
    except (OSError, UnicodeError) as error:
        raise ValueError(f'Nosh Guard install receipt cannot be read: {error}') from error
    if '\r' in source:
        raise ValueError('Nosh Guard install receipt contains a malformed line')
    lines = source.split('\n')
    if lines[-1:] == ['']:
        lines.pop()
    values = {}
    for line in lines:
        match = re.fullmatch(r'([A-Z][A-Z0-9_]*)=([^\r\n]*)', line)
        if not match:
            raise ValueError('Nosh Guard install receipt contains a malformed line')
        key, value = match.groups()
        if key not in GUARD_RECEIPT_KEYS:
            raise ValueError(f'Nosh Guard install receipt contains unknown key {key}')
        if key in values:
            raise ValueError(f'Nosh Guard install receipt contains duplicate key {key}')
        values[key] = value
    if set(values) != GUARD_RECEIPT_KEYS:
        raise ValueError('Nosh Guard install receipt is missing required fields')
    if values['SCHEMA_VERSION'] != '1':
        raise ValueError('Nosh Guard install receipt uses an unsupported schema')
    prefix = values['NOSH_GUARD_PREFIX']
    if (len(prefix) > 512
            or not re.fullmatch(
                r'/[A-Za-z0-9][A-Za-z0-9._+-]*'
                r'(?:/[A-Za-z0-9][A-Za-z0-9._+-]*)*', prefix)
            or prefix in GUARD_DISALLOWED_PREFIXES):
        raise ValueError('Nosh Guard install receipt contains an unsafe prefix')
    if not re.fullmatch(r'[a-f0-9]{64}', values['MANIFEST_SHA256']):
        raise ValueError('Nosh Guard install receipt contains an invalid manifest digest')
    return values


def resolve_bundled_audit_node(receipt_path=GUARD_INSTALL_RECEIPT,
                               expected_uid=0):
    receipt = parse_guard_install_receipt(receipt_path, expected_uid)
    prefix = Path(receipt['NOSH_GUARD_PREFIX'])
    install_base = prefix / 'lib/notty/nosh-guard'
    releases = install_base / 'releases'
    current = install_base / 'current'
    for directory in (prefix, prefix / 'lib', prefix / 'lib/notty',
                      install_base, releases):
        validate_trusted_directory(
            directory, expected_uid, f'Nosh Guard install directory {directory}')
    try:
        selector = current.lstat()
    except OSError as error:
        raise ValueError(f'Nosh Guard current release cannot be inspected: {error}') from error
    if not stat.S_ISLNK(selector.st_mode) or selector.st_uid != expected_uid:
        raise ValueError('Nosh Guard current release must be a trusted symbolic link')
    try:
        release = current.resolve(strict=True)
        release_root = releases.resolve(strict=True)
    except OSError as error:
        raise ValueError(f'Nosh Guard current release cannot be resolved: {error}') from error
    if release.parent != release_root:
        raise ValueError('Nosh Guard current release escaped the releases directory')
    validate_trusted_directory(release, expected_uid, 'Nosh Guard current release')

    manifest_digest = receipt['MANIFEST_SHA256']
    if not release.name.endswith('-' + manifest_digest):
        raise ValueError('Nosh Guard current release identity does not match its receipt')
    manifest = release / 'manifest.sha256'
    validate_trusted_file(
        manifest, expected_uid, 0o644, 'Nosh Guard release manifest')
    if sha256_file(manifest) != manifest_digest:
        raise ValueError('Nosh Guard release manifest does not match its receipt')
    try:
        manifest_source = manifest.read_text(encoding='utf-8')
    except (OSError, UnicodeError) as error:
        raise ValueError(f'Nosh Guard release manifest cannot be read: {error}') from error
    runtime_entries = re.findall(
        r'^([a-f0-9]{64})  \./payload/runtime/node$',
        manifest_source, flags=re.MULTILINE)
    if len(runtime_entries) != 1:
        raise ValueError('Nosh Guard release manifest has an invalid Node runtime entry')
    runtime = release / 'payload/runtime/node'
    validate_trusted_file(
        runtime, expected_uid, 0o755, 'Nosh Guard bundled Node runtime')
    if sha256_file(runtime) != runtime_entries[0]:
        raise ValueError('Nosh Guard bundled Node runtime checksum does not match its manifest')
    return str(runtime)


def resolve_audit_node(receipt_path=GUARD_INSTALL_RECEIPT, expected_uid=0):
    try:
        receipt_path.lstat()
    except FileNotFoundError:
        node = shutil.which('node')
        if node:
            return node
        raise ValueError(
            'no verified bundled Node runtime is installed and node is unavailable '
            'on PATH; install the Nosh package or Node for source-tree development')
    except OSError as error:
        raise ValueError(f'Nosh Guard install receipt cannot be inspected: {error}') from error
    return resolve_bundled_audit_node(receipt_path, expected_uid)


def audit_workspace_binding(workspace):
    canonical = Path(workspace).resolve(strict=True)
    metadata = canonical.stat()
    if not canonical.is_dir():
        raise ValueError(f'audit workspace is not a directory: {canonical}')
    return {
        'workdir': str(canonical),
        'workspaceKey': hashlib.sha256(str(canonical).encode()).hexdigest(),
        'workspaceIdentity': {'dev': str(metadata.st_dev), 'ino': str(metadata.st_ino)},
    }


def audit_event(audit, event_type, payload):
    body = json.dumps({
        'runId': audit['runId'],
        'workspaceKey': audit['workspaceKey'],
        'source': 'qemu.supervisor',
        'eventType': event_type,
        'payloadState': 'captured',
        'payload': payload,
    }, separators=(',', ':')).encode()
    connection = UnixHTTPConnection(audit['hostSocket'])
    try:
        connection.request('POST', '/v1/audit/events', body=body, headers={
            'content-type': 'application/json',
            'content-length': str(len(body)),
            'x-nosh-audit-producer-token': audit['producerToken'],
        })
        response = connection.getresponse()
        response_body = response.read(1024 * 1024 + 1)
        if response.status != 201 or len(response_body) > 1024 * 1024:
            raise ValueError(f'audit broker rejected {event_type} with HTTP {response.status}')
        receipt = json.loads(response_body)
        if receipt.get('accepted') is not True or receipt.get('durable') is not True:
            raise ValueError(f'audit broker did not durably accept {event_type}')
        return receipt
    except (OSError, http.client.HTTPException, json.JSONDecodeError) as error:
        raise ValueError(f'audit broker request failed for {event_type}: {error}') from error
    finally:
        connection.close()


def wait_for_audit_socket(proc, socket_path, timeout=20):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise ValueError('host audit broker exited during startup')
        try:
            metadata = socket_path.lstat()
            if (stat.S_ISSOCK(metadata.st_mode)
                    and metadata.st_uid == os.getuid()
                    and metadata.st_gid == os.getgid()
                    and stat.S_IMODE(metadata.st_mode) == 0o600):
                with socket.socket(socket.AF_UNIX) as probe:
                    probe.settimeout(1)
                    probe.connect(str(socket_path))
                return
        except (FileNotFoundError, ConnectionRefusedError, socket.timeout):
            pass
        time.sleep(0.1)
    raise ValueError('host audit broker did not create its capability socket')


def collector_readiness(value):
    top = {'schemaVersion', 'kind', 'ready', 'cursorDurable', 'stats'}
    stats = {'files', 'records', 'emitted', 'malformed', 'gaps'}
    if (not isinstance(value, dict) or set(value) != top
            or type(value['schemaVersion']) is not int or value['schemaVersion'] != 1
            or value['kind'] != 'NoshCodexAuditCollectorReady'
            or value['ready'] is not True or value['cursorDurable'] is not True
            or not isinstance(value['stats'], dict) or set(value['stats']) != stats
            or any(type(value['stats'][name]) is not int
                   or not 0 <= value['stats'][name] <= 9007199254740991
                   for name in stats)):
        raise ValueError('host Codex audit collector returned invalid readiness')
    return value


def wait_for_collector_ready(proc, timeout=30):
    if not proc.stdout:
        raise ValueError('host Codex audit collector readiness pipe is unavailable')
    descriptor = proc.stdout.fileno()
    deadline = time.monotonic() + timeout
    buffered = b''
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise ValueError('host Codex audit collector exited before readiness')
        readable, _, _ = select.select(
            [descriptor], [], [], min(0.1, max(0, deadline - time.monotonic())))
        if not readable:
            continue
        chunk = os.read(descriptor, 4097 - min(len(buffered), 4096))
        if not chunk:
            raise ValueError('host Codex audit collector closed readiness output')
        buffered += chunk
        newline = buffered.find(b'\n')
        if newline < 0:
            if len(buffered) > 4096:
                raise ValueError('host Codex audit collector readiness exceeds 4 KiB')
            continue
        if newline + 1 > 4096 or buffered[newline + 1:]:
            raise ValueError('host Codex audit collector emitted extra readiness bytes')

        def unique_object(pairs):
            result = {}
            for key, value in pairs:
                if key in result:
                    raise ValueError('duplicate JSON key')
                result[key] = value
            return result

        try:
            value = json.loads(buffered[:newline].decode('utf-8'),
                               object_pairs_hook=unique_object)
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as error:
            raise ValueError('host Codex audit collector readiness is malformed') from error
        collector_readiness(value)
        os.set_blocking(descriptor, False)
        readable, _, _ = select.select([descriptor], [], [], 0)
        if readable:
            if os.read(descriptor, 4097):
                raise ValueError('host Codex audit collector emitted extra readiness bytes')
            raise ValueError('host Codex audit collector closed readiness output')
        return value
    raise ValueError('host Codex audit collector readiness timed out')


def assert_collector_output_quiet(audit):
    collector = audit.get('collector')
    output = getattr(collector, 'stdout', None) if collector else None
    if not output:
        return
    try:
        value = os.read(output.fileno(), 4097)
    except BlockingIOError:
        return
    if value:
        raise ValueError('host Codex audit collector emitted output after readiness')
    raise ValueError('host Codex audit collector closed readiness output')


def audit_process_environment(audit):
    """Build the minimal host-only collector environment.

    The producer token travels through ``subprocess``'s ``env=`` argument,
    never argv, so command logging and guest launch data cannot expose it.
    """
    return {
        'NOSH_AUDIT_SOCKET': audit['hostSocket'],
        'NOSH_AUDIT_RUN_ID': audit['runId'],
        'NOSH_AUDIT_WORKSPACE_KEY': audit['workspaceKey'],
        'NOSH_AUDIT_REQUIRED': 'true',
        'NOSH_AUDIT_PRODUCER_TOKEN': audit['producerToken'],
    }


def start_host_audit(args, state, runtime, config):
    node = resolve_audit_node()
    audit_state = vm.secure_directory(state.parent / '.audit')
    cursor_dir = vm.secure_directory(audit_state / 'cursors')
    binding = audit_workspace_binding(config['workspace'])
    audit = {
        **binding,
        'runId': 'qemu-' + uuid.uuid4().hex,
        'producerToken': secrets.token_urlsafe(32),
        'hostSocket': str(runtime / 'audit-host.sock'),
        'guestSocket': str(AUDIT_GUEST_SOCKET),
        'stateDir': str(audit_state),
        'transport': AUDIT_TRANSPORT,
    }
    broker_command = [
        node, str(vm.REPOSITORY / 'scripts/nosh-audit-broker.mjs'),
        '--state-dir', audit['stateDir'], '--socket', audit['hostSocket'],
        '--run-id', audit['runId'], '--workspace', audit['workdir'],
        '--parent-pid', str(os.getpid()),
    ]
    try:
        with open(runtime / 'audit-broker.log', 'ab') as output:
            audit['broker'] = vm.start_process(
                broker_command, stdin=subprocess.DEVNULL, stdout=output,
                stderr=subprocess.STDOUT, env=audit_process_environment(audit))
        wait_for_audit_socket(audit['broker'], Path(audit['hostSocket']))
        audit_event(audit, 'qemu.session.starting', {
            'transport': AUDIT_TRANSPORT,
            'ledgerLocation': 'host-only',
            'workspaceIdentity': audit['workspaceIdentity'],
        })
        audit_event(audit, 'network.capture.incomplete', {
            'observedLayers': [],
            'missingLayers': [
                'dns', 'l4', 'http.request', 'http.response', 'http.body.sha256',
            ],
            'reason': 'qemu-network-sensor-not-configured',
        })

        cursor = cursor_dir / (audit['runId'] + '.json')
        collector_command = [
            node,
            str(vm.REPOSITORY / 'scripts/nosh-audit-codex.mjs'),
            '--codex-home', config['resourcePolicy']['codex'], '--workspace', audit['workdir'],
            '--cursor', str(cursor),
        ]
        audit['collectorCommand'] = collector_command
        vm.run_command(
            collector_command, timeout=args.timeout,
            log_path=runtime / 'audit-collector.log',
            env=audit_process_environment(audit))
        with open(runtime / 'audit-collector.log', 'ab') as output:
            audit['collector'] = vm.start_process(
                [*collector_command, '--follow', '--parent-pid', str(os.getpid())],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=output,
                env=audit_process_environment(audit))
        audit['collectorReadiness'] = wait_for_collector_ready(audit['collector'])
        write_audit_registry(state, audit)
        return audit
    except BaseException:
        for name in ('collector', 'broker'):
            process = audit.get(name)
            if process and process.poll() is None:
                vm.terminate_process(process)
            output = getattr(process, 'stdout', None) if name == 'collector' else None
            if output:
                output.close()
        raise


def write_json(path, value):
    fd, name = tempfile.mkstemp(prefix=path.name + '-', dir=path.parent)
    temporary = Path(name)
    try:
        with os.fdopen(fd, 'w') as stream:
            stream.write(json.dumps(value, indent=2) + '\n')
            stream.flush()
            os.fsync(stream.fileno())
        temporary.replace(path)
        directory = os.open(path.parent, os.O_RDONLY | getattr(os, 'O_DIRECTORY', 0))
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        temporary.unlink(missing_ok=True)


def read_private_json(path, maximum=1024 * 1024):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd) as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or info.st_nlink != 1 or info.st_mode & 0o077 or info.st_size > maximum):
            raise ValueError(f'unsafe private JSON file: {path}')
        value = stream.read(maximum + 1)
        if len(value.encode()) > maximum:
            raise ValueError(f'private JSON file exceeds its size limit: {path}')
        return json.loads(value)


def audit_registry(state_dir, workspace):
    binding = audit_workspace_binding(workspace)
    audit_state = Path(os.path.abspath(state_dir)) / '.audit'
    project_dir = audit_state / 'projects' / binding['workspaceKey']
    return audit_state, project_dir, binding


def write_audit_registry(state, audit):
    _, project_dir, _ = audit_registry(state.parent, audit['workdir'])
    vm.secure_directory(project_dir.parent)
    vm.secure_directory(project_dir)
    write_json(project_dir / 'latest.json', {
        'schemaVersion': 1,
        'kind': 'NoshQemuAuditRun',
        'runId': audit['runId'],
        'workspaceKey': audit['workspaceKey'],
        'workspaceIdentity': audit['workspaceIdentity'],
        'workdir': audit['workdir'],
        'hostSocket': audit['hostSocket'],
        'transport': AUDIT_TRANSPORT,
    })


def read_audit_registry(state_dir, workspace):
    audit_state, project_dir, binding = audit_registry(state_dir, workspace)
    pointer = read_private_json(project_dir / 'latest.json')
    required = {
        'schemaVersion', 'kind', 'runId', 'workspaceKey', 'workspaceIdentity',
        'workdir', 'hostSocket', 'transport',
    }
    if (set(pointer) != required or pointer['schemaVersion'] != 1
            or pointer['kind'] != 'NoshQemuAuditRun'
            or pointer['workspaceKey'] != binding['workspaceKey']
            or pointer['workspaceIdentity'] != binding['workspaceIdentity']
            or pointer['workdir'] != binding['workdir']
            or pointer['transport'] != AUDIT_TRANSPORT
            or not isinstance(pointer['runId'], str)
            or not re.fullmatch(r'[A-Za-z0-9_.-]{1,255}', pointer['runId'])
            or pointer['runId'] in ('.', '..')
            or not isinstance(pointer['hostSocket'], str)
            or not os.path.isabs(pointer['hostSocket'])):
        raise ValueError('QEMU audit registry does not match this workspace')
    return audit_state, pointer, binding


def active_unix_socket(path):
    try:
        info = path.lstat()
        if (not stat.S_ISSOCK(info.st_mode) or info.st_uid != os.getuid()
                or stat.S_IMODE(info.st_mode) != 0o600):
            return False
        with socket.socket(socket.AF_UNIX) as connection:
            connection.settimeout(0.5)
            connection.connect(str(path))
        return True
    except OSError:
        return False


def audit_option(arguments, name):
    """Return one long-option value using the shared Guard CLI grammar."""
    values = []
    for index, argument in enumerate(arguments):
        if argument == '--':
            break
        if argument == name:
            if index + 1 >= len(arguments) or arguments[index + 1].startswith('--'):
                raise ValueError(f'{name} requires a value')
            values.append(arguments[index + 1])
        elif argument.startswith(name + '='):
            value = argument[len(name) + 1:]
            if not value:
                raise ValueError(f'{name} requires a value')
            values.append(value)
    if len(values) > 1:
        raise ValueError(f'{name} may be specified only once')
    return values[0] if values else None


def remove_audit_option(arguments, name):
    """Remove one QEMU-owned long option before invoking the shared audit CLI."""
    selected = []
    index = 0
    while index < len(arguments):
        argument = arguments[index]
        if argument == '--':
            selected.extend(arguments[index:])
            break
        if argument == name:
            if index + 1 >= len(arguments) or arguments[index + 1].startswith('--'):
                raise ValueError(f'{name} requires a value')
            index += 2
            continue
        if argument.startswith(name + '='):
            if not argument[len(name) + 1:]:
                raise ValueError(f'{name} requires a value')
            index += 1
            continue
        selected.append(argument)
        index += 1
    return selected


def run_audit_command(arguments):
    """Query the current workspace's live or retained host-only QEMU ledger."""
    audit_arguments = list(arguments[1:])
    if not audit_arguments or audit_arguments[0] in ('help', '--help', '-h'):
        print('Usage: nosh --qemu audit status|sessions|view|follow|verify|export [options]')
        return 0 if audit_arguments else 2
    if audit_arguments[0] not in ('status', 'sessions', 'view', 'follow', 'verify', 'export'):
        raise ValueError('audit command must be status, sessions, view, follow, verify, or export')
    if audit_option(audit_arguments, '--socket') is not None:
        raise ValueError('QEMU audit socket selection is managed by the session supervisor')

    state_value = audit_option(audit_arguments, '--state-dir')
    audit_arguments = remove_audit_option(audit_arguments, '--state-dir')
    selected_workdir = audit_option(audit_arguments, '--workdir') or os.getcwd()
    state_dir = qemu_paths.state_directory(selected_workdir, state_value)
    try:
        audit_state, pointer, binding = read_audit_registry(state_dir, selected_workdir)
    except FileNotFoundError as error:
        raise ValueError(
            f'no QEMU audit run exists for workspace {Path(selected_workdir).resolve()}') from error

    run_id = audit_option(audit_arguments, '--run') or pointer['runId']
    if (not re.fullmatch(r'[A-Za-z0-9_.-]{1,255}', run_id)
            or run_id in ('.', '..')):
        raise ValueError('invalid QEMU audit run ID')
    node = resolve_audit_node()
    command = [
        node, str(vm.REPOSITORY / 'scripts/nosh-qemu-audit.mjs'),
        '--state-dir', str(audit_state), '--workspace', binding['workdir'],
        '--run-id', run_id, '--workspace-key', binding['workspaceKey'],
    ]
    host_socket = Path(pointer['hostSocket'])
    if run_id == pointer['runId'] and active_unix_socket(host_socket):
        command += ['--socket', str(host_socket)]
    return subprocess.call([*command, '--', *audit_arguments])


def validate_state_files(state):
    for entry in state.iterdir():
        try:
            info = entry.lstat()
        except FileNotFoundError:
            continue
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or info.st_nlink != 1 or info.st_mode & 0o022):
            raise ValueError(f'unsafe persistent session file: {entry}')


def preflight(args):
    result = vm.doctor(args)
    if result['status'] != 'ready':
        raise ValueError(result['hint'])
    binary = virtiofs_binary()
    verify_virtiofs(binary)
    return binary


def resource_policy(config):
    """Compile on the host; a saved VM configuration is never an authority."""
    policy = codex.policy(config['home'], config['codex'], config['workspace'],
                          config['modes'], target_home=str(GUEST_HOME))
    if policy.get('version') != 3:
        raise ValueError('QEMU requires the composed Codex resource manifest')
    return policy


def assert_resource_generation(config):
    saved = config.get('resourcePolicy')
    if not saved or saved.get('version') != 3:
        raise ValueError('session predates protected Codex exports; stop and reset the VM before starting')
    current = resource_policy(config)
    if current['generation'] != saved['generation']:
        raise ValueError('Codex mount identity changed; recreate the VM')
    return current


def exports_for(config):
    policy = config.get('resourcePolicy')
    if not policy or policy.get('version') != 3:
        raise ValueError('QEMU requires a protected Codex resource manifest; recreate the stopped session')
    exports = [dict(source=config['workspace'], target=config['workspace'], tag='workspace'),
               dict(source=policy['codex'], target=str(CODEX_STATE_EXPORT), tag='codex-state')]
    for index, entry in enumerate(policy['resources']):
        if entry['source'] == policy['codex']:
            continue
        if entry['kind'] != 'directory':
            raise ValueError(f'QEMU requires a read-only snapshot for file resource: {entry["source"]}')
        exports.append(dict(source=entry['source'], target=str(CODEX_ASSET_EXPORT / str(index)),
                            tag=f'codex-asset-{index}', readonly=entry['mode'] == 'ro', resource=index))
    repo, work = Path(config['repository']), Path(config['workspace'])
    if repo == work or work in repo.parents:
        repository = str(repo)
    else:
        repository = '/opt/nosh-source'
        exports.append(dict(source=str(repo), target=repository, tag='source', readonly=True))
    return exports, repository


def projected_profile(config, exports, container_home):
    """Project the host policy without copying shared state into the guest disk."""
    policy = config['resourcePolicy']
    target_home = Path(policy['target_home'])
    mounts = []
    for index, entry in enumerate(policy['resources']):
        if entry['source'] == policy['codex']:
            source = str(CODEX_STATE_EXPORT)
        else:
            source = next(export['target'] for export in exports if export.get('resource') == index)
        destination = Path(entry['target'])
        if destination.is_relative_to(target_home):
            destination = Path(container_home) / destination.relative_to(target_home)
        mounts.append({'source': source, 'target': str(destination), 'mode': entry['mode'], 'required': True})
    return {'env': {'CODEX_HOME': str(Path(container_home) / '.codex'),
                    'NOSH_CODEX_INPUT_GENERATION': policy['generation'],
                    'NOSH_CODEX_QEMU_PROJECTION': str(CODEX_PROJECTION_RECORD),
                    'NOSH_CODEX_APPEND_PROTECTION': 'unavailable'}, 'mounts': mounts}


def virtiofs_command(config, entry, socket_path):
    command = [config['virtiofsd'], '--socket-path', str(socket_path), '--shared-dir', entry['source'],
               '--sandbox', 'namespace', '--cache', 'auto',
               f'--uid-map=:{config["uid"]}:{config["uid"]}:1:',
               f'--gid-map=:{config["gid"]}:{config["gid"]}:1:',
               f'--translate-uid=guest:0:{config["uid"]}:1',
               f'--translate-gid=guest:0:{config["gid"]}:1']
    if entry.get('readonly'):
        command += ['--readonly']
    return command


class SessionGuest(vm.Guest):
    def __init__(self, args, manifest, state, runtime, config):
        super().__init__(args, manifest, state, runtime)
        self.config = config
        self.exports, self.repository = exports_for(config)
        self.paths['disk'] = state / 'guest.qcow2'
        self.paths['seed'] = state / 'seed.img'
        self.paths['serial'] = state / 'serial.log'

    def cloud_config(self, public_key, private_key, host_key):
        data = json.loads(vm.cloud_config(self.manifest, public_key, private_key, host_key).split('\n', 1)[1])
        data['groups'] = [{'noshqemu': []}]
        data['users'][0]['uid'] = self.config['uid']
        # Explicit group ID avoids assuming all host primary groups equal UIDs.
        data['bootcmd'].insert(0, ['groupadd', '-g', str(self.config['gid']), 'noshqemu'])
        data['users'][0]['primary_group'] = 'noshqemu'
        return '#cloud-config\n' + json.dumps(data) + '\n'

    def qemu_command(self):
        command = super().qemu_command()
        command[command.index('-machine') + 1] = 'q35,memory-backend=sharedmem'
        command += ['-object', f'memory-backend-memfd,id=sharedmem,size={self.args.memory_mib}M,share=on']
        for entry in self.exports:
            tag = entry['tag']
            command += ['-chardev', f'socket,id=fs-{tag},path={vm.qemu_path(self.runtime / (tag + ".sock"))}',
                        '-device', f'vhost-user-fs-pci,chardev=fs-{tag},tag={tag}']
        return command

    def initialize_persistent(self, image):
        if self.paths['disk'].exists():
            for name in ('identity', 'identity.pub', 'guest-host', 'guest-host.pub'):
                shutil.copyfile(self.run_dir / name, self.runtime / name)
                (self.runtime / name).chmod(0o600)
            return
        super().initialize(image)
        for name in ('identity', 'identity.pub', 'guest-host', 'guest-host.pub'):
            shutil.copyfile(self.runtime / name, self.run_dir / name)
            (self.run_dir / name).chmod(0o600)

    def mount_exports(self):
        for entry in self.exports:
            self.ssh(['sudo', '-n', 'mkdir', '-p', '--', entry['target']])
            self.ssh(['sudo', '-n', 'mount', '-t', 'virtiofs', '-o',
                      'ro' if entry.get('readonly') else 'rw', entry['tag'], entry['target']])
        # The host profile is the single writable source of Codex state.
        self.ssh(['test', '-w', str(CODEX_STATE_EXPORT)])

    def start_audit_tunnel(self, audit):
        self.ssh(['install', '-d', '-m', '0700', '--', str(AUDIT_GUEST_SOCKET.parent)])
        self.ssh(['rm', '-f', '--', str(AUDIT_GUEST_SOCKET)])
        command = [
            'ssh', *self.ssh_options(), '-N', '-T',
            '-o', 'ExitOnForwardFailure=yes',
            '-o', 'StreamLocalBindUnlink=yes',
            '-o', 'StreamLocalBindMask=0177',
            '-R', f'{AUDIT_GUEST_SOCKET}:{audit["hostSocket"]}',
            '-p', str(self.port), 'noshqemu@127.0.0.1',
        ]
        with open(self.runtime / 'audit-tunnel.log', 'ab') as output:
            tunnel = vm.start_process(
                command, stdin=subprocess.DEVNULL, stdout=output,
                stderr=subprocess.STDOUT)
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            if tunnel.poll() is not None:
                raise ValueError('SSH audit socket forwarding failed; see audit-tunnel.log')
            try:
                self.ssh(['test', '-S', str(AUDIT_GUEST_SOCKET)], timeout=10)
                self.ssh([
                    'curl', '--silent', '--show-error', '--fail', '--max-time', '5',
                    '--unix-socket', str(AUDIT_GUEST_SOCKET),
                    f'http://localhost/v1/audit/health?runId={audit["runId"]}',
                ], timeout=10)
                return tunnel
            except vm.HarnessError:
                time.sleep(0.1)
        vm.terminate_process(tunnel)
        raise ValueError('SSH audit socket forwarding did not become ready')

    def start_audit_watchdog(self, audit):
        unit = 'nosh-audit-watchdog.service'
        status_url = f'http://localhost/v1/audit/health?runId={audit["runId"]}'
        script = ' '.join([
            'set -eu;',
            'while curl --silent --show-error --fail --max-time 3',
            f'--unix-socket {shlex.quote(str(AUDIT_GUEST_SOCKET))}',
            f'{shlex.quote(status_url)} >/dev/null;',
            'do sleep 1; done;',
            'timeout 25 ' + shlex.join(['sudo', '-n', '-u', 'noshqemu', '--', 'env',
                f'HOME={GUEST_HOME}', f'XDG_STATE_HOME={GUEST_HOME}/.local/state',
                'bash', self.repository + '/scripts/nosh.sh', 'stop',
                '--security-mode', 'legacy', '--workdir', self.config['workspace'],
                '--name', 'nosh-qemu-codex', '--no-start-app', '--no-collab'])
                + ' >/dev/null 2>&1 || true;',
            'systemctl poweroff --no-block',
        ])
        self.ssh([
            'sudo', '-n', 'systemd-run', '--quiet', '--collect',
            '--unit', unit, '--property=Restart=no', '--',
            '/bin/bash', '-c', script,
        ], timeout=30)
        self.ssh(['sudo', '-n', 'systemctl', 'is-active', '--quiet', unit], timeout=10)

    def assert_audit_watchdog(self):
        self.ssh([
            'sudo', '-n', 'systemctl', 'is-active', '--quiet',
            'nosh-audit-watchdog.service',
        ], timeout=10)

    def start_nosh(self, audit):
        log = self.run_dir / 'install.log'
        vm.print_log_hint('local image check and container launch', log)
        image = 'nosh-qemu-codex'
        service_image = os.environ.get('NOSH_SERVICE_IMAGE') or 'nosh-service:latest'
        required_images = [image, *([service_image] if self.config.get('collab', False) else [])]
        for reference in required_images:
            try:
                self.ssh(['docker', 'image', 'inspect', '--format', '{{.Id}}', '--', reference])
            except (ValueError, subprocess.SubprocessError, vm.HarnessError) as error:
                raise ValueError(f'Provide the existing local guest image {reference}; QEMU launch does not build or acquire missing images') from error
        home_result = self.ssh(['python3', '-I', '-S', self.repository + '/scripts/nosh-image-home.py', image])
        container_home = home_result.stdout.decode().strip()
        if not container_home.startswith('/') or any(c in container_home for c in ':,\n\r\0\t'):
            raise ValueError('guest image did not provide an initialized container home')
        profile = projected_profile(self.config, self.exports, container_home)
        projection = {'version': 1, 'generation': self.config['resourcePolicy']['generation'],
                      'mounts': profile['mounts']}
        install_projection = (
            'import os,pathlib,sys; p=pathlib.Path(sys.argv[1]); '
            't=p.with_name(".nosh-codex-projection.tmp"); '
            'fd=os.open(t,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o644); '
            'os.fchmod(fd,0o644); '
            'f=os.fdopen(fd,"w"); f.write(sys.argv[2]); f.flush(); os.fsync(f.fileno()); '
            'f.close(); os.replace(t,p)')
        self.ssh(['sudo', '-n', 'python3', '-c', install_projection,
                  str(CODEX_PROJECTION_RECORD), json.dumps(projection)])
        # This is a managed guest file, never the host's profile configuration.
        # Preserve unrelated guest profiles while replacing our generated one.
        install_profile = (
            'import json,os,pathlib,sys; '
            'p=pathlib.Path.home()/".config/nosh/nosh.mounts.json"; '
            'p.parent.mkdir(parents=True,exist_ok=True); '
            'v=json.loads(p.read_text()) if p.exists() else {}; '
            'v.setdefault("profiles",{})[sys.argv[1]]=json.loads(sys.argv[2]); '
            't=p.with_name(".nosh-qemu-mounts.tmp"); '
            't.write_text(json.dumps(v)); t.chmod(0o600); os.replace(t,p)')
        self.ssh(['python3', '-c', install_profile, CODEX_PROFILE_NAME, json.dumps(profile)])
        command = [
                   'env', f'NOSH_AUDIT_SOCKET={AUDIT_GUEST_SOCKET}',
                   f'NOSH_SERVICE_IMAGE={service_image}',
                   f'XDG_STATE_HOME={GUEST_HOME}/.local/state',
                   f'NOSH_AUDIT_RUN_ID={audit["runId"]}',
                   f'NOSH_AUDIT_WORKSPACE_KEY={audit["workspaceKey"]}',
                   'NOSH_AUDIT_REQUIRED=true', f'NOSH_AUDIT_TRANSPORT={AUDIT_TRANSPORT}',
                   'bash', self.repository + '/scripts/nosh.sh', 'recreate', '--security-mode', 'legacy',
                   '--workdir', self.config['workspace'], '--agents', 'none',
                   '--profile', CODEX_PROFILE_NAME, '--name', 'nosh-qemu-codex', '--image', image,
                   '--detach', '--no-start-app',
                   '--collab' if self.config.get('collab', False) else '--no-collab']
        self.ssh(command, log_path=log)


def state_lock(state):
    fd = os.open(state / 'session.lock', os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1 or info.st_mode & 0o022:
        os.close(fd)
        raise ValueError('unsafe persistent session lock')
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        os.close(fd)
        raise ValueError('session is already active; use attach, status, or stop') from None
    return fd


def serve(args, state):
    session_fd = args.lock_fd if args.lock_fd is not None else state_lock(state)
    opened, expected = os.fstat(session_fd), (state / 'session.lock').stat()
    if (opened.st_dev, opened.st_ino) != (expected.st_dev, expected.st_ino):
        raise ValueError('invalid inherited session lock')
    config = json.loads((state / 'session.json').read_text())
    lock, guest, daemons = None, None, []
    audit, tunnel = None, None
    final_scan_complete, final_scan_error = False, None
    stop = threading.Event()
    leases = ExitStack()
    try:
        runtime, runtime_record = qemu_paths.new_runtime(args.runtime_dir, 'nosh-qemu-')
    except BaseException:
        os.close(session_fd)
        raise
    status = dict(status='starting', name=args.name, stage='profile-lock', runtime=str(runtime),
                  runtimeIdentity=runtime_record)
    control = None
    try:
        control = socket.socket(socket.AF_UNIX)
        control.bind(str(runtime / 'control.sock'))
        control.listen(4)
        control.settimeout(1)
    except BaseException:
        if control is not None:
            control.close()
        qemu_paths.cleanup_runtime(runtime_record, ('nosh-qemu-',))
        os.close(session_fd)
        raise

    def assert_audit_processes():
        if audit:
            assert_collector_output_quiet(audit)
        critical = [] if not audit else [
            ('host audit broker', audit.get('broker')),
            ('host Codex audit collector', audit.get('collector')),
        ]
        if tunnel:
            critical.append(('SSH audit tunnel', tunnel))
        failed = next((name for name, proc in critical if proc and proc.poll() is not None), None)
        if failed:
            raise ValueError(f'{failed} exited; required auditing failed closed')

    def publish(stage):
        assert_audit_processes()
        status['stage'] = stage
        write_json(state / 'status.json', status)
        print(f'nosh-qemu: {stage}', flush=True)
        if stop.is_set():
            raise ValueError('session stopped during startup')

    def final_codex_scan():
        nonlocal final_scan_complete, final_scan_error
        if not audit or final_scan_complete:
            return
        if final_scan_error is not None:
            raise ValueError(final_scan_error)
        collector = audit.get('collector')
        if collector and collector.poll() is None:
            vm.terminate_process(collector)
        output = getattr(collector, 'stdout', None) if collector else None
        if output:
            output.close()
        audit['collector'] = None
        try:
            vm.run_command(
                audit['collectorCommand'], timeout=args.timeout,
                log_path=runtime / 'audit-collector.log',
                env=audit_process_environment(audit))
            final_scan_complete = True
        except BaseException as error:
            final_scan_error = str(error)
            raise

    def respond():
        while not stop.is_set():
            try:
                connection, _ = control.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            with connection:
                connection.settimeout(5)
                try:
                    command = connection.recv(32).decode().strip()
                    if command == 'stop':
                        stop.set()
                    connection.sendall(json.dumps(status).encode() + b'\n')
                except (OSError, UnicodeError):
                    pass

    thread = threading.Thread(target=respond, daemon=True)
    try:
        thread.start()
        publish('profile-lock')
        lock = codex.ProfileLock(config['codex'], 'qemu:' + args.name)
        # Verify the host mount identity; no profile contents are copied.
        assert_resource_generation(config)
        config['resourcePolicy'] = resource_policy(config)
        for warning in codex.monitor_warnings(config['codex']):
            print(warning, file=sys.stderr, flush=True)
        write_json(state / 'session.json', config)
        status['resources'] = {'generation': config['resourcePolicy']['generation'],
                               'profile': 'read-write', 'sessionProtection': 'host-bpf-best-effort'}
        publish('audit-broker')
        audit = start_host_audit(args, state, runtime, config)
        status['audit'] = {
            key: audit[key] for key in (
                'runId', 'workspaceKey', 'workspaceIdentity', 'stateDir', 'transport'
            )
        }
        publish('download-image')
        manifest = vm.validate_manifest(json.loads(vm.MANIFEST.read_text()))
        image, cache_fd = leases.enter_context(vm.cached_image(manifest['image']))
        guest = SessionGuest(args, manifest, state, runtime, config)
        # QEMU retains both locks if the supervisor dies unexpectedly. Never
        # admit another writer or reset its disk while that VM remains alive.
        guest.inherited_fds = (lock.fd, session_fd, cache_fd)
        guest.cancel_requested = stop.is_set
        guest.initialize_persistent(image)
        qemu_cache.retain(image, guest.paths['disk'])
        publish('exports')
        for entry in guest.exports:
            path = runtime / (entry['tag'] + '.sock')
            command = virtiofs_command(config, entry, path)
            with open(state / 'virtiofs.log', 'ab') as output:
                proc = vm.start_process(command, stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.STDOUT)
            daemons.append(proc)
            deadline = time.monotonic() + 20
            while not path.exists():
                if proc.poll() is not None or time.monotonic() > deadline:
                    reason = (f'virtiofsd exited with status {proc.returncode}' if proc.returncode is not None
                              else 'virtiofsd did not create its export socket within 20 seconds')
                    raise LaunchDiagnostic('QEMU filesystem export did not become ready',
                                           found=[reason, f'Export: {entry["tag"]}; socket: {path}'],
                                           why='The guest needs this filesystem export before boot can continue. The cause of the failed readiness check has not been established.',
                                           next_steps=[shlex.join(['tail', '-n', '80', '--', str(state / 'virtiofs.log')])],
                                           expected='The log shows virtiofsd output for this export; use the reported failure to correct the host prerequisite before restarting.',
                                           stage='exports')
                time.sleep(0.1)
        publish('boot')
        guest.boot()
        status['port'] = guest.port
        publish('mounts')
        guest.mount_exports()
        publish('audit-tunnel')
        tunnel = guest.start_audit_tunnel(audit)
        audit_event(audit, 'qemu.audit.tunnel.ready', {
            'transport': AUDIT_TRANSPORT,
            'guestSocket': str(AUDIT_GUEST_SOCKET),
            'containerSocket': AUDIT_CONTAINER_SOCKET,
        })
        guest.start_audit_watchdog(audit)
        audit_event(audit, 'qemu.audit.watchdog.ready', {
            'failureAction': 'stop-container-and-poweroff',
            'probe': 'project-bound-audit-health',
        })
        publish('container')
        assert_resource_generation(config)
        guest.start_nosh(audit)
        audit_event(audit, 'qemu.session.ready', {
            'transport': AUDIT_TRANSPORT,
            'container': 'nosh-qemu-codex',
        })
        status['status'] = 'running'
        publish('ready')
        next_watchdog_check = time.monotonic()
        while not stop.wait(1):
            if guest.proc.poll() is not None or any(proc.poll() is not None for proc in daemons):
                raise ValueError('QEMU or virtiofsd exited; inspect serial.log and virtiofs.log')
            assert_audit_processes()
            if time.monotonic() >= next_watchdog_check:
                assert_resource_generation(config)
                guest.assert_audit_watchdog()
                next_watchdog_check = time.monotonic() + 5
        status['status'] = 'stopping'
        write_json(state / 'status.json', status)
        audit_event(audit, 'qemu.session.stopping', {'reason': 'operator-request'})
        guest.ssh(['env', f'XDG_STATE_HOME={GUEST_HOME}/.local/state',
                   'bash', guest.repository + '/scripts/nosh.sh', 'stop', '--security-mode', 'legacy',
                   '--workdir', guest.config['workspace'], '--name', 'nosh-qemu-codex',
                   '--no-start-app', '--no-collab'], timeout=45)
        guest.shutdown()
        final_codex_scan()
        audit_event(audit, 'qemu.session.stopped', {'reason': 'operator-request'})
        status['status'] = 'stopped'
    except BaseException as error:
        diagnostic = describe(error, operation='QEMU session',
                              next_steps=[session_command_hint(args, 'status'),
                                          shlex.join(['tail', '-n', '80', '--', str(state / 'session.log')])])
        status.update(status='failed', diagnostic=diagnostic.to_dict())
        status['error'] = status['diagnostic']['summary']
        # Quiesce the audited workload before the final source scan. The broker
        # remains live until the discontinuity and terminal failure are durable.
        try:
            if tunnel and tunnel.poll() is None:
                vm.terminate_process(tunnel)
        except BaseException as teardown_error:
            status['tunnelTeardownFailure'] = str(teardown_error)
        tunnel = None
        try:
            if guest:
                guest.close()
        except BaseException as teardown_error:
            status['guestTeardownFailure'] = str(teardown_error)
        if audit:
            if not final_scan_complete and final_scan_error is None:
                try:
                    final_codex_scan()
                except BaseException:
                    pass
            broker_ready = audit.get('broker') and audit['broker'].poll() is None
            if broker_ready and final_scan_error is not None:
                try:
                    audit_event(audit, 'source.discontinuity', {
                        'source': 'codex.transcript',
                        'reason': 'final-scan-failed',
                        'error': final_scan_error,
                    })
                except (OSError, ValueError) as audit_error:
                    status['auditFailure'] = str(audit_error)
            elif final_scan_error is not None:
                status['auditFailure'] = final_scan_error
        if audit and audit.get('broker') and audit['broker'].poll() is None:
            try:
                audit_event(audit, 'qemu.session.failed', {
                    'error': str(error),
                    'finalCodexScan': 'complete' if final_scan_complete else 'failed',
                })
            except (OSError, ValueError) as audit_error:
                status['auditFailure'] = str(audit_error)
        print(render(error, operation='QEMU session',
                     next_steps=[session_command_hint(args, 'status')]), flush=True)
    finally:
        stop.set()
        control.close()
        if guest:
            guest.close()
        if tunnel and tunnel.poll() is None:
            vm.terminate_process(tunnel)
        if audit:
            for name in ('collector', 'broker'):
                process = audit.get(name)
                if process and process.poll() is None:
                    vm.terminate_process(process)
                output = getattr(process, 'stdout', None)
                if name == 'collector' and output:
                    output.close()
        for proc in daemons:
            vm.terminate_process(proc)
        try:
            if (runtime / 'qemu.log').exists():
                shutil.copyfile(runtime / 'qemu.log', state / 'qemu.log')
            for name in ('audit-broker.log', 'audit-collector.log', 'audit-tunnel.log'):
                if (runtime / name).exists():
                    shutil.copyfile(runtime / name, state / name)
        finally:
            try:
                if lock:
                    lock.close()
                qemu_paths.cleanup_runtime(runtime_record, ('nosh-qemu-',))
                status.pop('runtime', None)
                status.pop('runtimeIdentity', None)
                write_json(state / 'status.json', status)
            finally:
                leases.close()
                os.close(session_fd)


def live_status(state, command='status'):
    saved = json.loads((state / 'status.json').read_text()) if (state / 'status.json').exists() else {'status': 'stopped'}
    if 'runtime' not in saved:
        return saved
    try:
        with socket.socket(socket.AF_UNIX) as connection:
            connection.settimeout(5)
            connection.connect(str(Path(saved['runtime']) / 'control.sock'))
            connection.sendall(command.encode())
            return json.loads(connection.recv(65536))
    except (OSError, ValueError):
        return dict(saved, status='unreachable')


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', nargs='?', default='start',
                        choices=('start', 'attach', 'stop', 'status', 'reset', '_serve'),
                        help='start or attach to the session (default: start)')
    parser.add_argument('--name', help='session name (default: <workspace-directory>-qemu)')
    parser.add_argument('--detach', action='store_true', help='start without attaching a shell')
    parser.add_argument('--workdir', default=os.getcwd(), help='workspace directory (default: current directory)')
    parser.add_argument('--codex-home', default=os.environ.get('CODEX_HOME', str(Path.home() / '.codex')))
    parser.add_argument('--agents', choices=('codex',), default='codex')
    collab = parser.add_mutually_exclusive_group()
    collab.add_argument('--collab', dest='collab', action='store_true',
                        help='enable Collab inside the managed guest container')
    collab.add_argument('--no-collab', dest='collab', action='store_false',
                        help='disable Collab inside the managed guest container (default)')
    parser.set_defaults(collab=False)
    for category in ('skills', 'settings', 'plugins'):
        parser.add_argument('--agent-' + category, choices=('ro', 'rw'),
                            default='ro' if category == 'skills' else 'rw')
    parser.add_argument('--accel', choices=('kvm', 'tcg'), default='kvm')
    parser.add_argument('--cpus', type=int, default=4)
    parser.add_argument('--memory-mib', type=int, default=8192)
    parser.add_argument('--disk-gib', type=int, default=64)
    parser.add_argument('--boot-timeout', type=int)
    parser.add_argument('--timeout', type=int, default=7200)
    parser.add_argument('--state-dir', type=Path,
                        help='persistent VM directory (default: project setting or XDG state directory)')
    parser.add_argument('--runtime-dir', type=Path,
                        help='temporary files directory (default: project setting or system temporary directory)')
    parser.add_argument('--lock-fd', type=int, help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    args.workdir = str(Path(args.workdir).resolve())
    # Existing sessions remain stoppable/inspectable during project refresh,
    # including when their old host profile cannot be interpreted anymore.
    existing_control = args.command in ('stop', 'status', 'reset') and args.state_dir is not None
    if not existing_control and args.state_dir is not None and args.runtime_dir is not None:
        qemu_paths.project_settings(args.workdir)
    args.state_dir_explicit = args.state_dir is not None
    args.state_dir = qemu_paths.state_directory(args.workdir, args.state_dir)
    args.runtime_dir = qemu_paths.runtime_directory(args.workdir,
        args.runtime_dir if args.runtime_dir is not None or not existing_control else tempfile.gettempdir())
    if args.name is None:
        directory = Path(os.path.abspath(args.workdir)).name.lower()
        slug = re.sub(r'[^a-z0-9_-]+', '-', directory).strip('-_') or 'workspace'
        args.name = slug[:43] + '-qemu'
    if not re.fullmatch('[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}', args.name) or args.name == 'cache':
        parser.error('invalid session name')
    args.boot_timeout = args.boot_timeout or (600 if args.accel == 'kvm' else 1800)
    if min(args.cpus, args.memory_mib, args.disk_gib, args.boot_timeout, args.timeout) < 1:
        parser.error('resource sizes and deadlines must be positive')
    return args


def main(argv=None):
    arguments = list(sys.argv[1:] if argv is None else argv)
    os.umask(0o077)
    if arguments[:1] == ['audit']:
        return run_audit_command(arguments)
    args = parse_args(arguments)
    state = vm.secure_directory(vm.secure_directory(args.state_dir) / args.name)
    validate_state_files(state)
    if args.command in ('start', 'attach') and (state / 'session.json').exists():
        from nosh.setup import host
        saved = read_private_json(state / 'session.json')
        if saved.get('workspaceIdentity') != host.workspace_identity(args.workdir):
            raise ValueError(f'session belongs to another workspace identity; reset the stopped VM at {state}')
    if args.command == '_serve':
        serve(args, state)
        return 0
    if args.command == 'status':
        print(json.dumps(live_status(state), indent=2))
        return 0
    if args.command == 'stop':
        current = live_status(state, 'stop')
        deadline = time.monotonic() + 180
        while current['status'] in ('running', 'starting', 'stopping'):
            if time.monotonic() > deadline:
                raise ValueError('stop still pending; inspect status and session.log')
            time.sleep(1)
            current = live_status(state)
        print(json.dumps(current, indent=2))
        return 0 if current['status'] == 'stopped' else 1
    if args.command == 'reset':
        fd = state_lock(state)
        try:
            # Never remove a lock inode; another process may already have opened it.
            known = {'session.lock', 'session.json', 'status.json', 'guest.qcow2', 'seed.img',
                     'identity', 'identity.pub', 'guest-host', 'guest-host.pub',
                     'serial.log', 'virtiofs.log', 'session.log', 'install.log', 'qemu.log',
                     'audit-broker.log', 'audit-collector.log', 'audit-tunnel.log'}
            if any(entry.name not in known or entry.is_dir() for entry in state.iterdir()):
                raise ValueError('reset refused: session directory contains unmanaged files')
            if not (state / 'session.json').exists():
                raise ValueError('reset refused: no managed session configuration')
            for entry in state.iterdir():
                if entry.name == 'session.lock':
                    continue
                entry.unlink()
        finally:
            os.close(fd)
        print('nosh-qemu: VM reset; shared host workspace and Codex history retained')
        return 0
    if args.command == 'start' and live_status(state)['status'] != 'running':
        binary = preflight(args)
        fd = None
        try:
            with qemu_paths.guard_session_start(args.workdir, args.state_dir,
                                                explicit=args.state_dir_explicit):
                fd = state_lock(state)
                modes = {key: getattr(args, 'agent_' + key) for key in ('skills', 'settings', 'plugins')}
                policy = codex.policy(str(Path.home()), args.codex_home, args.workdir, modes,
                                             target_home=str(GUEST_HOME))
                config = {key: policy[key] for key in ('home', 'codex', 'workspace', 'modes')}
                config.update(uid=os.getuid(), gid=os.getgid(), repository=str(vm.REPOSITORY),
                              virtiofsd=binary, collab=args.collab, resourcePolicy=policy)
                from nosh.setup import host
                config['workspaceIdentity'] = host.workspace_identity(args.workdir)
                existing = state / 'session.json'
                if existing.exists():
                    saved = json.loads(existing.read_text())
                    if not saved.get('resourcePolicy') or saved['resourcePolicy'].get('version') != 2:
                        raise ValueError('session predates protected Codex exports; reset this stopped VM before starting')
                    normalized = {**saved, 'collab': saved.get('collab', False)}
                    if ({k: v for k, v in normalized.items() if k != 'resourcePolicy'}
                            != {k: v for k, v in config.items() if k != 'resourcePolicy'}):
                        raise ValueError('session workspace/profile/access changed; reset this stopped VM or use a new --name')
                write_json(existing, config)
        except BaseException:
            if fd is not None:
                os.close(fd)
            raise
        command = [sys.executable, __file__, '_serve', '--name', args.name,
                   '--workdir', args.workdir, '--state-dir', str(args.state_dir),
                   '--runtime-dir', str(args.runtime_dir)]
        command += ['--lock-fd', str(fd)]
        for key in ('accel', 'cpus', 'memory_mib', 'disk_gib', 'boot_timeout', 'timeout'):
            command += ['--' + key.replace('_', '-'), str(getattr(args, key))]
        try:
            with open(state / 'session.log', 'ab') as output:
                child = subprocess.Popen(command, start_new_session=True, stdin=subprocess.DEVNULL,
                                         stdout=output, stderr=subprocess.STDOUT, pass_fds=(fd,))
        finally:
            os.close(fd)
        print(f'nosh-qemu: watch startup: {shlex.join(["tail", "-n", "80", "-F", "--", str(state / "session.log")])}', flush=True)
        wait_for_session(args, state, child)
    if args.command == 'start' and args.detach:
        config = read_private_json(state / 'session.json')
        assert_resource_generation(config)
        attach = ['nosh', '--qemu', 'attach', '--name', args.name,
                  '--workdir', args.workdir, '--state-dir', str(args.state_dir)]
        print('nosh-qemu: ready; attach with ' + shlex.join(attach))
        return 0
    current = live_status(state)
    if current['status'] != 'running':
        raise ValueError('session is not ready; use start or inspect status')
    runtime = Path(current['runtime'])
    config = read_private_json(state / 'session.json')
    assert_resource_generation(config)
    guest = SessionGuest(args, {}, state, runtime, config)
    guest.port = current['port']
    print('nosh-qemu: exit detaches; stop ends the VM. Host Codex history remains persistent.', flush=True)
    terminal = terminal_environment()
    docker_command = ['docker', 'exec', '-it', '--user', f'{os.getuid()}:{os.getgid()}',
                      '--workdir', guest.config['workspace']]
    for key, value in terminal.items():
        if value is not None:
            docker_command += ['--env', f'{key}={value}']
    docker_command += ['nosh-qemu-codex']
    if terminal['TERM'] is None:
        docker_command += ['env', '-u', 'TERM', '-u', 'NOSH_CALLER_TERM']
    docker_command += session_command(['/bin/bash'], 'shell override')
    ssh_environment = dict(os.environ)
    for key, value in terminal_environment(bootstrap=True).items():
        if value is None:
            ssh_environment.pop(key, None)
        else:
            ssh_environment[key] = value
    return subprocess.call(['ssh', *guest.ssh_options(), '-tt', '-p', str(guest.port), 'noshqemu@127.0.0.1',
                            shlex.join(docker_command)], env=ssh_environment)


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (ValueError, OSError, vm.HarnessError) as error:
        emit(error, operation='QEMU session', next_steps=['Run nosh --qemu status with the same --name, --workdir and --state-dir options to inspect this session.'])
        sys.exit(2)
    except KeyboardInterrupt:
        emit(LaunchDiagnostic('QEMU command interrupted',
                              why='Interrupting the waiting command does not establish whether its detached session is still running.',
                              next_steps=['Run nosh --qemu status with the same session options before retrying; use nosh --qemu stop to end that session if needed.'],
                              expected='Status identifies whether the session is running, starting, stopped, or failed.'), operation='QEMU session')
        sys.exit(130)
