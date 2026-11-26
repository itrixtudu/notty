"""Host-owned setup operations and reconnectable PTY jobs for the web editor.

This module deliberately has no HTTP listener. The localhost launcher owns
authentication; browser input reaches only these typed operations. Workload
commands come from the validated project document and existing CLI planners.
"""
from __future__ import annotations

import codecs
import copy
from dataclasses import asdict
from datetime import datetime, timezone
import errno
import fcntl
import hashlib
import json
import os
from pathlib import Path
import pty
import re
import secrets
import select
import shutil
import signal
import stat
import struct
import subprocess
import sys
import termios
import threading
import time
from urllib.parse import parse_qs, urlsplit

# The PTY trampoline is launched with isolated Python, before executing the
# existing CLI. No fork/preexec_fn is used in the multithreaded HTTP process.
if __name__ == '__main__':
    if len(sys.argv) >= 3 and sys.argv[1] == '--pty':
        fcntl.ioctl(0, termios.TIOCSCTTY, 0)
        os.execvpe(sys.argv[2], sys.argv[2:], os.environ)
    if len(sys.argv) < 3 or sys.argv[1] not in ('--transfer', '--tools-init'):
        raise SystemExit('This module is an internal setup worker')
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from nosh import tool_cache
from nosh.setup import aliases, defaults, docker, host, image_metadata, image_graph, model, policy_library, state


MAX_OUTPUT = 262144
MAX_JOBS = 20
ACTIVE = frozenset(('running', 'stopping'))
PHASES = ('dev', 'build', 'run')
HOST_ACTIONS = frozenset(('verify', 'preflight', 'tooling', 'image-doctor', 'image-prepare',
                          'qemu-start', 'qemu-status', 'audit-status', 'audit-view',
                          'audit-follow', 'audit-verify', 'audit-export'))


class ApiError(ValueError):
    def __init__(self, status, message, code='invalid_request'):
        super().__init__(message)
        self.status = status
        self.code = code


def now():
    return datetime.now(timezone.utc).isoformat()


def object_fields(value, required=(), optional=()):
    if not isinstance(value, dict) or set(required) - value.keys() or value.keys() - set(required) - set(optional):
        raise ApiError(400, 'Missing or unknown request fields')
    return value


def text(value, label, maximum=4096):
    if not isinstance(value, str) or not value or len(value) > maximum or '\0' in value:
        raise ApiError(400, f'{label} must be a nonempty bounded string')
    return value


def integer(value, label, minimum=0, maximum=2147483647):
    if type(value) is not int or not minimum <= value <= maximum:
        raise ApiError(400, f'{label} must be an integer from {minimum} to {maximum}')
    return value


def private_directory(path):
    path = Path(path).absolute()
    if path.resolve() != path:
        raise ValueError('Setup state must not traverse symlinks')
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise ValueError('Setup state must be a private caller-owned directory')
    return path


class Backend:
    def __init__(self, workspace, repo=None, state_dir=None, *, grace_seconds=2.0):
        self.workspace = Path(workspace).resolve(strict=True)
        if not self.workspace.is_dir():
            raise ValueError('Workspace must be a directory')
        self.repo = Path(repo or Path(__file__).resolve().parents[3]).resolve(strict=True)
        key = hashlib.sha256(str(self.workspace).encode()).hexdigest()
        root = Path(os.environ.get('XDG_STATE_HOME') or Path.home() / '.local/state')
        self.state_dir = private_directory(state_dir or root / 'nosh/setup/web-jobs' / key)
        self.grace_seconds = grace_seconds
        self.lock = threading.RLock()
        self.jobs = []
        self.live = {}
        self.closed = False
        self._load_jobs()

    def _load_jobs(self):
        filename = self.state_dir / 'jobs.json'
        try:
            info = filename.lstat()
        except FileNotFoundError:
            return
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or info.st_mode & 0o077 or info.st_nlink != 1 or info.st_size > MAX_JOBS * (MAX_OUTPUT * 4 + 8192)):
            raise ValueError('Unsafe setup job history')
        fd = os.open(filename, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, encoding='utf8') as stream:
            value = json.load(stream)
        if not isinstance(value, dict) or value.get('schemaVersion') != 1 or value.get('workspace') != str(self.workspace):
            raise ValueError('Invalid setup job history')
        jobs = value.get('jobs')
        if not isinstance(jobs, list) or len(jobs) > MAX_JOBS:
            raise ValueError('Invalid setup job history')
        for job in jobs:
            if (not isinstance(job, dict) or not re.fullmatch('[a-f0-9]{32}', job.get('id', ''))
                    or not isinstance(job.get('output'), str) or len(job['output']) > MAX_OUTPUT):
                raise ValueError('Invalid setup job entry')
            if job.get('status') in ACTIVE:
                job.update(status='interrupted', finishedAt=now(), exitCode=None)
        self.jobs = jobs
        self._persist()

    def _persist(self):
        temporary = self.state_dir / ('.jobs-' + secrets.token_hex(8))
        try:
            fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, 'w', encoding='utf8') as stream:
                json.dump({'schemaVersion': 1, 'workspace': str(self.workspace), 'jobs': self.jobs}, stream)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, self.state_dir / 'jobs.json')
        finally:
            temporary.unlink(missing_ok=True)

    def _document(self):
        document = model.load_document(self.workspace)
        if document is not None:
            return document, document['revision'], True
        document = model.default_document(self.workspace)
        document["workloads"]["dev"]["image"].update(source="existing", reference="", target="")
        return document, 0, False

    def _reviews(self):
        if not os.environ.get('NOSH_SETUP_SESSION_DIR'):
            return []
        from nosh.setup.web_reviews import list_reviews
        return list_reviews()

    def _state(self):
        document, revision, configured = self._document()
        return {'document': document, 'revision': revision, 'configured': configured,
                'effectiveDevImage': defaults.image_selection(document['workloads']['dev'], document.get('imageGraph')),
                'workspace': str(self.workspace), 'sourceBinding': state.source_binding_status(self.workspace, self.repo),
                'compatibility': model.compatibility_diagnostics(document, self.workspace),
                'jobs': [self._public_job(job, output=False) for job in self.jobs], 'reviews': self._reviews(),
                'featureSnapshots': self._feature_snapshots(document)}

    def _feature_snapshots(self, document):
        snapshots = {}
        selected = {entry['image']['dockerfile'] for entry in document['workloads'].values()
                    if entry['image']['source'] == 'dockerfile'}
        selected.update(str(item.dockerfile.relative_to(self.workspace))
                        for item in docker.discover_project_dockerfiles(self.workspace))
        for relative in selected:
            try:
                image_metadata.read(self.workspace, relative, snapshots, compatibility=False)
            except (ValueError, OSError):
                # A malformed or missing image remains visible for correction.
                continue
        return {str(Path(path).relative_to(self.workspace)): hashlib.sha256(content).hexdigest()
                for path, content in snapshots.items()}

    def _save_project(self, document, revision, expected_features):
        validated = model.validate_document(document, self.workspace, compatibility=False)
        before = model.compatibility_diagnostics(self._document()[0], self.workspace)
        after = model.compatibility_diagnostics(validated, self.workspace)
        for group in ('workloads', 'nodes'):
            for key, issues in after[group].items():
                for issue in issues:
                    if issue not in before[group].get(key, []):
                        raise ApiError(400, issue['message'], 'incompatible_selection')
        if not isinstance(expected_features, dict):
            raise ApiError(400, 'featureSnapshots must be an object')
        snapshots = {}
        for workload in validated['workloads'].values():
            image = workload['image']
            if image['source'] != 'dockerfile':
                continue
            path = self.workspace / image['dockerfile']
            if not path.exists() and not image['features']:
                continue
            try:
                image_metadata.read(self.workspace, image['dockerfile'], snapshots, compatibility=False)
            except (OSError, ValueError):
                if not image['features'] and image['dockerfile'] not in expected_features:
                    continue
                raise
            content = snapshots[str(path)]
            if expected_features.get(image['dockerfile']) != hashlib.sha256(content).hexdigest():
                raise ApiError(409, 'Dockerfile changed or has not been loaded; reload before saving features',
                               'revision_conflict')
        return model.save_document(self.workspace, validated, revision, feature_snapshots=snapshots, compatibility=False)

    def _host_state(self):
        _, _, binding, document = host.open_profile(self.workspace, create=True)
        actions = [{key: value for key, value in item.items() if key != 'argv'}
                   for item in host.configuration_actions(document, binding) if item['key'] in HOST_ACTIONS]
        return {'document': document, 'schema': host.SCHEMA, 'actions': actions}

    def _idle(self):
        if self.closed:
            raise ApiError(503, 'Setup is shutting down', 'shutting_down')
        if any(job['status'] in ACTIVE for job in self.jobs):
            raise ApiError(409, 'Wait for the active action or stop it before continuing', 'job_active')

    def _revision(self, value):
        expected = integer(value, 'revision')
        actual = self._document()[1]
        if expected != actual:
            raise model.RevisionConflictError(expected, actual)
        return actual

    def _preferences(self):
        return {'defaults': defaults.load(), 'aliases': aliases.load_scopes(self.workspace), 'toolCache': tool_cache.preferences()}

    def _save_preferences(self, body):
        object_fields(body, ('defaults', 'aliases', 'expected'), ('toolCache',))
        self._idle()
        current = self._preferences()
        if current != body['expected']:
            raise ApiError(409, 'Preferences changed; reload before saving', 'revision_conflict')
        candidate = {'defaults': defaults.validate(body['defaults']), 'toolCache': tool_cache.validate_preferences(body.get('toolCache', current['toolCache']))}
        object_fields(body['aliases'], ('project', 'global'))
        candidate['aliases'] = {scope: aliases.validate(body['aliases'][scope]) for scope in ('project', 'global')}
        try:
            tool_cache.save_preferences(candidate['toolCache'])
            defaults.save(candidate['defaults'])
            aliases.save(candidate['aliases']['global'])
            aliases.save(candidate['aliases']['project'], self.workspace)
        except Exception:
            tool_cache.save_preferences(current['toolCache'])
            defaults.save(current['defaults'])
            aliases.save(current['aliases']['global'])
            aliases.save(current['aliases']['project'], self.workspace)
            raise
        return candidate

    def _catalog(self):
        from nosh.setup.container_image import discover
        capabilities = json.loads((self.repo / 'config/nosh-capabilities.json').read_text())['capabilities']
        images, image_error = [], None
        if shutil.which('docker'):
            try:
                images = [asdict(item) for item in docker.discover_local_images()]
            except (ValueError, OSError) as error:
                image_error = str(error)
        else:
            image_error = 'Docker is missing; provide Docker to discover images and run workloads.'
        dockerfiles = [dict(asdict(item), dockerfile=str(item.dockerfile.relative_to(self.workspace)),
                            context=str(item.context.relative_to(self.workspace)))
                       for item in docker.discover_project_dockerfiles(self.workspace)]
        return {'defaultDocument': model.default_document(self.workspace), 'features': capabilities,
                'images': images, 'imageError': image_error, 'dockerfiles': dockerfiles,
                'projectDockerfiles': discover(self.workspace)['dockerfiles'],
                'preferences': self._preferences(), 'policyInputs': policy_library.list_inputs(),
                'hostSchema': host.SCHEMA}

    def _graph_preview(self, graph, *, refresh=False):
        cached = getattr(self, '_graph_inventory', None)
        if refresh or cached is None or time.monotonic() - cached[0] > 10:
            images, error = (), ''
            if shutil.which('docker'):
                try:
                    images = docker.discover_local_images()
                except (ValueError, OSError) as failure:
                    error = str(failure)
            else:
                error = 'Docker is unavailable. Provide Docker to inspect or compose images.'
            cached = self._graph_inventory = (time.monotonic(), images, error)
        result = image_graph.preview(graph, self.workspace, self.repo, cached[1])
        result['imageError'] = cached[2]
        return result

    def _workspace_file(self, value, label='path', *, exists=False):
        raw = text(value, label)
        relative = Path(raw)
        if relative.is_absolute() or '..' in relative.parts:
            raise ApiError(400, f'{label} must be relative to the selected workspace')
        path = self.workspace / relative
        if path.resolve(strict=exists) != path or not path.is_relative_to(self.workspace) or path == self.workspace:
            raise ApiError(400, f'{label} must stay in the workspace without symlinks')
        return str(path)

    def _review_path(self, value, kind):
        from nosh.setup.web_reviews import resolve_review
        review = text(value, 'review', 64)
        if not re.fullmatch('[a-f0-9]{64}', review):
            raise ApiError(400, 'review must be a setup review session ID')
        if not any(item['id'] == review and item['kind'] == kind for item in self._reviews()):
            raise ApiError(400, f'Select a {kind} review from this setup instance')
        return str(resolve_review(review, sync=True))

    def _capture_command(self, operation, capture_id=None, privileged=False):
        command = ['bash', str(self.repo / 'scripts/nosh.sh'), 'capture', operation]
        if privileged:
            document = host.open_profile(self.workspace, create=False)[3]
            prefix = document['profile']['host']['guardPrefix']
            command = ['sudo', '-n', '--', host.checked_guard(prefix), 'capture', operation]
        if capture_id:
            command.append(capture_id)
        command.append('--json')
        result = subprocess.run(command, capture_output=True, text=True, check=False,
                                timeout=90 if operation == 'stop' else 45)
        if result.returncode:
            raise ApiError(409, result.stderr.strip()[-2000:] or 'Capture management failed')
        return json.loads(result.stdout)

    def _captures(self):
        sessions = []
        errors = []
        for privileged in (False, True):
            try:
                result = self._capture_command('list', privileged=privileged)
                sessions += [{**item, 'privileged': privileged} for item in result.get('captures', [])
                             if item.get('ownerUid') == os.getuid() and item.get('workspace') == str(self.workspace)]
            except (ApiError, ValueError, OSError, subprocess.TimeoutExpired) as error:
                errors.append(str(error))
        return {'captures': sessions, 'errors': errors}

    def _capture_action(self, capture_id, operation):
        if not re.fullmatch(r'[A-Za-z0-9_.-]{1,128}', capture_id):
            raise ApiError(400, 'Invalid capture identity')
        selected = next((item for item in self._captures()['captures'] if item['captureId'] == capture_id), None)
        if selected is None:
            raise ApiError(404, 'Capture does not belong to this workspace')
        return self._capture_command(operation, capture_id, selected['privileged'])

    def _command(self, action, phase, options):
        """Build argv exclusively from a finite action/option vocabulary."""
        command = [sys.executable, '-I', '-S', str(self.repo / 'scripts/nosh-setup.py')]
        workdir = ['--workdir', str(self.workspace)]
        if phase not in PHASES:
            raise ApiError(400, 'phase must be dev, build, or run')
        if action == 'compose-image':
            object_fields(options, ('nodeId',))
            identifier = text(options['nodeId'], 'nodeId', 64)
            graph = self._document()[0].get('imageGraph', image_graph.empty())
            image_graph.validate_selection(graph, identifier, self.workspace, self.repo)
            return [sys.executable, '-I', '-S', str(self.repo / 'scripts/nosh-setup-image-graph.py'),
                    '--workdir', str(self.workspace), '--node', identifier]
        if action in ('compose', 'build', 'start', 'profile'):
            allowed = ('kind', 'duration', 'httpCapture') if action == 'profile' else ('shell',) if action == 'start' else ()
            object_fields(options, optional=allowed)
            if action == 'start' and phase == 'build':
                raise ApiError(400, 'Use Build for the BUILD workload')
            command += [action, phase] + workdir
            if action == 'profile':
                kind = options.get('kind', 'net')
                if kind not in ('net', 'tools', 'exec'):
                    raise ApiError(400, 'Invalid profile kind')
                command += ['--kind', kind]
                if kind == 'tools':
                    if phase != 'dev' or set(options) - {'kind'}:
                        raise ApiError(400, 'Tool history profiling supports DEV without duration or capture overrides')
                    destination = self.state_dir / ('tools-report-' + secrets.token_hex(16))
                    return [sys.executable, '-I', '-S', str(Path(__file__).resolve()), '--tools-init',
                            str(self.workspace), str(self.repo), str(destination)]
                workload = self._document()[0]['workloads'][phase]
                if workload['mode'] == 'enforce':
                    raise ApiError(400, 'Profiling with enforcement is not currently implemented.')
                if phase == 'build':
                    if kind == 'exec':
                        raise ApiError(400, 'BUILD executable profiling is not currently implemented.')
                    if workload.get('containerImage', {}).get('enabled'):
                        raise ApiError(400, 'Container image archive profiling is not currently implemented.')
                    if 'duration' in options:
                        raise ApiError(400, 'Observation duration is available only for DEV and RUN profiling.')
                if 'duration' in options:
                    command += ['--duration', str(integer(options['duration'], 'duration', 1, 86400))]
                if 'httpCapture' in options:
                    if options['httpCapture'] not in ('none', 'mitmproxy', 'burp'):
                        raise ApiError(400, 'Invalid HTTP capture mode')
                    command += ['--http-capture', options['httpCapture']]
            elif 'shell' in options:
                if type(options['shell']) is not bool:
                    raise ApiError(400, 'shell must be a boolean')
                if options['shell']:
                    command += ['--shell']
            return command
        if action in ('refresh', 'adopt-source'):
            object_fields(options)
            return command + [action] + workdir
        if action == 'host-action':
            object_fields(options, ('key',))
            if options['key'] not in HOST_ACTIONS:
                raise ApiError(400, 'Unsupported host action')
            _, _, binding, document = host.open_profile(self.workspace, create=True)
            selected = next((item for item in host.configuration_actions(document, binding)
                             if item['key'] == options['key']), None)
            if selected is None or selected['blocked']:
                raise ApiError(400, selected['blocked'] if selected else 'Host action is unavailable')
            command = list(selected['argv'])
            if command[:2] == ['sudo', '--']:
                command[2] = host.checked_guard(document['profile']['host']['guardPrefix'])
            return command
        if action == 'review':
            object_fields(options, ('revision',))
            if phase == 'build':
                raise ApiError(400, 'Runtime review requires DEV or RUN')
            return command + ['review', phase, '--revision', text(options['revision'], 'revision', 256)] + workdir
        if action == 'activate':
            object_fields(options, ('review', 'decisionDigest', 'confirmed'))
            if options['confirmed'] is not True or phase == 'build':
                raise ApiError(400, 'Explicit confirmation and a runtime workload are required')
            digest = text(options['decisionDigest'], 'decisionDigest', 71)
            if not re.fullmatch('(sha256:)?[a-f0-9]{64}', digest):
                raise ApiError(400, 'Invalid decision digest')
            return command + ['activate', phase, '--review', self._review_path(options['review'], 'network'),
                              '--decision-digest', digest, '--yes'] + workdir
        if action.startswith('tools-') and action in ('tools-review', 'tools-check', 'tools-apply', 'tools-status'):
            required = () if action in ('tools-status', 'tools-review') else ('review',)
            optional = ('policyDigest', 'confirmed') if action == 'tools-apply' else ('review',) if action == 'tools-review' else ()
            object_fields(options, required, optional)
            command = ['bash', str(self.repo / 'scripts/nosh-tools.sh'), action[6:]] + workdir
            if action != 'tools-status':
                if 'review' in options:
                    report = self._review_path(options['review'], 'tools')
                else:
                    report = host.open_profile(self.workspace, create=True)[3]['profile']['host']['toolReport']
                    if not report:
                        raise ApiError(400, 'Profile DEV tools first, or select a saved report in host settings')
                command += ['--review', report]
            if action == 'tools-apply':
                if options.get('confirmed') is not True:
                    raise ApiError(400, 'Explicit confirmation is required')
                digest = text(options.get('policyDigest'), 'policyDigest', 71)
                if not re.fullmatch('(sha256:)?[a-f0-9]{64}', digest):
                    raise ApiError(400, 'Invalid tool policy digest')
                command += ['--policy-digest', digest, '--yes']
            return command
        if action == 'signing':
            object_fields(options)
            return [sys.executable, '-I', '-S', str(self.repo / 'scripts/nosh-signing-setup.py')] + workdir
        if action in ('export', 'settings-export', 'settings-import', 'ci'):
            object_fields(options, ('profile', 'outputDir') if action == 'ci' else
                          ('profile',) if action == 'settings-import' else ('output',))
            if action == 'export':
                return command + ['export', '--output', self._workspace_file(options['output'])] + workdir
            if action == 'ci':
                return command + ['ci', '--profile', self._workspace_file(options['profile'], exists=True),
                                  '--output-dir', self._workspace_file(options['outputDir'])] + workdir
            operation = action.removeprefix('settings-')
            field = 'profile' if operation == 'import' else 'output'
            return command + ['settings', operation, '--' + field,
                              self._workspace_file(options[field], exists=operation == 'import')] + workdir
        if action == 'policies-import':
            object_fields(options, ('file',), ('name', 'revision', 'kind', 'include'))
            command += ['policies', 'import', self._workspace_file(options['file'], exists=True)] + workdir
            for field in ('name', 'revision', 'kind'):
                if field in options:
                    command += ['--' + field, text(options[field], field, 256)]
            includes = options.get('include', [])
            if not isinstance(includes, list) or len(includes) > 64:
                raise ApiError(400, 'include must be a bounded list')
            for include in includes:
                command += ['--include', text(include, 'include', 256)]
            return command
        if action in ('policies-export', 'transfer'):
            if action == 'policies-export':
                object_fields(options, ('output',))
                category, operation, filename = 'net', 'export', options['output']
            else:
                object_fields(options, ('category', 'operation', 'file'))
                category, operation, filename = options['category'], options['operation'], options['file']
                if category not in ('settings', 'ci', 'net', 'tools') or operation not in ('import', 'export'):
                    raise ApiError(400, 'Invalid transfer category or operation')
            path = self._workspace_file(filename, exists=operation == 'import')
            return [sys.executable, '-I', '-S', str(Path(__file__).resolve()), '--transfer', category, operation,
                    str(self.workspace), str(self.repo), path]
        if action in ('policies-attach', 'policies-detach', 'policies-compose'):
            object_fields(options, () if action == 'policies-compose' else ('name', 'revision'))
            command += ['policies', action.removeprefix('policies-'), phase] + workdir
            for field in ('name', 'revision'):
                if field in options:
                    command += ['--' + field, text(options[field], field, 256)]
            return command
        if action == 'policies-mcp':
            object_fields(options, ('name', 'revision'), ('collab', 'notty', 'destination', 'topology', 'direction'))
            command += ['policies', 'mcp', '--name', text(options['name'], 'name', 256),
                        '--revision', text(options['revision'], 'revision', 256)] + workdir
            for flag in ('collab', 'notty'):
                if type(options.get(flag, False)) is not bool:
                    raise ApiError(400, f'{flag} must be a boolean')
                if options.get(flag):
                    command += ['--' + flag]
            for field, choices in (('topology', ('same-container', 'container', 'host', 'external')),
                                   ('direction', ('egress', 'ingress'))):
                if field in options:
                    if options[field] not in choices:
                        raise ApiError(400, f'Invalid {field}')
                    command += ['--' + field, options[field]]
            if 'destination' in options:
                command += ['--destination', text(options['destination'], 'destination', 256)]
            return command
        raise ApiError(400, 'Unknown setup action')

    def _public_job(self, job, *, output=True, cursor=None):
        result = dict(job)
        if not output:
            result.pop('output', None)
        elif cursor is not None:
            start = max(job['baseCursor'], min(cursor, job['cursor']))
            result['output'] = job['output'][start - job['baseCursor']:]
            result['outputStart'] = start
        return result

    def _find_job(self, job_id):
        for job in self.jobs:
            if job['id'] == job_id:
                return job
        raise ApiError(404, 'Unknown setup job', 'not_found')

    def _append(self, job, output):
        job['output'] += output
        job['cursor'] += len(output)
        if len(job['output']) > MAX_OUTPUT:
            job['output'] = job['output'][-MAX_OUTPUT:]
        job['baseCursor'] = job['cursor'] - len(job['output'])
        job['outputStart'] = job['baseCursor']

    def _start(self, body):
        object_fields(body, ('action', 'revision'), ('phase', 'options'))
        self._idle()
        revision = self._revision(body['revision'])
        action = text(body['action'], 'action', 64)
        phase = body.get('phase', 'dev')
        options = body.get('options', {})
        argv = self._command(action, phase, options)
        if action not in ('refresh', 'adopt-source', 'signing'):
            state.check_source_binding(self.workspace, self.repo)
            if not revision:
                raise ApiError(409, 'Save project settings before starting an action', 'not_configured')
        job = {'id': secrets.token_hex(16), 'action': action, 'phase': phase,
               'revision': revision, 'status': 'running', 'exitCode': None,
               'startedAt': now(), 'finishedAt': None, 'output': '', 'baseCursor': 0,
               'outputStart': 0, 'cursor': 0, 'terminal': True}
        if action == 'compose-image':
            job['imageNodeId'] = options['nodeId']
        elif action == 'compose':
            selected_image = self._document()[0]['workloads'][phase]['image']
            if selected_image['source'] == 'managed':
                job['imageNodeId'] = selected_image['nodeId']
        master, slave = pty.openpty()
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack('HHHH', 24, 100, 0, 0))
        environment = dict(os.environ, TERM='xterm-256color', PYTHONUNBUFFERED='1',
                           NOSH_SETUP_WEB_JOB=job['id'], NOSH_SETUP_EXPECTED_REVISION=str(revision))
        try:
            process = subprocess.Popen([sys.executable, '-I', '-S', str(Path(__file__).resolve()), '--pty', *argv],
                                       cwd=self.workspace, env=environment, stdin=slave, stdout=slave,
                                       stderr=slave, start_new_session=True, close_fds=True)
        except BaseException:
            os.close(master)
            raise
        finally:
            os.close(slave)
        os.set_blocking(master, False)
        control = {'process': process, 'master': master, 'stopped': threading.Event(),
                   'done': threading.Event(), 'input': b''}
        self.jobs = (self.jobs + [job])[-MAX_JOBS:]
        self.live[job['id']] = control
        try:
            self._persist()
        except BaseException:
            self._terminate(process)
            process.wait()
            os.close(master)
            self.live.pop(job['id'], None)
            self.jobs.remove(job)
            raise
        worker = threading.Thread(target=self._read_job, args=(job, control), daemon=True,
                                  name='nosh-setup-' + job['id'])
        control['thread'] = worker
        worker.start()
        return self._public_job(job)

    def _terminate(self, process):
        for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGKILL):
            try:
                os.killpg(process.pid, sig)
            except ProcessLookupError:
                return
            if sig == signal.SIGKILL:
                return
            deadline = time.monotonic() + self.grace_seconds
            while time.monotonic() < deadline:
                process.poll()
                try:
                    os.killpg(process.pid, 0)
                except ProcessLookupError:
                    return
                time.sleep(0.025)

    def _read_job(self, job, control):
        process, master = control['process'], control['master']
        decoder = codecs.getincrementaldecoder('utf8')(errors='replace')
        last_persist = time.monotonic()
        exited_at = None
        try:
            while True:
                with self.lock:
                    writable = [master] if control['input'] else []
                readable, writable, _ = select.select([master], writable, [], 0.1)
                if writable:
                    with self.lock:
                        try:
                            written = os.write(master, control['input'][:4096])
                            control['input'] = control['input'][written:]
                        except BlockingIOError:
                            pass
                if readable:
                    try:
                        chunk = os.read(master, 16384)
                    except OSError as error:
                        if error.errno == errno.EIO:
                            break
                        if error.errno == errno.EAGAIN:
                            continue
                        raise
                    if not chunk:
                        break
                    with self.lock:
                        self._append(job, decoder.decode(chunk))
                if process.poll() is not None:
                    exited_at = exited_at or time.monotonic()
                    if time.monotonic() - exited_at > self.grace_seconds:
                        # A descendant must not keep a completed job's PTY alive.
                        self._terminate(process)
                        break
                if time.monotonic() - last_persist > 1:
                    with self.lock:
                        self._persist()
                    last_persist = time.monotonic()
            code = process.wait()
            stopping = control.get('stopThread')
            if stopping:
                stopping.join()
            else:
                self._terminate(process)
            with self.lock:
                self._append(job, decoder.decode(b'', final=True))
                job.update(exitCode=130 if control['stopped'].is_set() else code,
                           status='cancelled' if control['stopped'].is_set() else 'succeeded' if code == 0 else 'failed')
        except BaseException as error:
            self._terminate(process)
            process.wait()
            with self.lock:
                self._append(job, '\r\nSetup job failed: ' + str(error) + '\r\n')
                job.update(status='failed', exitCode=1)
        finally:
            with self.lock:
                job['finishedAt'] = now()
                os.close(master)
                self.live.pop(job['id'], None)
                try:
                    self._persist()
                finally:
                    control['done'].set()

    def _stop(self, job):
        control = self.live.get(job['id'])
        if control and not control['stopped'].is_set():
            control['stopped'].set()
            job['status'] = 'stopping'
            stopper = threading.Thread(target=self._terminate, args=(control['process'],), daemon=True)
            control['stopThread'] = stopper
            stopper.start()
        return self._public_job(job)

    def _dispatch(self, method, path, body):
        target = urlsplit(path)
        route = target.path
        if route == '/api/setup/state':
            if method == 'GET':
                return self._state()
            if method == 'PUT':
                object_fields(body, ('document', 'revision'), ('featureSnapshots',))
                self._idle()
                self._revision(body['revision'])
                state.check_source_binding(self.workspace, self.repo)
                self._save_project(body['document'], body['revision'], body.get('featureSnapshots', {}))
                return self._state()
        if route == '/api/setup/catalog' and method == 'GET':
            return self._catalog()
        if route == '/api/setup/image-graph':
            if method == 'GET':
                return self._graph_preview(self._document()[0].get('imageGraph', image_graph.empty()), refresh=True)
            if method == 'POST':
                object_fields(body, ('graph',), ('refresh',))
                if type(body.get('refresh', False)) is not bool:
                    raise ApiError(400, 'refresh must be a boolean')
                return self._graph_preview(body['graph'], refresh=body.get('refresh', False))
        if route == '/api/setup/image-metadata' and method == 'GET':
            relative = parse_qs(target.query).get('file', [''])[0]
            filename = self._workspace_file(relative, exists=True)
            snapshots = {}
            features = image_metadata.read(self.workspace, relative, snapshots, compatibility=False)
            return {'file': relative, 'features': features,
                    'snapshot': hashlib.sha256(snapshots[filename]).hexdigest()}
        if route == '/api/setup/reviews' and method == 'GET':
            return {'reviews': self._reviews()}
        if route == '/api/setup/preferences':
            if method == 'GET':
                return self._preferences()
            if method == 'PUT':
                return self._save_preferences(body)
        if route == '/api/setup/host':
            if method == 'GET':
                return self._host_state()
            if method == 'PUT':
                object_fields(body, ('profile', 'expected'))
                self._idle()
                host.save_profile(self.workspace, body['profile'], body['expected'])
                return self._host_state()
        if route == '/api/setup/captures' and method == 'GET':
            return self._captures()
        capture_match = re.fullmatch(r'/api/setup/captures/([A-Za-z0-9_.-]{1,128})/(open|stop|reconcile)', route)
        if capture_match and method == 'POST':
            object_fields(body)
            return self._capture_action(capture_match[1], capture_match[2])
        if route == '/api/setup/jobs':
            if method == 'GET':
                return {'jobs': [self._public_job(job, output=False) for job in self.jobs]}
            if method == 'POST':
                return self._start(body)
        match = re.fullmatch(r'/api/setup/jobs/([a-f0-9]{32})(?:/(input|resize|stop))?', route)
        if match:
            job = self._find_job(match[1])
            operation = match[2]
            if method == 'GET' and operation is None:
                cursor = parse_qs(target.query).get('cursor', [None])[0]
                if cursor is not None:
                    if not re.fullmatch(r'\d{1,16}', cursor):
                        raise ApiError(400, 'Invalid output cursor')
                    cursor = int(cursor)
                return self._public_job(job, cursor=cursor)
            if method == 'POST' and operation:
                if operation == 'stop':
                    object_fields(body)
                    return self._stop(job)
                control = self.live.get(job['id'])
                if control is None or job['status'] != 'running':
                    raise ApiError(409, 'Job is no longer accepting terminal input', 'job_finished')
                if operation == 'input':
                    object_fields(body, ('data',))
                    if not isinstance(body['data'], str) or len(body['data']) > 65536:
                        raise ApiError(400, 'Terminal input must be a bounded string')
                    data = body['data'].encode('utf8')
                    if len(control['input']) + len(data) > 65536:
                        raise ApiError(429, 'Terminal input is busy; retry', 'input_busy')
                    control['input'] += data
                    return {'accepted': len(data)}
                if operation == 'resize':
                    object_fields(body, ('cols', 'rows'))
                    size = struct.pack('HHHH', integer(body['rows'], 'rows', 1, 500),
                                       integer(body['cols'], 'cols', 1, 1000), 0, 0)
                    fcntl.ioctl(control['master'], termios.TIOCSWINSZ, size)
                    return {'resized': True}
        raise ApiError(404, 'Unknown setup endpoint or method', 'not_found')

    def dispatch(self, method, path, body=None):
        try:
            with self.lock:
                return self._dispatch(method, path, body)
        except ApiError:
            raise
        except model.RevisionConflictError as error:
            raise ApiError(409, str(error), 'revision_conflict') from error
        except (ValueError, OSError) as error:
            raise ApiError(400, str(error)) from error

    def shutdown(self):
        with self.lock:
            self.closed = True
            controls = list(self.live.values())
            for job in self.jobs:
                if job['status'] in ACTIVE:
                    self._stop(job)
        for control in controls:
            control['done'].wait()


def worker_main(argv):
    """Fixed internal operations which need a job lifetime, but no public CLI."""
    if len(argv) == 6 and argv[0] == '--transfer':
        from nosh.setup import transfers
        _, category, operation, workspace, repo, filename = argv
        if category not in transfers.CATEGORIES or operation not in ('import', 'export'):
            raise ValueError('Invalid setup transfer')
        if operation == 'export':
            result = transfers.export(category, workspace, repo, filename)
        else:
            result = transfers.import_(category, workspace, repo, filename,
                                       expected=transfers.snapshot(category, workspace))
        print(json.dumps(result, indent=2))
        return 0
    if len(argv) == 4 and argv[0] == '--tools-init':
        _, workspace, repo, destination = argv
        result = subprocess.run(['bash', str(Path(repo) / 'scripts/nosh-tools.sh'), 'init',
                                 '--workdir', workspace, '--scope', 'repo', '--no-prompt',
                                 '--output-dir', destination], check=False)
        if result.returncode:
            return result.returncode
        current = host.open_profile(workspace, create=True)[3]
        profile = copy.deepcopy(current['profile'])
        profile['host'].update(toolReport=destination, toolPolicyDigest='')
        host.save_profile(workspace, profile, current)
        from nosh.setup.web_reviews import register
        print(json.dumps({'review': register('tools', destination)}, indent=2))
        return 0
    raise ValueError('Invalid setup worker invocation')


if __name__ == '__main__':
    try:
        raise SystemExit(worker_main(sys.argv[1:]))
    except (ValueError, OSError) as error:
        print('nosh setup: ' + str(error), file=sys.stderr)
        raise SystemExit(2)
