"""Ordinary workload side of the Guard HTTP inspection protocol."""

from contextlib import contextmanager
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

from nosh.guard_paths import installed_guard

CONFIG_LABEL = 'io.notty.setup.http-inspection'
CAPTURE_LABEL = 'io.notty.guard.inspection'


def normalize(raw):
    if not isinstance(raw, dict) or set(raw) - {'provider', 'failureMode', 'rules', 'archive'}:
        raise ValueError('expected provider, failureMode, rules and archive')
    value = {'provider': 'none', 'failureMode': 'best-effort', 'rules': [], 'archive': False, **raw}
    if value['provider'] not in ('none', 'mitmproxy', 'burp'):
        raise ValueError('provider must be none, mitmproxy or burp')
    if value['failureMode'] not in ('best-effort', 'required'):
        raise ValueError('failureMode must be best-effort or required')
    if not isinstance(value['archive'], bool):
        raise ValueError('archive must be a boolean')
    rules = value['rules']
    if not isinstance(rules, list) or len(rules) > 32:
        raise ValueError('rules must be a list with at most 32 keywords')
    ids = set()
    for rule in rules:
        if not isinstance(rule, dict) or set(rule) != {'id', 'keyword'}:
            raise ValueError('each scan rule requires an id and keyword')
        key, word = rule['id'], rule['keyword']
        if not isinstance(key, str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,63}', key) or key in ids:
            raise ValueError('scan rule IDs must be distinct 1–64 character identifiers')
        if not isinstance(word, str) or not 1 <= len(word.encode()) <= 256 or re.search(r'[\x00-\x1f\x7f]', word):
            raise ValueError('each scan keyword requires 1–256 UTF-8 bytes without control characters')
        ids.add(key)
    return value


def fingerprint(config):
    value = normalize(config)
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def command(arguments, *, run=subprocess.run):
    result = run([*installed_guard(), 'inspection', *arguments], text=True, capture_output=True,
                 check=False, timeout=180)
    if result.returncode:
        raise ValueError(result.stderr.strip()[-2000:] or 'Guard inspection command failed')
    return json.loads(result.stdout)


def verified_workload_projection(container, *, run=subprocess.run):
    """Verify Guard-owned read-only bindings before checking the ordinary mount policy."""
    config = container.get('Config') or {}
    capture = (config.get('Labels') or {}).get(CAPTURE_LABEL)
    if not capture:
        return container
    receipt = command(['status', '--id', capture], run=run)
    if receipt['captureId'] != capture or receipt['containerId'] != container.get('Id'):
        raise ValueError('Guard inspection belongs to a different container')
    expected = {m['target']: m['source'] for m in receipt['mounts'] if m.get('readOnly') is True}
    if len(expected) != len(receipt['mounts']):
        raise ValueError('invalid inspection mount receipt')
    retained = []
    for mount in container.get('Mounts', []):
        target = mount.get('Destination')
        if target not in expected:
            retained.append(mount)
            continue
        if mount.get('Type') != 'bind' or mount.get('RW') is not False or mount['Source'] != expected.pop(target):
            raise ValueError('inspection mount differs from Guard receipt')
    if expected:
        raise ValueError('a Guard inspection mount is missing')
    actual = dict(entry.split('=', 1) for entry in config.get('Env', []) if '=' in entry)
    if any(actual.get(k) != v for k, v in receipt['environment'].items()):
        raise ValueError('inspection environment differs from Guard receipt')
    return {**container, 'Mounts': retained, 'Config': {**config, 'Env': [
            entry for entry in config.get('Env', []) if entry.partition('=')[0] not in receipt['environment']]}}


@contextmanager
def prepared(config, workspace, phase, *, image=None, run=subprocess.run):
    value = normalize(config)
    if value['provider'] == 'none':
        yield None
        return
    request = {'workdir': str(Path(workspace).resolve()), 'phase': phase,
               'provider': value['provider'], 'failureMode': value['failureMode'],
               'scanRules': value['rules'], 'retainFlows': value['archive']}
    if image:
        request['image'] = image
    receipt = command(['prepare', '--json-input', json.dumps(request)], run=run)
    capture_id = receipt['captureId']
    print(f'HTTP inspection capture {capture_id}', file=sys.stderr)
    if not receipt.get('networkName') and receipt.get('gaps'):
        detail = receipt.get('inspectionError') or 'collector unavailable'
        print(f'This workload will start without HTTP inspection. Guard recorded the gap: {detail}', file=sys.stderr)
    try:
        yield receipt
    except BaseException:
        try:
            command(['stop', '--id', capture_id], run=run)
        except (OSError, ValueError, subprocess.SubprocessError) as cleanup:
            print(f'Guard cleanup pending for capture {capture_id}: {cleanup}', file=sys.stderr)
        raise


def docker_options(receipt):
    options = []
    for mount in receipt['mounts']:
        source, target = mount['source'], mount['target']
        if (mount.get('readOnly') is not True or not Path(source).is_absolute() or not Path(target).is_absolute()
                or any(c in source + target for c in ',\n\x00')):
            raise ValueError('Guard returned an invalid inspection mount')
        options.extend(('--mount', f'type=bind,source={source},target={target},readonly'))
    for key, value in receipt['environment'].items():
        options.extend(('--env', f'{key}={value}'))
    if receipt['labels'].get(CAPTURE_LABEL) != receipt['captureId']:
        raise ValueError('Guard returned inconsistent capture identity')
    for key, value in receipt['labels'].items():
        options.extend(('--label', f'{key}={value}'))
    return options


def bind(receipt, identity, *, run=subprocess.run):
    if not re.fullmatch('[a-f0-9]{64}', identity):
        raise ValueError('Docker returned an invalid workload ID')
    return command(['bind', '--id', receipt['captureId'], '--container-id', identity], run=run)


def create_bound(receipt, create, remove, *, run=subprocess.run):
    """Guard can withdraw the proxy at admission, before any application runs."""
    for attempt in range(2):
        identity = create(docker_options(receipt))
        if not re.fullmatch('[a-f0-9]{64}', identity):
            raise ValueError('Docker did not return a full container ID')
        try:
            admission = bind(receipt, identity, run=run)
        except BaseException:
            try:
                remove(identity)
            except (ValueError, OSError, subprocess.SubprocessError) as error:
                print(f'Could not remove unstarted workload {identity}: {error}', file=sys.stderr)
            raise
        if admission.get('recreate') is not True:
            return identity
        if (attempt or admission.get('captureId') != receipt['captureId']
                or receipt['failureMode'] != 'best-effort' or admission.get('networkName')):
            raise ValueError('Guard returned an inconsistent retry after withdrawing inspection')
        receipt = admission
        detail = receipt.get('inspectionError') or 'collector unavailable'
        print(f'This workload will start without HTTP inspection. Guard recorded the gap: {detail}', file=sys.stderr)
    raise ValueError('HTTP inspection admission did not complete')


def launch_plain(argv, workspace, phase, settings, *, run=subprocess.run, detached=False):
    """Create first, bind the exact ID, then start with the caller's terminal."""
    args = list(argv[2:])
    if detached:
        if args[0] not in ('--detach', '-d'):
            raise ValueError('expected a detached ordinary launch')
        args.pop(0)
    with prepared(settings, workspace, phase, run=run) as receipt:
        def create(options):
            result = run(['docker', 'create', '--pull=never', *options, *args],
                         cwd=workspace, check=False, capture_output=True, text=True)
            if result.returncode:
                raise ValueError(result.stderr.strip() or 'Docker could not create the inspected workload')
            return result.stdout.strip()
        identity = create_bound(receipt, create, lambda cid: run(['docker', 'rm', cid], check=False), run=run)
        if detached:
            started = run(['docker', 'start', identity], cwd=workspace, check=False, capture_output=True, text=True)
            if started.returncode:
                run(['docker', 'rm', identity], cwd=workspace, check=False)
                raise ValueError(started.stderr.strip() or 'Docker could not start the inspected workload')
            return subprocess.CompletedProcess(argv, 0, identity)
        return run(['docker', 'start', '--attach', '--interactive', identity], cwd=workspace, check=False)
