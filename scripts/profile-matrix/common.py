"""Manifest and result contract shared by host and disposable workers."""
import hashlib
import itertools
import json
from pathlib import Path


class Error(Exception):
    def __init__(self, message, status=1):
        super().__init__(message)
        self.status = status


def write_json(path, value):
    path = Path(path)
    temporary = path.with_suffix(path.suffix + '.tmp')
    temporary.write_text(json.dumps(value, indent=2) + '\n')
    temporary.replace(path)


def make_manifest(commit, seed, rounds, capabilities):
    # This suite has probes for these two features, not every catalog entry.
    # Keep the reviewed case set and replay ordering stable as the catalog grows.
    if len(capabilities) != len(set(capabilities)) or not {'zig', 'durdraw'} <= set(capabilities):
        raise Error('matrix requires unique catalog entries including zig and durdraw', 2)
    capabilities = ['zig', 'durdraw']
    cases = []
    combinations = [list(value) for length in range(3)
                    for value in itertools.combinations(capabilities, length)]
    for iteration in range(1, rounds + 1):
        # Hash ordering is independent of Python's PRNG implementation/version.
        ordered = sorted(combinations, key=lambda value: hashlib.sha256(
            json.dumps([seed, iteration, value], separators=(',', ':')).encode()).digest())
        for features in ordered:
            for build in ('ordinary', 'net-learn'):
                cases.append({'id': f'r{iteration}-{"-".join(features) or "base"}-{build}',
                              'capabilities': features, 'build': build, 'round': iteration})
    return {'version': 1, 'commit': commit, 'seed': seed, 'rounds': rounds,
            'toolModes': ['unapplied', 'read-only', 'implementation'],
            'networkModes': ['unprofiled', 'learn', 'audit', 'enforce'], 'cases': cases}


def validate_manifest(value):
    import re
    if (not isinstance(value, dict) or value.get('version') != 1
            or not re.fullmatch('(?:[a-f0-9]{40}|[a-f0-9]{64})', str(value.get('commit', '')))
            or type(value.get('seed')) is not int or not 0 <= value['seed'] < 2**64
            or type(value.get('rounds')) is not int or not 1 <= value['rounds'] <= 100):
        raise Error('invalid matrix manifest', 2)
    expected = make_manifest(value['commit'], value['seed'], value['rounds'], ['zig', 'durdraw'])
    if value != expected:
        raise Error('matrix manifest does not match its seed and declared cases', 2)
    return value


def outcome(statuses):
    if any(status in ('failed', 'running') for status in statuses):
        return 'failed', 1
    if not statuses or any(status != 'passed' for status in statuses):
        return 'blocked', 2
    return 'passed', 0


def validate_worker_report(value, manifest):
    expected = set()
    for case in manifest['cases']:
        expected.add(case['id'] + '-build')
        expected.add(case['id'] + '-gateway')
        expected.update(case['id'] + '-' + mode for mode in manifest['toolModes'])
    checks = value.get('checks', [])
    if (value.get('manifest') != manifest or value.get('status') != 'passed'
            or len(checks) != len(expected) or {item.get('name') for item in checks} != expected
            or any(item.get('status') != 'passed' for item in checks)):
        raise Error('worker did not provide a complete passing report for the exact case manifest')
    return value


