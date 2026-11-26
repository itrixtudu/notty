#!/usr/bin/env python3
"""Show verified Notty/Collab runtime and credential status without revealing secrets."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'lib'))


def load_runtime_pair(workspace, name):
    from nosh.runtime_pair import load_pair, validate_pair
    record = load_pair(workdir=workspace, name=name)
    validate_pair(record)
    return record


def service_status(record):
    result = subprocess.run(['docker', 'exec', record['serviceId'], 'node',
                             '/app/scripts/auth-state-cli.mjs', 'status', '--json'],
                            capture_output=True, text=True, timeout=30, check=False)
    if result.returncode not in (0, 1) or not result.stdout.strip():
        raise ValueError('the verified service could not report its status')
    document = json.loads(result.stdout)
    if document.get('pairId') != record['pairId'] or document.get('workspace') != record['workspace']:
        raise ValueError('service status does not match the selected runtime pair')
    return public_status(document)


def guard_status(workspace, name):
    from nosh.runtime_pair import guard_cli
    command = [*guard_cli(), 'pair', 'detail', '--workdir', str(workspace)]
    if name:
        command.extend(['--name', name])
    result = subprocess.run(command, capture_output=True, text=True, timeout=120, check=False)
    if result.returncode not in (0, 1) or not result.stdout.strip():
        raise ValueError('the trusted Guard daemon could not report pair status')
    document = json.loads(result.stdout)
    if document.get('workspace') != str(workspace) or (name and document.get('container') != name):
        raise ValueError('Guard status does not match the requested workspace and name')
    detail = public_status(document)
    detail.update(container=document.get('container'), serviceContainer=document.get('serviceContainer'),
                  workspace=document['workspace'])
    if not isinstance(detail['container'], str) or not isinstance(detail['serviceContainer'], str):
        raise ValueError('Guard status is missing its registered container identities')
    return detail


def public_status(document):
    """Whitelist status fields, even if a helper unexpectedly returns secrets."""
    services = []
    seen = set()
    for service in document.get('services', []):
        name = service.get('service')
        if name not in ('notty-mcp', 'collab') or name in seen:
            raise ValueError('service status is ambiguous')
        seen.add(name)
        if (service.get('status') not in ('running', 'stale')
                or not isinstance(service.get('pid'), int) or service['pid'] < 1):
            raise ValueError('invalid registered service status')
        services.append({key: service.get(key) for key in
                         ('service', 'pid', 'startTime', 'status', 'bindHost', 'port')})
    if not services:
        raise ValueError('the service registry is empty')
    auth = document.get('auth') or {}
    basic = auth.get('basic') or {}
    otp = auth.get('spawnOtp') or {}
    return {'schemaVersion': 1, 'services': services, 'auth': {
        'initialized': bool(auth.get('initialized')),
        'basic': {'enabled': bool(basic.get('enabled')), 'configured': bool(basic.get('configured')),
                  'username': basic.get('username')},
        'oauthEnabled': bool(auth.get('oauthEnabled')), 'guardMtls': bool(auth.get('guardMtls')),
        'spawnOtp': {key: otp.get(key) for key in ('enabled', 'totalCount', 'availableCount',
                     'usedCount', 'expiredCount', 'revokedCount', 'defaultTtlSeconds')},
    }}


def safe(value):
    # Escape ANSI, newlines, bidirectional controls, and other non-ASCII text.
    return json.dumps(str(value), ensure_ascii=True)[1:-1]


def endpoint(host, port):
    host = '127.0.0.1' if host == '0.0.0.0' else '::1' if host == '::' else host
    return f'http://[{host}]:{port}' if ':' in host else f'http://{host}:{port}'


def render(detail):
    print(f"Workload: {safe(detail['container'])}")
    print(f"Service container: {safe(detail['serviceContainer'])}")
    print(f"Workspace: {safe(detail['workspace'])}")
    for service in detail['services']:
        print(f"\n{safe(service['service'])}: {safe(service['status'])} (PID {service['pid']})")
        if service['bindHost'] and service['port']:
            print('  Service namespace endpoint: ' + safe(endpoint(service['bindHost'], service['port'])))
        print('  MCP: /mcp   SSE: /sse')
    auth = detail['auth']
    print('\nAuthentication: ' + ('initialized' if auth['initialized'] else 'initialization required'))
    print('Basic: ' + ('configured' if auth['basic']['configured'] else 'not configured')
          if auth['basic']['enabled'] else 'Basic: disabled')
    if auth['basic']['username']:
        print('Basic username: ' + safe(auth['basic']['username']))
    print('OAuth: ' + ('enabled' if auth['oauthEnabled'] else 'disabled'))
    print('Guard mTLS: ' + ('enabled' if auth['guardMtls'] else 'disabled'))
    print('Spawn OTPs available: ' + safe(auth['spawnOtp'].get('availableCount', 0)))
    print('Credential values are not retained for recovery. '
          + ('Use the authenticated Guard gateway to mint spawn OTPs.' if auth['guardMtls']
             else 'Use nosh auth basic rotate or nosh auth otp.'))


def main(argv=None):
    parser = argparse.ArgumentParser(prog='nosh detail', description=__doc__)
    parser.add_argument('--name', help='workload container name (default: project directory basename)')
    parser.add_argument('--workdir', default=os.getcwd(), help='project directory (default: cwd)')
    parser.add_argument('--json', action='store_true', help='print structured status without credentials')
    args = parser.parse_args(argv)
    workspace = Path(args.workdir).expanduser().resolve()
    from nosh.runtime_pair import PairNotFoundError
    try:
        record = load_runtime_pair(workspace, args.name)
    except PairNotFoundError:
        detail = guard_status(workspace, args.name)
    else:
        detail = service_status(record)
        detail.update(container=record['name'], serviceContainer=record['serviceName'], workspace=record['workspace'])
    if args.json:
        print(json.dumps(detail, indent=2))
    else:
        render(detail)
    return 0 if all(item['status'] == 'running' for item in detail['services']) else 1


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (OSError, ValueError, subprocess.TimeoutExpired) as error:
        print(f'nosh detail: {safe(error)}', file=sys.stderr)
        sys.exit(1)
