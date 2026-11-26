#!/usr/bin/env python3
"""Allocate review bridges only inside an explicitly reserved private pool."""
import argparse
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys


from nosh.network_common import (
    configuration_path,
    canonical_network,
    validate_configuration,
    configuration_digest,
    validate_path,
    unique_object,
    read_configuration,
    command,
    container_context,
    local_endpoint,
    inspect_networks,
    route_network,
    occupied_networks,
    host_endpoint,
    host_snapshot,
    NETWORK_ID
)
from nosh.network_preflight import checked_host_report

BRIDGE_NAME = re.compile(r'[A-Za-z0-9_.-]{1,15}')


def configure(path, pool, exclusions):
    config = validate_configuration({'schemaVersion': 1, 'pool': pool, 'excludedCidrs': exclusions})
    path = validate_path(path, create=True)
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, 'w', encoding='utf-8') as stream:
        json.dump(config, stream, indent=2)
        stream.write('\n')
        stream.flush()
        os.fsync(stream.fileno())
    return config


def select_subnet(config, key, occupied):
    if not isinstance(key, str) or not key or len(key) > 4096:
        raise ValueError('review network allocation requires a bounded nonempty service key')
    pool = canonical_network(config['pool'])
    excluded = [canonical_network(value) for value in config['excludedCidrs']]
    total = pool.num_addresses // 8
    offset = int.from_bytes(hashlib.sha256(key.encode()).digest(), 'big') % total
    for attempt in range(total):
        base = int(pool.network_address) + ((offset + attempt) % total) * 8
        candidate = ipaddress.IPv4Network((base, 29))
        if not any(candidate.overlaps(item) for item in occupied + excluded):
            return str(candidate), str(candidate.network_address + 1)
    raise ValueError('reserved review network pool has no free /29 subnet; no network was created')


def verify_network(config, network_id, subnet, gateway, networks, routes, addresses):
    if not NETWORK_ID.fullmatch(network_id):
        raise ValueError('verification requires an exact Docker network ID')
    candidate = canonical_network(subnet)
    if candidate.prefixlen != 29 or not candidate.subnet_of(canonical_network(config['pool'])):
        raise ValueError('review network subnet is outside the configured reserved pool')
    if gateway != str(candidate.network_address + 1):
        raise ValueError('review network gateway differs from the expected allocation')
    if any(candidate.overlaps(canonical_network(value)) for value in config['excludedCidrs']):
        raise ValueError('review network overlaps a configured excluded prefix')
    matching = [item for item in networks if item.get('Id') == network_id]
    if len(matching) != 1:
        raise ValueError('review network identity was not found exactly once')
    target = matching[0]
    entries = target.get('IPAM', {}).get('Config')
    if (target.get('Driver') != 'bridge' or target.get('EnableIPv6') is not False
            or not isinstance(entries, list) or len(entries) != 1
            or not isinstance(entries[0], dict) or entries[0].get('Subnet') != subnet
            or entries[0].get('Gateway') != gateway or entries[0].get('IPRange')
            or entries[0].get('AuxiliaryAddresses') or entries[0].get('AuxAddress')):
        raise ValueError('review network IPAM or bridge configuration differs from the allocation')
    options = target.get('Options')
    if not isinstance(options, dict):
        raise ValueError('review network bridge options are malformed')
    bridge = options.get('com.docker.network.bridge.name') or 'br-' + network_id[:12]
    if not isinstance(bridge, str) or not BRIDGE_NAME.fullmatch(bridge):
        raise ValueError('review network bridge interface name is invalid')
    if len([item for item in addresses if isinstance(item, dict) and item.get('ifname') == bridge]) != 1:
        raise ValueError('review network bridge interface is not present on this host')
    occupied = occupied_networks(networks, routes, addresses, network_id, bridge)
    if any(candidate.overlaps(item) for item in occupied):
        raise ValueError('review network overlaps another host route, interface or Docker network')
    return configuration_digest(config)


def status(config, path=None):
    result = {'schemaVersion': 1, 'status': 'configured' if config else 'missing',
              'pool': config['pool'] if config else None,
              'excludedCidrs': config['excludedCidrs'] if config else [],
              'configDigest': configuration_digest(config) if config else None}
    if path is not None:
        result['path'] = str(path)
    return result


def suggestion_blockers(report, exclusions):
    blockers = [(ipaddress.IPv4Network('10.240.0.0/16'), 'Guard runtime reservation')]
    def add(value, reason):
        network = ipaddress.ip_network(value, strict=False)
        if network.version == 4 and network.prefixlen:
            blockers.append((network, reason))
    for network in report['networks']:
        for item in network['IPAM']['Config']:
            if item.get('Subnet'):
                add(item['Subnet'], 'Docker network ' + network['Name'])
    for route in report['routes']:
        if route.get('dst', 'default') != 'default':
            add(route['dst'], 'host route')
    for interface in report['interfaces']:
        for address in interface['addr_info']:
            if address['family'] == 'inet':
                add(f"{address['local']}/{address['prefixlen']}", 'interface ' + interface['ifname'])
    for item in report['docker'].get('DefaultAddressPools') or []:
        add(item.get('Base', item.get('base')), 'daemon-reported default pool')
    daemon = report['daemon']
    for item in daemon.get('diskNetworkSettings', {}).get('default-address-pools', []):
        add(item['base'], 'configured Docker default pool')
    for item in daemon.get('runningNetworkFlags', {}).get('default-address-pool', []):
        add(dict(part.split('=', 1) for part in item.split(','))['base'], 'running Docker default pool')
    for key in ('bip', 'fixed-cidr'):
        for value in daemon.get('runningNetworkFlags', {}).get(key, []):
            add(value, 'running Docker ' + key)
        if key in daemon.get('diskNetworkSettings', {}):
            add(daemon['diskNetworkSettings'][key], 'configured Docker ' + key)
    for value in exclusions:
        blockers.append((canonical_network(value), 'operator exclusion'))
    return blockers


def pool_conflicts(pool, blockers):
    return [{'cidr': str(network), 'reason': reason} for network, reason in blockers if pool.overlaps(network)]


def suggest_pools(report, exclusions):
    blockers = suggestion_blockers(report, exclusions)
    families = [
        [f'10.{index}.0.0/26' for index in range(256)],
        [f'172.{index}.0.0/26' for index in range(16, 32)],
        [f'192.168.{index}.0/26' for index in range(256)],
    ]
    groups = []
    rejected = []
    for family in families:
        clear = []
        for value in family:
            conflicts = pool_conflicts(canonical_network(value), blockers)
            if conflicts:
                if len(rejected) < 6:
                    rejected.append({'pool': value, 'conflict': conflicts[0]})
            elif len(clear) < 3:
                clear.append(value)
        groups.append(clear)
    choices = [group[0] for group in groups if group]
    for group in groups:
        for value in group[1:]:
            if len(choices) < 3:
                choices.append(value)
    return {'schemaVersion': 1, 'status': 'checked', 'prefixLength': 26,
            'endpoint': report['docker']['endpoint'],
            'suggestions': [{'pool': value, 'reviewNetworks': 8} for value in choices],
            'rejectedExamples': rejected,
            'warnings': [item['detail'] for item in report['findings'] if item['severity'] == 'warning']}


def check_configuration_host(pool, exclusions, report):
    conflicts = pool_conflicts(canonical_network(pool), suggestion_blockers(report, exclusions))
    if conflicts:
        first = conflicts[0]
        raise ValueError(f"selected pool {pool} overlaps {first['cidr']} ({first['reason']}); configuration was not saved")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='action', required=True)
    state = commands.add_parser('status')
    state.add_argument('--digest', action='store_true')
    endpoint = commands.add_parser('endpoint')
    endpoint.add_argument('--docker-bin', required=True)
    setup = commands.add_parser('configure')
    setup.add_argument('--pool', required=True)
    setup.add_argument('--exclude', action='append', default=[])
    setup.add_argument('--check-host', action='store_true')
    suggest = commands.add_parser('suggest')
    suggest.add_argument('--exclude', action='append', default=[])
    choose = commands.add_parser('select')
    choose.add_argument('--docker-bin', required=True)
    choose.add_argument('--key', required=True)
    verify = commands.add_parser('verify')
    verify.add_argument('--docker-bin', required=True)
    verify.add_argument('--network-id', required=True)
    verify.add_argument('--subnet', required=True)
    verify.add_argument('--gateway', required=True)
    args = parser.parse_args(argv)
    try:
        if args.action == 'endpoint':
            print(host_endpoint(args.docker_bin))
            return 0
        path = configuration_path()
        if args.action == 'configure':
            validate_configuration({'schemaVersion': 1, 'pool': args.pool, 'excludedCidrs': args.exclude})
            if args.check_host:
                check_configuration_host(args.pool, args.exclude, checked_host_report())
            config = configure(path, args.pool, args.exclude)
            print(json.dumps(status(config, path)))
            return 0
        config = read_configuration(path)
        if args.action == 'suggest':
            exclusions = sorted(set(args.exclude + (config['excludedCidrs'] if config else [])))
            for value in exclusions:
                canonical_network(value)
            print(json.dumps(suggest_pools(checked_host_report(), exclusions)))
            return 0
        if args.action == 'status':
            if args.digest:
                if config:
                    print(configuration_digest(config))
            else:
                print(json.dumps(status(config)))
            return 0 if config else 3
        if config is None:
            raise ValueError('no reserved review network pool is configured; run nosh setup to configure one')
        networks, routes, addresses = host_snapshot(args.docker_bin)
        if args.action == 'select':
            subnet, gateway = select_subnet(config, args.key, occupied_networks(networks, routes, addresses))
            print('\t'.join((subnet, gateway, configuration_digest(config))))
        else:
            print(verify_network(config, args.network_id, args.subnet, args.gateway,
                                 networks, routes, addresses))
        return 0
    except (OSError, ValueError, TypeError, subprocess.SubprocessError) as error:
        print('nosh review network: ' + str(error), file=sys.stderr)
        return 1

