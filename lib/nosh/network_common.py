"""Review network configuration readers and read-only host discovery."""
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import subprocess

PRIVATE_RANGES = tuple(ipaddress.IPv4Network(value) for value in
                       ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16'))
NETWORK_ID = re.compile(r'[a-f0-9]{64}')
MAX_OUTPUT = 16 * 1024 * 1024


def configuration_path():
    return Path(os.environ.get('NOSH_REVIEW_NETWORK_CONFIG', str(
        Path(os.environ.get('XDG_CONFIG_HOME', str(Path.home() / '.config')))
        / 'nosh/review-network.json')))


def canonical_network(value):
    if not isinstance(value, str):
        raise ValueError('network prefixes must be canonical IPv4 CIDRs')
    network = ipaddress.IPv4Network(value, strict=True)
    if str(network) != value:
        raise ValueError('network prefixes must be canonical IPv4 CIDRs')
    return network


def validate_configuration(value):
    if not isinstance(value, dict) or set(value) != {'schemaVersion', 'pool', 'excludedCidrs'}:
        raise ValueError('review network configuration must contain schemaVersion, pool and excludedCidrs')
    if type(value['schemaVersion']) is not int or value['schemaVersion'] != 1:
        raise ValueError('unsupported review network configuration schema')
    pool = canonical_network(value['pool'])
    if not 16 <= pool.prefixlen <= 29 or not any(pool.subnet_of(item) for item in PRIVATE_RANGES):
        raise ValueError('reserved pool must be an RFC1918 IPv4 CIDR with prefix /16 through /29')
    excluded = value['excludedCidrs']
    if not isinstance(excluded, list) or len(excluded) > 1024:
        raise ValueError('excludedCidrs must be a list of at most 1024 IPv4 CIDRs')
    for item in excluded:
        canonical_network(item)
    if len(set(excluded)) != len(excluded):
        raise ValueError('excludedCidrs contains duplicate prefixes')
    return {'schemaVersion': 1, 'pool': str(pool), 'excludedCidrs': sorted(excluded)}


def configuration_digest(config):
    encoded = json.dumps(config, sort_keys=True, separators=(',', ':')).encode()
    return 'sha256:' + hashlib.sha256(encoded).hexdigest()


def validate_path(path, create=False):
    path = Path(path)
    if not path.is_absolute() or path.resolve() != path or path.is_symlink():
        raise ValueError('review network configuration must use an absolute path without symlinks')
    if create:
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if path.parent.exists():
        parent = path.parent.stat()
        if not stat.S_ISDIR(parent.st_mode) or parent.st_uid != os.getuid() or parent.st_mode & 0o022:
            raise ValueError('review network configuration directory must be caller-owned and not writable by others')
    return path


def unique_object(items):
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError('duplicate configuration field: ' + key)
        result[key] = value
    return result


def read_configuration(path):
    path = validate_path(path)
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    with os.fdopen(descriptor, encoding='utf-8') as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1
                or info.st_size > 65536):
            raise ValueError('review network configuration must be a private caller-owned 0600 regular file')
        contents = stream.read(65537)
        after = os.fstat(stream.fileno())
        identity = lambda item: (item.st_dev, item.st_ino, item.st_size, item.st_mode,
                                 item.st_uid, item.st_nlink, item.st_mtime_ns, item.st_ctime_ns)
        if len(contents) > 65536 or identity(after) != identity(info):
            raise ValueError('review network configuration changed while reading')
    return validate_configuration(json.loads(contents, object_pairs_hook=unique_object))


def command(arguments):
    environment = os.environ.copy()
    # Context discovery supplies an explicit name when this variable is set.
    # Network inspection uses --host to pin the endpoint selected by discovery.
    environment.pop('DOCKER_CONTEXT', None)
    result = subprocess.run(arguments, text=True, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, timeout=30, check=False, env=environment)
    if result.returncode != 0:
        raise ValueError(f'{Path(arguments[0]).name} inspection failed (exit {result.returncode})')
    if len(result.stdout) > MAX_OUTPUT:
        raise ValueError('network inspection output exceeds the size limit')
    return result.stdout


def container_context():
    if Path('/.dockerenv').exists() or Path('/run/.containerenv').exists() or os.environ.get('container'):
        return True
    try:
        return bool(re.search(r'docker|kubepods|containerd|(?:^|/)lxc(?:/|\.)',
                              Path('/proc/1/cgroup').read_text()))
    except OSError:
        # A missing host process view cannot establish the host route context.
        return True


def local_endpoint(docker, run=command, environment=None):
    environment = os.environ if environment is None else environment
    context = environment.get('DOCKER_CONTEXT')
    if context:
        endpoint = json.loads(run([docker, 'context', 'inspect', context,
                                   '--format', '{{json .Endpoints.docker.Host}}']))
    elif environment.get('DOCKER_HOST'):
        endpoint = environment['DOCKER_HOST']
    else:
        endpoint = json.loads(run([docker, 'context', 'inspect',
                                   '--format', '{{json .Endpoints.docker.Host}}']))
    if (not isinstance(endpoint, str) or not re.fullmatch(r'unix:///[^\x00-\x20\x7f?#]+', endpoint)):
        raise ValueError('review network allocation requires a local Unix Docker endpoint')
    return endpoint


def inspect_networks(docker, endpoint, run=command):
    prefix = [docker, '--host', endpoint]
    ids = run([*prefix, 'network', 'ls', '--no-trunc', '--quiet']).split()
    if len(ids) > 8192 or len(set(ids)) != len(ids) or any(not NETWORK_ID.fullmatch(item) for item in ids):
        raise ValueError('Docker returned invalid network identities')
    if not ids:
        return []
    networks = json.loads(run([*prefix, 'network', 'inspect', *ids]))
    if (not isinstance(networks, list) or len(networks) != len(ids)
            or any(not isinstance(item, dict) for item in networks)
            or {item.get('Id') for item in networks} != set(ids)):
        raise ValueError('Docker network inspection did not match the requested identities')
    return networks


def route_network(value):
    if not isinstance(value, str):
        raise ValueError('host route inspection returned a missing or invalid destination')
    if value == 'default':
        return None
    network = ipaddress.IPv4Network(value, strict=False)
    return None if network.prefixlen == 0 else network


def occupied_networks(networks, routes, addresses, exclude_id=None, exclude_bridge=None):
    result = []
    for network in networks:
        if exclude_id is not None and network.get('Id') == exclude_id:
            continue
        ipam = network.get('IPAM')
        # Docker's built-in host/none networks allocate no subnet and may
        # serialize Config as null. Do not extend this exception to bridges
        # or plugins, whose allocation must be available for overlap checks.
        builtin_without_subnet = (network.get('Name'), network.get('Driver')) in {
            ('host', 'host'), ('none', 'null'),
        }
        if isinstance(ipam, dict) and ipam.get('Config') is None and builtin_without_subnet:
            continue
        if not isinstance(ipam, dict) or not isinstance(ipam.get('Config'), list):
            raise ValueError(f"Docker returned malformed IPAM configuration for network {network.get('Name', network.get('Id'))!r}")
        for entry in ipam['Config']:
            if not isinstance(entry, dict) or not isinstance(entry.get('Subnet'), str):
                raise ValueError('Docker returned a missing IPAM subnet')
            parsed = ipaddress.ip_network(entry['Subnet'], strict=False)
            if parsed.version == 4:
                result.append(parsed)
    if not isinstance(routes, list) or not isinstance(addresses, list):
        raise ValueError('host route or interface inspection returned invalid data')
    for route in routes:
        if not isinstance(route, dict):
            raise ValueError('host route inspection returned an invalid record')
        if exclude_bridge and route.get('dev') == exclude_bridge:
            continue
        parsed = route_network(route.get('dst'))
        if parsed is not None:
            result.append(parsed)
    for interface in addresses:
        if (not isinstance(interface, dict) or not isinstance(interface.get('ifname'), str)
                or not isinstance(interface.get('addr_info'), list)):
            raise ValueError('host interface inspection returned an invalid record')
        if exclude_bridge and interface['ifname'] == exclude_bridge:
            continue
        for address in interface['addr_info']:
            if not isinstance(address, dict):
                raise ValueError('host interface inspection returned an invalid address')
            if address.get('family') != 'inet':
                raise ValueError('IPv4 interface inspection returned an unexpected address family')
            prefix = address.get('prefixlen')
            if type(prefix) is not int or not 0 <= prefix <= 32:
                raise ValueError('host interface inspection returned an invalid prefix')
            result.append(ipaddress.IPv4Network(f"{address.get('local')}/{prefix}", strict=False))
    return result


def host_endpoint(docker, run=command, is_container=container_context, environment=None):
    if is_container():
        raise ValueError('run review network allocation on the Docker host, outside containers')
    return local_endpoint(docker, run, environment)


def host_snapshot(docker, run=command, is_container=container_context, environment=None):
    environment = os.environ if environment is None else environment
    endpoint = host_endpoint(docker, run, is_container, environment)
    ip = environment.get('NOSH_REVIEW_IP_BIN', 'ip')
    return (inspect_networks(docker, endpoint, run),
            json.loads(run([ip, '-j', '-4', 'route', 'show', 'table', 'all'])),
            json.loads(run([ip, '-j', '-4', 'address', 'show'])))
