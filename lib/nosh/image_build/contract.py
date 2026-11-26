"""Strict project proposals and resolved image-build policy. No side effects."""
import copy
import platform
import re
from pathlib import PurePosixPath
from nosh.diagnostics import LaunchDiagnostic

GIB = 1024 ** 3
DEFAULT_LIMITS = dict(cpus=4, memoryBytes=4 * GIB, pids=1024,
                      scratchBytes=64 * GIB, contextBytes=2 * GIB,
                      artifactBytes=8 * GIB, logBytes=64 * 1024 ** 2)
DEFAULT_CONFIG = dict(enabled=False, backend='auto', context='.', dockerfile='Dockerfile',
                      target='', format='oci', tag='', platform='', maxSeconds=1800,
                      network='none', limits=DEFAULT_LIMITS)
DEFAULT_POLICY = dict(allowedBackends=['rootless-buildkit', 'qemu'], minIsolation='shared-kernel',
                      allowUnrestrictedNetwork=False, maxSeconds=1800, limits=DEFAULT_LIMITS,
                      qemuPreparedImage='', qemuAccel='kvm', qemuRuntimeDir='')


class BuildError(LaunchDiagnostic):
    pass


def default_config():
    return copy.deepcopy(DEFAULT_CONFIG)


def relative_path(value, label, directory=False):
    if (not isinstance(value, str) or not value or len(value) > 4096
            or '\\' in value or any(ord(c) < 32 or ord(c) == 127 for c in value)):
        raise BuildError(f'{label} must be a context-relative path')
    path = PurePosixPath(value)
    if path.is_absolute() or '..' in path.parts or (not directory and str(path) == '.'):
        raise BuildError(f'{label} must stay inside the approved context')
    return str(path)


def validate_limits(value):
    if not isinstance(value, dict) or set(value) - set(DEFAULT_LIMITS):
        raise BuildError('unknown image-build resource limits')
    result = {**DEFAULT_LIMITS, **value}
    bounds = dict(cpus=(1, 256), memoryBytes=(256 * 1024 ** 2, 1024 * GIB),
                  pids=(16, 65536), scratchBytes=(GIB, 16 * 1024 * GIB),
                  contextBytes=(1, 1024 * GIB), artifactBytes=(1, 1024 * GIB),
                  logBytes=(1024, GIB))
    for key, number in result.items():
        if type(number) is not int or not bounds[key][0] <= number <= bounds[key][1]:
            raise BuildError(f'invalid image-build limit: {key}')
    return result


def validate_config(value):
    if value is None:
        return None
    if not isinstance(value, dict) or set(value) - set(DEFAULT_CONFIG):
        raise BuildError('unknown containerImage fields')
    result = {**default_config(), **copy.deepcopy(value)}
    if type(result['enabled']) is not bool:
        raise BuildError('containerImage.enabled must be boolean')
    for key, choices in [('backend', ('auto', 'rootless-buildkit', 'qemu')),
                         ('format', ('oci', 'docker')), ('network', ('none', 'unrestricted'))]:
        if result[key] not in choices:
            raise BuildError(f'unsupported container image {key}; choose {", ".join(choices)}')
    result['context'] = relative_path(result['context'], 'context', True)
    result['dockerfile'] = relative_path(result['dockerfile'], 'Dockerfile')
    for key, pattern in [('target', r'[A-Za-z0-9][A-Za-z0-9_.-]{0,127}'),
                         ('tag', r'[A-Za-z0-9][A-Za-z0-9._:/-]{0,254}'),
                         ('platform', r'linux/(amd64|arm64)')]:
        if not isinstance(result[key], str) or (result[key] and not re.fullmatch(pattern, result[key])):
            raise BuildError(f'invalid image-build {key}')
    if type(result['maxSeconds']) is not int or not 1 <= result['maxSeconds'] <= 86400:
        raise BuildError('image-build maxSeconds must be between 1 and 86400')
    result['limits'] = validate_limits(result['limits'])
    return result


def native_platform():
    arch = {'x86_64': 'amd64', 'aarch64': 'arm64'}.get(platform.machine())
    return f'linux/{arch}' if arch and platform.system() == 'Linux' else None


def resolve_request(config, policy, capabilities):
    result = validate_config(config)
    if not result or not result['enabled']:
        raise BuildError('Enable Container image output in nosh setup BUILD first')
    if result['maxSeconds'] > policy['maxSeconds']:
        raise BuildError('requested timeout exceeds the private host policy ceiling',
                         found=[f'Requested: {result["maxSeconds"]} seconds',
                                f'Host ceiling: {policy["maxSeconds"]} seconds'],
                         why='The project cannot grant itself a larger host resource budget.',
                         next_steps=['Lower the BUILD container-image timeout in nosh setup to the host ceiling.'],
                         expected='The request will pass the timeout check; remaining prerequisites are checked next.')
    for key, value in result['limits'].items():
        if value > policy['limits'][key]:
            raise BuildError(f'requested {key} exceeds the private host policy ceiling',
                             found=[f'Requested {key}: {value}', f'Host ceiling: {policy["limits"][key]}'],
                             why='The project cannot grant itself resources beyond the host policy.',
                             next_steps=[f'Lower BUILD container-image {key} in nosh setup to the host ceiling.'],
                             expected='The request will pass this resource check; remaining prerequisites are checked next.')
    if result['network'] == 'unrestricted' and not policy['allowUnrestrictedNetwork']:
        raise BuildError('unrestricted build networking requires authorization in nosh setup → Project → Settings host policy')
    result['platform'] = result['platform'] or native_platform()
    if not result['platform'] or result['platform'] != native_platform():
        raise BuildError('only the native Linux platform is supported; emulation is not enabled')
    candidates = ['rootless-buildkit', 'qemu'] if result['backend'] == 'auto' else [result['backend']]
    failures = []
    for name in candidates:
        capability = capabilities.get(name, {})
        if name not in policy['allowedBackends']:
            failures.append(f'{name}: prohibited by host policy')
        elif policy['minIsolation'] == 'qemu' and name != 'qemu':
            failures.append(f'{name}: profile requires a guest kernel boundary')
        elif not capability.get('available'):
            failures.append(f'{name}: ' + '; '.join(capability.get('reasons', ['unavailable'])))
        elif result['network'] not in capability.get('networks', ['none', 'unrestricted']):
            failures.append(f'{name}: selected network mode is unavailable')
        elif result['platform'] not in capability.get('platforms', [native_platform()]):
            failures.append(f'{name}: selected platform is unavailable')
        else:
            result['requestedBackend'] = result['backend']
            result['backend'] = name
            return result
    raise BuildError('No compliant image build backend', found=failures,
                     why=f'The selected backend must satisfy the host isolation policy ({policy["minIsolation"]}), '
                         f'platform ({result["platform"]}), and network mode ({result["network"]}).',
                     next_steps=['Run nosh image doctor in this workspace to inspect prerequisites.',
                                 'Provide the listed missing dependencies or adjust BUILD settings within the host policy, then retry nosh image build.'],
                     expected='Doctor will show which backends are available; a build starts only when one satisfies the selected requirements.')
