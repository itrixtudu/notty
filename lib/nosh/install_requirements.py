"""Read-only optional host capability review for installation."""
from pathlib import Path
import shlex
import shutil
import subprocess
import sys

from nosh import bash_completion, install_guidance as guidance, qemu_tools
from nosh.setup import docker, image_metadata, model
from nosh.image_build import coordinator, rootless, qemu
from nosh.image_build.execution import clean_environment, resource_doctor

TOOL_PACKAGES = {**guidance.TOOL_PACKAGES, **qemu.vm.TOOL_PACKAGES}


def declarations(workspace):
    paths, sources, warnings = set(), {}, []
    try:
        if model.document_path(workspace).exists():
            document = model.load_document(workspace, create=False)
            nodes = {node['id']: node for node in document.get('imageGraph', {}).get('nodes', [])}
            for workload in document['workloads'].values():
                image = workload['image']
                if image['source'] == 'dockerfile':
                    paths.add(image['dockerfile'])
                if image['source'] == 'managed':
                    from nosh.setup.image_graph import lineage
                    for node in lineage(nodes, image['nodeId']):
                        if node['kind'] == 'dockerfile':
                            paths.add(node['dockerfile'])
                archive = workload.get('containerImage', {})
                if archive.get('enabled'):
                    paths.add(str(Path(archive['context']) / archive['dockerfile']))
        else:
            paths.update(str(item.dockerfile.relative_to(workspace)) for item in docker.discover_project_dockerfiles(workspace))
            if (workspace / 'Dockerfile').exists():
                paths.add('Dockerfile')
        for relative in sorted(paths):
            try:
                snapshots = {}
                image_metadata.read(workspace, relative, snapshots)
                value = image_metadata.parse_record(next(iter(snapshots.values())))
                for name in value.get('hostRequirements', []):
                    sources.setdefault(name, []).append(relative)
            except (OSError, ValueError) as error:
                warnings.append(f'{relative}: {error}')
    except (OSError, ValueError, KeyError) as error:
        warnings.append(str(error))
    return sources, warnings


def _probe(operation):
    try:
        return operation()
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        return {'available': False, 'reasons': [str(error)]}


def _missing(commands, *, path=None):
    return [name for name in commands if not shutil.which(name, path=path)]


def _qemu_group(policy, resources, dry_run):
    builder = _probe(lambda: qemu.doctor(policy))
    host = builder.get('hostChecks') or {}
    checks = {item['name']: item['ok'] for item in host.get('checks', [])}
    missing = ([name for name in qemu.vm.REQUIRED_TOOLS if checks.get(name) is False]
               if checks else _missing(qemu.vm.REQUIRED_TOOLS))
    conditions = {
        'linux-x86_64': 'QEMU requires a Linux x86-64 host.',
        'unprivileged-owner': 'Run QEMU as your normal host user, without sudo.',
        'kvm-access': 'KVM needs access to /dev/kvm. Inspect with: ls -l /dev/kvm; id. '
                      'Select qemuAccel: tcg in Project Settings explicitly for slower software emulation.',
    }
    reasons = [message for name, message in conditions.items() if checks.get(name) is False]
    sharing_reasons = []
    try:
        binary = qemu_tools.virtiofs_binary()
    except ValueError:
        binary = None
        missing.append('virtiofsd')
        sharing_reasons.append('Workspace sharing needs the Rust virtiofsd package with UID/GID mapping support.')
    if binary and not dry_run:
        try:
            qemu_tools.verify_virtiofs(binary)
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            sharing_reasons.append(str(error))
    runtime_available = host.get('status') == 'ready' and bool(binary) and not sharing_reasons
    builder_available = builder['available'] and resources['available']
    runtime_status = ('host tools found; mapping-feature check deferred' if dry_run and runtime_available
                      else 'available' if runtime_available else 'unavailable')
    notes = [
        'VM runtime prerequisites: ' + runtime_status,
        'Image-build prerequisites: ' + ('available' if builder_available else 'unavailable'),
        'Workspace sharing uses virtiofsd; image builds use a prepared guest and do not require virtiofsd.',
        'Image builds also require Shared image-build isolation.',
    ]
    if dry_run and binary:
        notes.append('virtiofsd mapping-feature verification is deferred until a live check.')
    return {
        'title': 'QEMU',
        'purpose': 'Run workloads and image builds behind a guest-kernel boundary.',
        'available': runtime_available and builder_available,
        'status': ('static checks passed; live checks deferred' if dry_run and runtime_available and builder_available else
                   'available' if runtime_available and builder_available else
                   'partially available (static checks)' if dry_run and (runtime_available or builder_available) else
                   'partially available' if runtime_available or builder_available else 'unavailable'),
        'runtimeAvailable': runtime_available, 'builderAvailable': builder_available,
        'missingTools': missing, 'optionalMissing': [], 'notes': notes,
        'reasons': reasons + sharing_reasons,
        'preparation': builder.get('configuration', builder['reasons']),
        'prepared': bool(builder.get('preparedImage')),
    }


def check(workspace, *, dry_run=False):
    sources, warnings = declarations(workspace)
    try:
        policy, _ = coordinator.host_policy(workspace)
    except (OSError, ValueError) as error:
        from nosh.image_build.contract import DEFAULT_POLICY
        policy = DEFAULT_POLICY
        warnings.append(f'Host policy could not be assessed: {error}')
    core_missing = _missing(('docker', 'sudo', 'systemctl'))
    results = {'core': {
        'title': 'Core Nosh installation', 'purpose': 'Install Nosh components, Guard, and launchers.',
        'available': not core_missing, 'missingTools': core_missing, 'reasons': [],
        'status': 'host commands missing' if core_missing else 'host commands available',
        'notes': ['Required: missing core prerequisites stop installation before changes.',
                  'Docker Engine/Buildx access and Guard installation are validated by the core installer.'],
    }}
    resources = _probe(lambda: resource_doctor(probe=not dry_run))
    results['resources'] = {
        **resources, 'title': 'Shared image-build isolation',
        'purpose': 'Contain CPU, memory, and process use and provide audit logging for both image builders.',
        'missingTools': _missing(('systemd-run', 'systemctl'), path=clean_environment()['PATH']),
        'notes': ['Requires cgroup v2 and a user systemd manager. The Guard installation can supply the trusted Node runtime.'],
    }
    rootless_result = _probe(lambda: rootless.doctor(policy, probe=not dry_run))
    tools = rootless_result.get('tools', {})
    optional = ['slirp4netns'] if tools and not tools.get('slirp4netns') else []
    network_status = 'unverified' if not tools else 'missing slirp4netns' if optional else 'available'
    missing = rootless_result.get('missingTools', [])
    results['rootless-buildkit'] = {
        **rootless_result, 'title': 'Rootless image builds',
        'purpose': 'Build project image archives with a shared host kernel and no Docker socket.',
        'available': rootless_result['available'] and resources['available'],
        'missingTools': missing, 'optionalMissing': optional,
        'reasons': rootless_result.get('configuration', rootless_result['reasons']),
        'notes': ['Also requires Shared image-build isolation.',
                  'Optional network support: ' + network_status +
                  '. Using unrestricted networking still requires host policy permission.'],
    }
    results['qemu'] = _qemu_group(policy, resources, dry_run)
    import_missing = _missing(('docker',))
    oci_missing = _missing(('skopeo',))
    results['image-import'] = {
        'title': 'Image import', 'purpose': 'Load exported archives into the local Docker daemon.',
        'available': not import_missing, 'missingTools': import_missing,
        'optionalMissing': oci_missing, 'reasons': [],
        'notes': ['Docker archive import: ' + ('Docker CLI missing' if import_missing else 'Docker CLI available'),
                  'OCI archive import additionally requires Skopeo: ' + ('missing' if oci_missing else 'available'),
                  'The local Docker endpoint is validated during import. Missing import tools do not block building archives.'],
    }
    shell_ready = bash_completion.framework_available()
    results['bash-completion'] = {
        'title': 'Bash shell integration',
        'purpose': 'Load optional system-wide Nosh command completion in interactive Bash shells.',
        'available': shell_ready,
        'missingTools': [] if shell_ready else ['bash-completion'], 'reasons': [],
        'notes': ['Optional: nosh install offers /etc/bash_completion.d/nosh with its source Git hash.',
                  'Requires the bash-completion loader to be enabled in your Bash startup configuration.'],
    }
    return sources, warnings, results


def _print_lines(lines):
    for text in lines:
        for line in text.splitlines():
            print('  ' + line)


def _needs_attention(result):
    return not result['available'] or bool(result.get('optionalMissing'))


def instructions(name, result, packages, workspace):
    missing = result.get('missingTools', []) + result.get('optionalMissing', [])
    print('  Suggested packages for full functionality:')
    _print_lines(packages.for_tools(missing))
    if not missing:
        print('  No additional APT packages suggested; address the reported host configuration or preparation.')
    if name == 'rootless-buildkit':
        if {'buildkitd', 'buildctl'}.intersection(missing):
            helpers = _missing(guidance.BUILDKIT_HELPERS, path=rootless.SAFE_PATH)
            if helpers:
                print('  Tools needed to run the manual binary-install recipe: ' + ', '.join(helpers))
                _print_lines(packages.for_tools(helpers))
            _print_lines(guidance.buildkit_instructions())
        if any('/etc/fuse.conf' in reason for reason in result.get('reasons', [])):
            print('  Host setting: sudoedit /etc/fuse.conf; uncomment user_allow_other.')
            print('  This permits allow_other FUSE mounts so Nosh can use mapped build users; it does not change existing mounts.')
    elif name == 'qemu' and not result.get('prepared'):
        print('  Guest preparation is separate from host packages. It downloads guest inputs and needs disk space.')
        print('  After host prerequisites are met, run manually: ' + shlex.join(
            ['nosh', 'image', 'prepare', 'qemu', '--workdir', str(workspace)]))
    if name in ('core', 'image-import', 'bash-completion'):
        print('  Recheck: ' + shlex.join(['nosh', 'install', '--dry-run', '--workdir', str(workspace)]))
    else:
        print('  Recheck as your normal user: ' + shlex.join(['nosh', 'image', 'doctor', '--workdir', str(workspace)]))


def review(workspace, *, dry_run=False, interactive=None):
    interactive = (sys.stdin.isatty() and sys.stdout.isatty()) if interactive is None else interactive
    sources, warnings, results = check(workspace, dry_run=dry_run)
    packages = None
    print('Host requirements by functionality (this review does not install dependencies or change host settings):')
    for warning in warnings:
        print('Warning: project requirements could not be fully assessed: ' + warning)
    if dry_run:
        print('Dry run: namespace, user-systemd, and virtiofsd feature probes are unverified.')
    for name, result in results.items():
        title = result.get('title', name)
        status = result.get('status', 'prerequisites available' if result['available'] else 'unavailable')
        print(f'\n{title}: {status}')
        _print_lines([result['purpose']] if result.get('purpose') else [])
        if sources.get(name):
            print('  Required by: ' + ', '.join(sources[name]))
        _print_lines(result.get('notes', []))
        if result.get('missingTools'):
            print('  Missing tools: ' + ', '.join(result['missingTools']))
        _print_lines(result.get('reasons', []))
        if result.get('preparation'):
            print('  Image-build configuration / guest preparation:')
            _print_lines(result['preparation'])
        if not _needs_attention(result):
            continue
        show = dry_run or not interactive or name == 'core'
        if not show:
            try:
                show = input(f'Show suggested packages and manual setup steps for {title}? [y/N] ').strip().lower() in ('y', 'yes')
            except EOFError:
                show = False
        if show:
            if packages is None:
                packages = guidance.PackageAdvice(TOOL_PACKAGES)
            instructions(name, result, packages, workspace)
    if interactive and not dry_run and any(_needs_attention(item) for item in results.values()):
        try:
            retry = input('After providing requirements: [r]echeck or [Enter] continue with current capabilities (core requirements remain mandatory): ').strip().lower()
        except EOFError:
            retry = ''
        while retry == 'r':
            results = review(workspace, interactive=False)
            if not any(_needs_attention(item) for item in results.values()):
                break
            try:
                retry = input('[r]echeck or [Enter] continue: ').strip().lower()
            except EOFError:
                break
    sys.stdout.flush()
    return results
