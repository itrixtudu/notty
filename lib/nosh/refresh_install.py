"""Prepare replacement software before a refresh removes the working install.

Discovery is read-only. Preparation may build the standalone bundle only when
allowPreparation is explicit. The web setup image must already be local;
refresh never pulls or builds it. Lifecycle commands never purge operator configuration or evidence.
"""
import hashlib
import json
import os
import platform
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tarfile

from nosh.diagnostics import LaunchDiagnostic


def _fail(summary, found=()):
    return LaunchDiagnostic(summary, found=found,
        why='Refresh requires a verified replacement before removing the working installation.',
        next_steps=['Provide the reported prerequisite or replacement artifact, then retry refresh.'],
        expected='Preparation completes before any uninstall command runs.')


def _run(argv, *, run, **options):
    result = run(list(map(str, argv)), check=False, **options)
    if result.returncode:
        raise _fail('Replacement preparation or installation failed',
                    [f'Command: {Path(str(argv[0])).name}; exit status: {result.returncode}',
                     (getattr(result, 'stderr', None) or '').strip()])
    return result


def _tool(name):
    if not shutil.which(name):
        raise _fail('Required refresh tool is missing', [name])


def _file(path):
    path = Path(path)
    if not path.is_absolute() or path.resolve() != path:
        raise _fail('Replacement file path must be absolute without symlinks', [str(path)])
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_mode & 0o022
            or info.st_uid not in (0, os.getuid())):
        raise _fail('Unsafe replacement file', [str(path)])
    return path


def _hash(path):
    digest = hashlib.sha256()
    with Path(path).open('rb') as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b''):
            digest.update(chunk)
    return digest.hexdigest()


def _private(path):
    path = Path(path)
    if not path.is_absolute() or path.resolve() != path:
        raise _fail('Refresh staging must not traverse symlinks', [str(path)])
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = path.stat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
        raise _fail('Refresh staging must be private and caller-owned', [str(path)])
    return path


def discover(source_root, *, run=subprocess.run):
    """Return installation defaults without modifying installation or state."""
    source = Path(source_root).resolve(strict=True)
    result = run(['bash', str(source / 'scripts/install-nosh-launchers.sh'), '--check-json'],
                 capture_output=True, text=True, check=False, timeout=30)
    if result.returncode not in (0, 1):
        raise _fail('Cannot inspect the current installation', [(result.stderr or '').strip()])
    try:
        report = json.loads(result.stdout)
    except (TypeError, ValueError) as error:
        raise _fail('Installation inspection returned invalid JSON') from error
    for key in ('binDir', 'guardPrefix'):
        if not isinstance(report.get(key), str) or not Path(report[key]).is_absolute():
            raise _fail('Installation inspection returned an invalid destination', [key])
    packaged = False
    if shutil.which('dpkg-query'):
        package = run(['dpkg-query', '-W', '-f=${Status}', 'notty-nosh'],
                      capture_output=True, text=True, check=False, timeout=10)
        if package.returncode not in (0, 1):
            raise _fail('Cannot establish package ownership')
        if package.returncode == 0:
            fields = package.stdout.split()
            if len(fields) != 3:
                raise _fail('Invalid notty-nosh package status')
            packaged = fields[-1] not in ('not-installed', 'config-files')
    config = Path(os.environ.get('XDG_CONFIG_HOME', Path.home() / '.config')) / 'nosh/policy-review-images.conf'
    return {**report, 'sourceRoot': str(source), 'packaged': packaged,
            'setupImage': os.environ.get('NOSH_SETUP_UI_IMAGE', 'nosh-setup:latest'), 'imageConfig': str(config),
            'receiptPresent': Path('/etc/nosh-guard-install-layout.conf').exists()}


def _setup_image(reference, *, run):
    """Require the existing local image; never download a replacement."""
    _tool('docker')
    result = run(['docker', 'image', 'inspect', reference], capture_output=True,
                 text=True, check=False, timeout=30)
    if result.returncode:
        raise _fail('Local web setup image is unavailable',
                    [f'Provide {reference!r}, built from docker/Dockerfile.nosh-setup, before refresh.'])
    try:
        items = json.loads(result.stdout)
        item = items[0] if isinstance(items, list) and len(items) == 1 else {}
        identity = item.get('Id', '')
        abi = item.get('Config', {}).get('Labels', {}).get('io.notty.setup.ui-abi')
    except (ValueError, TypeError, AttributeError) as error:
        raise _fail('Local web setup image inspection returned invalid data') from error
    if not re.fullmatch(r'sha256:[a-f0-9]{64}', identity) or abi != '1':
        raise _fail('Local web setup image identity or ABI is incompatible')
    if reference.startswith('sha256:') and identity != reference:
        raise _fail('Prepared web setup image identity changed')
    return identity


def _bundle(archive, destination):
    """Verify the outer checksum and exact manifest tree before using installer."""
    archive = _file(archive)
    checksum = _file(Path(str(archive) + '.sha256'))
    record = checksum.read_text().split()
    if len(record) != 2 or record[1] != archive.name or record[0] != _hash(archive):
        raise _fail('Standalone bundle checksum does not match its archive')
    with tarfile.open(archive, 'r:gz') as bundle:
        entries = bundle.getmembers()
        if not entries or len(entries) > 100000:
            raise _fail('Unexpected standalone bundle inventory')
        seen = set()
        for entry in entries:
            relative = Path(entry.name)
            if (relative.is_absolute() or '..' in relative.parts or relative in seen
                    or not (entry.isdir() or entry.isfile()) or entry.mode & 0o022):
                raise _fail('Unsafe standalone bundle member', [entry.name])
            seen.add(relative)
            target = destination / relative
            if entry.isdir():
                target.mkdir(parents=True, exist_ok=True, mode=0o700)
            else:
                target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                with bundle.extractfile(entry) as source, target.open('xb') as output:
                    shutil.copyfileobj(source, output)
                target.chmod(entry.mode & 0o755)
    installers = list(destination.glob('*/install.sh'))
    if len(installers) != 1:
        raise _fail('Standalone bundle must contain exactly one installer')
    installer = installers[0]
    root = installer.parent
    manifest = _file(root / 'manifest.sha256')
    expected = {}
    for line in manifest.read_text().splitlines():
        match = re.fullmatch(r'([a-f0-9]{64})  (\./.+)', line)
        if not match or '..' in Path(match[2]).parts or match[2] in expected:
            raise _fail('Invalid standalone bundle manifest')
        expected[match[2]] = match[1]
    actual = {'./' + path.relative_to(root).as_posix(): _hash(_file(path))
              for path in root.rglob('*') if path.is_file() and path != manifest}
    if actual != expected or not os.access(installer, os.X_OK) or not (root / 'bundle.env').is_file():
        raise _fail('Standalone bundle files do not match its complete manifest')
    required_support = ('payload/lib/guardd/workspace-maintenance.js',
                        'payload/lib/guardd/cli/guard.mjs', 'payload/lib/nosh/maintenance.py',
                        'payload/runtime/node', 'payload/scripts/nosh-reinstall-burp-stop.mjs')
    missing = [name for name in required_support if './' + name not in actual]
    if missing:
        raise _fail('Standalone replacement lacks workspace maintenance support', missing)
    cli = (root / 'payload/lib/guardd/cli/guard.mjs').read_text()
    if any(not re.search(r"['\"]" + option + r"['\"]", cli) for option in ('reserve', 'all-workspaces')):
        raise _fail('Standalone replacement lacks the required workspace reservation interface',
                    ['The bundled Guard CLI must support workspace reserve --all-workspaces.'])
    return installer


def _tree_digest(directory):
    entries = []
    for path in sorted(Path(directory).rglob('*')):
        info = path.lstat()
        value = os.readlink(path) if path.is_symlink() else _hash(path) if path.is_file() else 'directory'
        entries.append([str(path.relative_to(directory)), stat.S_IMODE(info.st_mode), value])
    return hashlib.sha256(json.dumps(entries).encode()).hexdigest()


def _package_host(*, run):
    release = platform.freedesktop_os_release()
    architecture = _run(['dpkg', '--print-architecture'], run=run, capture_output=True, text=True).stdout.strip()
    return {'Architecture': architecture,
            'X-Nosh-Target-Os': release.get('ID', '') + ':' + release.get('VERSION_ID', ''),
            'X-Nosh-Target-Kernel': platform.release(),
            'btf': os.access('/sys/kernel/btf/vmlinux', os.R_OK)}


def _package_preflight(artifact, *, run):
    host = _package_host(run=run)
    for field, required in [('Package', 'notty-nosh'), *[(key, host[key]) for key in
                           ('Architecture', 'X-Nosh-Target-Os', 'X-Nosh-Target-Kernel')]]:
        value = _run(['dpkg-deb', '-f', artifact, field], run=run, capture_output=True, text=True).stdout.strip()
        if value != required:
            raise _fail('Replacement package does not match this host',
                        [f'{field}: package={value or "missing"!r}; required={required!r}',
                         'Provide a package built for this host by the current Nosh package builder.'])
    if not host['btf']:
        raise _fail('Required kernel BTF is unavailable', ['/sys/kernel/btf/vmlinux is not readable'])


def _package_source_check(artifact, source, staging, *, run):
    """Read package members without extracting or running maintainer scripts."""
    required = {'usr/lib/notty/nosh/lib/nosh/setup/web_host.py',
                'usr/lib/notty/nosh/scripts/nosh-setup-web.py',
                'usr/lib/notty/nosh/scripts/nosh-refresh.py',
                'usr/lib/notty/nosh/lib/nosh/maintenance.py'}
    found = set()
    setup_host = None
    guard_maintenance = False
    archive = staging / 'package-data.tar'
    try:
        with archive.open('xb') as output:
            _run(['dpkg-deb', '--fsys-tarfile', artifact], run=run, stdout=output)
        with tarfile.open(archive, 'r|') as data:
            for entry in data:
                name = str(Path(entry.name))
                if name in required:
                    if name in found or not entry.isfile():
                        raise _fail('Package source member is duplicate or not a regular file', [name])
                    found.add(name)
                    if name.endswith('/setup/web_host.py'):
                        if entry.size > 1024 * 1024:
                            raise _fail('Package setup host exceeds the expected size')
                        setup_host = data.extractfile(entry).read()
                if (name.startswith('opt/notty/lib/notty/nosh-guard/releases/')
                        and name.endswith('/payload/lib/guardd/workspace-maintenance.js') and entry.isfile()):
                    guard_maintenance = True
        if found != required or not guard_maintenance:
            raise _fail('Replacement package lacks refresh recovery or workspace maintenance support',
                        sorted(required - found) + ([] if guard_maintenance else ['Guard workspace-maintenance.js']))
        if setup_host != (source / 'lib/nosh/setup/web_host.py').read_bytes():
            raise _fail('Replacement package uses different web setup host code',
                        ['Prepare refresh from the same source version as the supplied package; the working installation was retained.'])
    finally:
        archive.unlink(missing_ok=True)


def prepare(plan, staging_dir, *, run=subprocess.run):
    """Stage a complete replacement. Never invokes an uninstall command."""
    source = Path(plan['sourceRoot']).resolve(strict=True)
    installation = plan.get('installation') or discover(source, run=run)
    for tool in ('bash', 'sudo'):
        _tool(tool)
    root = _private(Path(staging_dir))
    payload = root / 'replacement'
    payload.mkdir(mode=0o700)
    setup_image = _setup_image(installation.get('setupImage', os.environ.get('NOSH_SETUP_UI_IMAGE', 'nosh-setup:latest')), run=run)
    (payload / 'setup-image.json').write_text(json.dumps({'image': setup_image, 'abi': '1'}) + '\n')
    artifact = plan.get('guardArtifact')
    if artifact:
        artifact = Path(os.path.abspath(Path(artifact).expanduser()))
    packaged = installation['packaged']
    if packaged:
        if installation['guardPrefix'] != '/opt/notty':
            raise _fail('Package-managed Guard has a different configured prefix',
                        [f'Configured prefix: {installation["guardPrefix"]}; package prefix: /opt/notty'])
        if not artifact or not str(artifact).endswith('.deb'):
            raise _fail('Package-managed Guard requires a supplied replacement .deb')
        for tool in ('dpkg-deb', 'dpkg', 'apt-get'):
            _tool(tool)
        artifact = _file(Path(artifact))
        staged = payload / 'notty-nosh.deb'
        shutil.copyfile(artifact, staged)
        staged.chmod(0o600)
        _package_preflight(staged, run=run)
        _package_source_check(staged, source, root, run=run)
        check = _run(['apt-get', '--simulate', '--no-download', '--no-remove', 'install', staged],
                     run=run, capture_output=True, text=True, env={**os.environ, 'LC_ALL': 'C'})
        if any(line.startswith('Inst ') and line.split()[1].split(':')[0] != 'notty-nosh'
               for line in check.stdout.splitlines()):
            raise _fail('Replacement package needs additional dependencies',
                        ['Provide the package dependencies before refresh; no dependencies were acquired.'])
        uninstall_guard = ['sudo', '--', 'dpkg', '--remove', 'notty-nosh']
        install_guard = ['sudo', '--', 'dpkg', '--force-confold', '--install', str(staged)]
    else:
        if not artifact:
            if not plan.get('allowPreparation', False):
                raise _fail('Standalone Guard replacement has not been provided',
                            ['Supply a checksummed bundle archive or explicitly authorize preparation from this source.'])
            _tool('docker')
            output = _private(root / 'build-output')
            _run(['bash', source / 'scripts/build-nosh-guard-host-bundle.sh', '--output-dir', output], run=run)
            archives = list(output.glob('*.tar.gz'))
            if len(archives) != 1:
                raise _fail('Bundle preparation did not produce exactly one archive')
            artifact = archives[0]
        installer = _bundle(Path(artifact), _private(payload / 'bundle'))
        _run(['bash', '-n', installer], run=run, capture_output=True, text=True)
        _run(['sudo', '--', installer, 'preflight', '--prefix', installation['guardPrefix'], '--enable-now'], run=run)
        uninstall_guard = ['sudo', '--', str(installer), 'uninstall', '--prefix', installation['guardPrefix'], '--preserve-session-protection']
        if not installation.get('receiptPresent', False):
            uninstall_guard.append('--incomplete')
        install_guard = ['sudo', '--', str(installer), 'install', '--prefix', installation['guardPrefix'], '--enable-now', '--deep-verify', '--preserve-session-protection']
    controller = Path(plan.get('controllerRoot', source))
    user_uninstall = ['bash', str(controller / 'scripts/uninstall-nosh.sh'), '--user-only', '--yes', '--preserve-source-bindings']
    _run([*user_uninstall, '--dry-run'], run=run, capture_output=True, text=True)
    launcher = ['bash', str(source / 'scripts/install-nosh-launchers.sh'), '--bin-dir', installation['binDir'],
                '--guard-prefix', installation['guardPrefix'], '--require-guard']
    _run(['bash', str(source / 'scripts/install-nosh-launchers.sh'), '--preflight', '--bin-dir', installation['binDir'],
          '--guard-prefix', installation['guardPrefix']], run=run, capture_output=True, text=True)
    image_config = Path(installation['imageConfig'])
    if image_config.exists() or image_config.is_symlink():
        shutil.copyfile(_file(image_config), payload / 'policy-review-images.conf')
        (payload / 'policy-review-images.conf').chmod(0o600)
    return dict(installation=installation, payload=str(payload), payloadDigest=_tree_digest(payload),
                setupImage=setup_image, uninstallCommands=[user_uninstall, uninstall_guard],
                reinstallCommands=[install_guard, launcher])


def verify_prepared(prepared):
    if _tree_digest(prepared['payload']) != prepared['payloadDigest']:
        raise _fail('Prepared replacement changed; uninstall must not continue')


def uninstall(prepared, *, run=subprocess.run):
    verify_prepared(prepared)
    _setup_image(prepared['setupImage'], run=run)
    for command in prepared['uninstallCommands']:
        if (not prepared['installation']['packaged'] and 'uninstall' in command
                and not Path('/etc/nosh-guard-install-layout.conf').exists() and '--incomplete' not in command):
            command = [*command, '--incomplete']
        _run(command, run=run)


def reinstall(prepared, *, run=subprocess.run):
    verify_prepared(prepared)
    _setup_image(prepared['setupImage'], run=run)
    for command in prepared['reinstallCommands']:
        _run(command, run=run)
    payload = Path(prepared['payload'])
    backup = payload / 'policy-review-images.conf'
    if backup.exists():
        destination = Path(prepared['installation']['imageConfig'])
        _private(destination.parent)
        if destination.exists() or destination.is_symlink():
            if _hash(_file(destination)) != _hash(backup):
                raise _fail('Operator image configuration changed during reinstall; inspect before restoring')
        else:
            shutil.copyfile(backup, destination)
            destination.chmod(0o600)
