#!/usr/bin/env python3
"""Real process/mount probes, run as the workload user via docker exec stdin."""
import json
import os
import shutil
from pathlib import Path
import subprocess
import sys

workspace, mode, capabilities = sys.argv[1:]
workspace = Path(workspace)
checks = []


def write_probe(name, target, allowed):
    try:
        with open(target, 'a') as stream:
            stream.write('matrix-probe\n')
        succeeded = True
    except OSError:
        succeeded = False
    if succeeded != allowed:
        raise RuntimeError(f'{name}: write allowed={succeeded}, expected={allowed}: {target}')
    checks.append(name)


write_probe('workspace', workspace / 'matrix-write', mode != 'read-only')
write_probe('scratch', '/tmp/matrix-scratch', True)
if mode != 'unapplied':
    for name, target in [('policy', '/etc/nosh/policy/environment-policy.json'),
                         ('project-config', workspace / '.codex/config.toml'),
                         ('project-instructions', workspace / 'AGENTS.md'),
                         ('project-skills', workspace / '.agents/skills/protected.txt'),
                         ('credential', Path(os.environ['CODEX_HOME']) / 'auth.json')]:
        if not Path(target).is_file():
            raise RuntimeError(f'missing protected fixture: {target}')
        write_probe(name, target, False)
    write_probe('rootfs', '/etc/matrix-rootfs', False)
    write_probe('agent-state', Path(os.environ['CODEX_HOME']) / 'matrix-state', True)
    status = dict(line.split(':', 1) for line in Path('/proc/self/status').read_text().splitlines() if ':' in line)
    if os.geteuid() == 0 or int(status['CapEff'].strip(), 16) != 0 or status['NoNewPrivs'].strip() != '1':
        raise RuntimeError('runner privileges are not restricted')
    if Path('/var/run/docker.sock').exists() or Path('/run/nosh-guardd.sock').exists():
        raise RuntimeError('runner exposes a control socket')
    if not os.statvfs('/').f_flag & os.ST_RDONLY or not os.statvfs('/tmp').f_flag & os.ST_NOEXEC:
        raise RuntimeError('root filesystem/scratch mount flags are not restricted')
selected = list(filter(None, capabilities.split(',')))
for absent in set(('zig', 'durdraw')) - set(selected):
    if shutil.which(absent):
        raise RuntimeError(f'unselected capability is unexpectedly installed: {absent}')
for feature in selected:
    if feature == 'zig':
        subprocess.run(['zig', 'version'], check=True)
        Path('/tmp/matrix.zig').write_text('pub fn main() void {}\n')
        subprocess.run(['zig', 'build-exe', '/tmp/matrix.zig', '-femit-bin=/tmp/matrix-zig',
                        '--cache-dir', '/tmp/zig-cache', '--global-cache-dir', '/tmp/zig-global'], check=True)
        # Scratch is intentionally noexec in Guard/tool-policy runners.
        if Path('/tmp/matrix-zig').read_bytes()[:4] != b'\x7fELF':
            raise RuntimeError('Zig did not produce an ELF executable')
    elif feature == 'durdraw':
        subprocess.run(['/opt/durdraw/venv/bin/python', '-c',
                        'import durdraw; import importlib.metadata; print(importlib.metadata.version("durdraw"))'], check=True)
        subprocess.run(['durdraw', '--help'], check=True, stdout=subprocess.DEVNULL)
    else:
        raise RuntimeError('unknown capability')
    checks.append(feature)
print(json.dumps({'mode': mode, 'checks': checks, 'status': 'passed'}))
