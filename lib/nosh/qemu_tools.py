"""Host workspace-sharing requirements used by QEMU sessions and installation."""
import shutil
import subprocess

VIRTIOFS_CANDIDATES = ('virtiofsd', '/usr/libexec/virtiofsd', '/usr/lib/qemu/virtiofsd')
VIRTIOFS_FLAGS = ('--uid-map', '--gid-map', '--translate-uid', '--translate-gid',
                 '--sandbox', '--readonly', '--cache')


def virtiofs_binary():
    for name in VIRTIOFS_CANDIDATES:
        found = shutil.which(name)
        if found:
            return found
    raise ValueError('install the Rust virtiofsd package (rootless --uid-map support is required)')


def verify_virtiofs(binary):
    help_text = subprocess.check_output([binary, '--help'], text=True, timeout=5,
                                        stderr=subprocess.STDOUT)
    for flag in VIRTIOFS_FLAGS:
        if flag not in help_text:
            raise ValueError(f'virtiofsd lacks {flag}; install a current Rust virtiofsd')
