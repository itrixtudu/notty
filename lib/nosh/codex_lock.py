"""Profile leases shared by launchers and config review."""
import fcntl
import hashlib
import os
import shlex
import stat
from pathlib import Path
from nosh.codex_resources import canonical
from nosh.diagnostics import LaunchDiagnostic


class ProfileLock:
    def __init__(self, profile, owner, uid=None, *, exclusive=False):
        uid = os.getuid() if uid is None else uid
        profile = canonical(profile, uid)
        if not profile.is_dir():
            raise ValueError('Codex profile is not a directory')
        # Use the same location from ordinary Nosh, Guard and QEMU, independent
        # of XDG overrides. Never unlink a lock inode while a peer may hold it.
        root = Path(f'/tmp/nosh-codex-locks-{uid}')
        try:
            root.mkdir(mode=0o700)
            if os.getuid() == 0 and uid != 0:
                os.chown(root, uid, -1)
        except FileExistsError:
            pass
        info = root.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != uid or stat.S_IMODE(info.st_mode) != 0o700:
            raise LaunchDiagnostic('unsafe Codex lock directory',
                found=[f'{root}: owner={info.st_uid}, mode={stat.S_IMODE(info.st_mode):04o}, directory={stat.S_ISDIR(info.st_mode)}',
                       f'Required: directory owned by UID {uid}, mode 0700'],
                why='A shared or substituted lock directory cannot reliably track profile use.',
                next_steps=[shlex.join(['stat', '--', str(root)]),
                            'Have the host owner correct this directory after confirming no Nosh workloads use it; do not delete live lock files.'],
                expected='Ownership, type and permissions match the required values before launch retries.')
        profile_stat = profile.stat()
        key = hashlib.sha256(f'{uid}:{profile_stat.st_dev}:{profile_stat.st_ino}'.encode()).hexdigest()
        directory_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            opened = os.fstat(directory_fd)
            if (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino):
                raise ValueError('Codex lock directory changed')
            try:
                self.fd = os.open(key, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                                  0o600, dir_fd=directory_fd)
                if os.getuid() == 0:
                    os.fchown(self.fd, uid, -1)
            except FileExistsError:
                self.fd = os.open(key, os.O_RDWR | os.O_NOFOLLOW, dir_fd=directory_fd)
        finally:
            os.close(directory_fd)
        info = os.fstat(self.fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != uid
                or stat.S_IMODE(info.st_mode) != 0o600):
            os.close(self.fd)
            raise ValueError('unsafe Codex lock file')
        # Runtime users share a lease; accepting inputs requires exclusive access.
        try:
            fcntl.flock(self.fd, (fcntl.LOCK_EX | fcntl.LOCK_NB) if exclusive else fcntl.LOCK_SH)
        except BlockingIOError:
            os.close(self.fd)
            raise LaunchDiagnostic('Profile is in use; config changes were not accepted',
                found=[f'Profile: {profile}', 'A Nosh environment or another config review holds the profile lease.'],
                why='Updating the accepted baseline requires exclusive access to this profile.',
                next_steps=['Save work and stop Nosh environments using this profile; finish any other config review.',
                            'Retry the original Nosh launch command to review this profile.'],
                expected='Review the changes again and answer y to accept them. The baseline remains unchanged until acceptance succeeds.') from None

    def close(self):
        os.close(self.fd)

