"""Compile and test the actual traversal header without BPF dependencies."""
import errno
import os
from pathlib import Path
import subprocess
import tempfile
import threading
import unittest

ROOT = Path(__file__).resolve().parents[1]


class TraversalTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.build = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.build.cleanup)
        source = Path(cls.build.name) / 'probe.c'
        cls.probe = Path(cls.build.name) / 'probe'
        source.write_text('''#define _GNU_SOURCE
#include "traversal.h"
int main(int argc, char **argv) {
  if (argc != 4) return 99;
  int root = open(argv[1], O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
  if (root < 0) return errno;
  int fd = session_open_beneath(root, argv[2], O_RDONLY, atoi(argv[3]));
  int result = fd < 0 ? errno : 0;
  if (fd >= 0) {
    char value;
    if (read(fd, &value, 1) == 1 && value == 'O') result = 99;
    close(fd);
  }
  close(root);
  return result;
}
''')
        subprocess.run(['cc', '-std=c17', '-Wall', '-Wextra', '-Werror',
                        '-I', str(ROOT / 'bpf/nosh_sessions'), str(source), '-o', str(cls.probe)], check=True)

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.root = self.base / 'root'
        self.root.mkdir()
        (self.root / 'dir').mkdir()
        (self.root / 'dir/file').write_text('Inside')
        self.outside = self.base / 'outside'
        self.outside.mkdir()
        (self.outside / 'file').write_text('Outside')

    def probe_path(self, name, same=True, root=None):
        return subprocess.run([str(self.probe), str(root or self.root), name, str(int(same))]).returncode

    def test_regular_and_missing_paths(self):
        self.assertEqual(self.probe_path('./dir/file'), 0)
        self.assertEqual(self.probe_path('.'), 0)
        self.assertEqual(self.probe_path('missing'), errno.ENOENT)

    def test_rejects_absolute_and_parent_paths(self):
        for name in ('/etc/passwd', '../outside/file', 'dir/../../outside/file', ''):
            self.assertEqual(self.probe_path(name), errno.EINVAL)

    def test_rejects_file_and_directory_symlinks(self):
        (self.root / 'link').symlink_to(self.outside, target_is_directory=True)
        (self.root / 'file-link').symlink_to(self.outside / 'file')
        self.assertIn(self.probe_path('link/file'), (errno.ELOOP, errno.ENOTDIR))
        self.assertEqual(self.probe_path('file-link'), errno.ELOOP)

    def test_root_resolution_and_nested_mount_detection(self):
        self.assertEqual(self.probe_path(str(self.root).lstrip('/'), same=False, root='/'), 0)
        self.assertEqual(self.probe_path('proc/self', root='/'), errno.EXDEV)

    def test_concurrent_directory_symlink_swaps_never_open_outside_file(self):
        stop = threading.Event()
        def swap():
            while not stop.is_set():
                (self.root / 'dir').rename(self.root / 'parked')
                (self.root / 'dir').symlink_to(self.outside, target_is_directory=True)
                (self.root / 'dir').unlink()
                (self.root / 'parked').rename(self.root / 'dir')
        thread = threading.Thread(target=swap)
        thread.start()
        try:
            for _ in range(100):
                self.assertIn(self.probe_path('dir/file'), (0, errno.ENOENT, errno.ELOOP, errno.ENOTDIR))
        finally:
            stop.set()
            thread.join()


if __name__ == '__main__':
    unittest.main()
