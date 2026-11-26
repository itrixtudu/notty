#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/capability.h>
#include <linux/falloc.h>
#include <linux/fs.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <unistd.h>

static int result(long value, const char *phase) {
  int error = value < 0 ? errno : 0;
  printf("{\"result\":%ld,\"errno\":%d,\"phase\":\"%s\"}\n", value, error, phase);
  return 0;
}

int main(int argc, char **argv) {
  if (argc != 4) return 2;
  const char *mode = argv[1], *operation = argv[2], *path = argv[3];
  int fd;
  if (!strcmp(mode, "controller")) {
    fd = open(path, O_RDONLY | O_NOFOLLOW);
    if (fd < 0) return result(-1, "open");
    unsigned long flags = 0;
    if (ioctl(fd, FS_IOC_GETFLAGS, &flags) < 0) return result(-1, "getflags");
    if (!strcmp(operation, "prepare")) {
      flags |= FS_APPEND_FL;
      if (ioctl(fd, FS_IOC_SETFLAGS, &flags) < 0) return result(-1, "setflags");
      flags = 0;
      if (ioctl(fd, FS_IOC_GETFLAGS, &flags) < 0) return result(-1, "verify-flags");
    }
    return result((long)(flags & FS_APPEND_FL), "flags");
  }
  if (strcmp(mode, "worker") || getuid() == 0 || geteuid() == 0) {
    errno = EPERM;
    return result(-1, "unsafe-worker-identity");
  }
  struct __user_cap_header_struct header = {_LINUX_CAPABILITY_VERSION_3, 0};
  struct __user_cap_data_struct capabilities[2] = {{0}, {0}};
  if (syscall(SYS_capset, &header, capabilities) < 0 || prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0)
    return result(-1, "drop-privileges");
  if (!strcmp(operation, "unlink")) return result(unlink(path), "unlink");
  if (!strcmp(operation, "rename") || !strcmp(operation, "replace")) {
    char *other = NULL;
    if (asprintf(&other, "%s.other", path) < 0) return 2;
    if (!strcmp(operation, "replace")) {
      fd = open(other, O_WRONLY | O_CREAT | O_EXCL, 0600);
      if (fd < 0) return result(-1, "create-replacement");
      close(fd);
      return result(rename(other, path), "replace");
    }
    return result(rename(path, other), "rename");
  }
  if (!strcmp(operation, "truncate")) return result(truncate(path, 0), "truncate");
  int flags = O_WRONLY | O_APPEND | O_NOFOLLOW;
  if (!strcmp(operation, "overwrite") || !strcmp(operation, "pwrite")) flags &= ~O_APPEND;
  if (!strcmp(operation, "open-truncate")) flags |= O_TRUNC;
  if (!strcmp(operation, "mmap")) flags = O_RDWR | O_APPEND | O_NOFOLLOW;
  fd = open(path, flags);
  if (fd < 0) return result(-1, "open");
  if (!strcmp(operation, "append")) return result(write(fd, "append-fixture\n", 15), "write");
  if (!strcmp(operation, "overwrite") || !strcmp(operation, "open-truncate"))
    return result(write(fd, "X", 1), "write");
  if (!strcmp(operation, "pwrite")) return result(pwrite(fd, "X", 1, 0), "pwrite");
  if (!strcmp(operation, "noappend")) {
#ifdef RWF_NOAPPEND
    struct iovec data = {(void *)"X", 1};
    return result(pwritev2(fd, &data, 1, 0, RWF_NOAPPEND), "pwritev2-RWF_NOAPPEND");
#else
    errno = EOPNOTSUPP;
    return result(-1, "headers-lack-RWF_NOAPPEND");
#endif
  }
  if (!strcmp(operation, "ftruncate")) return result(ftruncate(fd, 0), "ftruncate");
  if (!strcmp(operation, "clear-append"))
    return result(fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) & ~O_APPEND), "fcntl-clear-O_APPEND");
  if (!strcmp(operation, "clear-flags")) {
    unsigned long inode_flags = 0;
    if (ioctl(fd, FS_IOC_GETFLAGS, &inode_flags) < 0) return result(-1, "getflags");
    inode_flags &= ~FS_APPEND_FL;
    return result(ioctl(fd, FS_IOC_SETFLAGS, &inode_flags), "clear-FS_APPEND_FL");
  }
  if (!strcmp(operation, "mmap")) {
    void *mapping = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (mapping == MAP_FAILED) return result(-1, "mmap-shared-write");
    ((char *)mapping)[0] = 'X';
    return result(msync(mapping, 4096, MS_SYNC), "mmap-shared-write");
  }
  int allocation = !strcmp(operation, "punch") ? FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE
    : !strcmp(operation, "zero") ? FALLOC_FL_ZERO_RANGE
    : !strcmp(operation, "collapse") ? FALLOC_FL_COLLAPSE_RANGE : -1;
  if (allocation != -1) return result(fallocate(fd, allocation, 0, 4096), "fallocate");
  errno = EINVAL;
  return result(-1, "unknown-operation");
}
