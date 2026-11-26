// SPDX-License-Identifier: 0BSD
#ifndef NOSH_SESSION_TRAVERSAL_H
#define NOSH_SESSION_TRAVERSAL_H
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int session_mount_id(int fd, unsigned long long *id) {
  char path[64], line[256];
  snprintf(path, sizeof(path), "/proc/self/fdinfo/%d", fd);
  FILE *info = fopen(path, "re");
  if (!info) return -1;
  bool found = false;
  while (fgets(line, sizeof(line), info)) {
    if (sscanf(line, "mnt_id: %llu", id) == 1) { found = true; break; }
  }
  int error = ferror(info);
  fclose(info);
  if (!found || error) { errno = EIO; return -1; }
  return 0;
}

// Each component is opened relative to an already-open directory. No pathname
// is reopened through /proc, and symlinks are never followed. Mount IDs catch
// bind mounts even when st_dev is unchanged.
static int session_open_beneath(int directory, const char *name, int flags, bool same_mount) {
  if (!name || !*name || name[0] == '/') { errno = EINVAL; return -1; }
  char *copy = strdup(name);
  if (!copy) return -1;
  unsigned long long root_mount = 0;
  int current = fcntl(directory, F_DUPFD_CLOEXEC, 0);
  if (current < 0) { free(copy); return -1; }
  if (same_mount && session_mount_id(current, &root_mount)) goto fail;
  char *save = NULL;
  char *part = strtok_r(copy, "/", &save);
  if (!part) { errno = EINVAL; goto fail; }
  while (part) {
    if (!strcmp(part, "..")) { errno = EINVAL; goto fail; }
    char *next = strtok_r(NULL, "/", &save);
    int child = openat(current, part, (next ? O_RDONLY | O_DIRECTORY : flags) |
                       O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (child < 0) goto fail;
    if (same_mount) {
      unsigned long long mount = 0;
      int result = session_mount_id(child, &mount);
      if (result || mount != root_mount) {
        int error = result ? errno : EXDEV;
        close(child); errno = error; goto fail;
      }
    }
    close(current);
    current = child;
    part = next;
  }
  free(copy);
  return current;
fail:;
  int error = errno;
  close(current); free(copy); errno = error;
  return -1;
}
#endif
