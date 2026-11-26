// SPDX-License-Identifier: 0BSD
#define _GNU_SOURCE
#include <bpf/bpf.h>
#include <bpf/btf.h>
#include <bpf/libbpf.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/fs.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <time.h>
#include <unistd.h>
#include "nosh_sessions.skel.h"
#include "traversal.h"

struct directory_key { uint64_t device; uint64_t inode; };
struct scan {
  int root, map;
  uint64_t generation, protected, hardlinks, failures, attribute_failures, watch_failures, entries;
};
static volatile sig_atomic_t stopping;
static bool clearing;
static const char *fallback_reason;
static void stop(int signal_number) { (void)signal_number; stopping = 1; }
static uint64_t milliseconds(void) {
  struct timespec now;
  clock_gettime(CLOCK_MONOTONIC, &now);
  return (uint64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

static struct directory_key directory_key(const struct stat *info) {
  return (struct directory_key){
    .device = ((uint64_t)major(info->st_dev) << 20) | minor(info->st_dev),
    .inode = info->st_ino,
  };
}

static void protect_file(struct scan *scan, int fd) {
  struct stat info;
  if (fstat(fd, &info)) { scan->failures++; return; }
  if (!S_ISREG(info.st_mode) && !(clearing && S_ISDIR(info.st_mode))) return;
  if (S_ISREG(info.st_mode) && info.st_nlink != 1) { scan->hardlinks++; return; }
  int flags = 0;
  if (ioctl(fd, FS_IOC_GETFLAGS, &flags)) { scan->attribute_failures++; return; }
  if (clearing ? (flags & FS_APPEND_FL) : !(flags & FS_APPEND_FL)) {
    if (clearing) flags &= ~FS_APPEND_FL;
    else flags |= FS_APPEND_FL;
    if (ioctl(fd, FS_IOC_SETFLAGS, &flags)) { scan->attribute_failures++; return; }
  }
  flags = 0;
  if (ioctl(fd, FS_IOC_GETFLAGS, &flags) || (clearing ? !!(flags & FS_APPEND_FL) : !(flags & FS_APPEND_FL))) {
    scan->attribute_failures++;
    return;
  }
  scan->protected++;
}

static void walk(struct scan *scan, int fd, const char *relative, unsigned depth) {
  struct stat info;
  if (depth > 128 || fstat(fd, &info)) {
    scan->failures++; close(fd); return;
  }
  struct directory_key key = directory_key(&info);
  if (clearing) {
    uint64_t before = scan->attribute_failures;
    protect_file(scan, fd);
    if (before != scan->attribute_failures)
      fprintf(stderr, "session directory cleanup failed: %s\n", relative);
  }
  if (!clearing && scan->map >= 0 && bpf_map_update_elem(scan->map, &key, &scan->generation, BPF_ANY))
    scan->watch_failures++;
  DIR *directory = fdopendir(fd);
  if (!directory) { scan->failures++; close(fd); return; }
  while (!stopping) {
    errno = 0;
    struct dirent *entry = readdir(directory);
    if (!entry) { if (errno) scan->failures++; break; }
    if (!strcmp(entry->d_name, ".") || !strcmp(entry->d_name, "..")) continue;
    if (++scan->entries > 1000000) { scan->failures++; break; }
    if (fstatat(fd, entry->d_name, &info, AT_SYMLINK_NOFOLLOW)) {
      if (errno != ENOENT) scan->failures++;
      continue;
    }
    if (!S_ISREG(info.st_mode) && !S_ISDIR(info.st_mode)) continue;
    char *name = NULL;
    if (asprintf(&name, "%s/%s", relative, entry->d_name) < 0) {
      scan->failures++; break;
    }
    int child = session_open_beneath(scan->root, name, O_RDONLY |
      (S_ISDIR(info.st_mode) ? O_DIRECTORY : 0), true);
    if (child < 0) {
      if (errno != ENOENT) {
        scan->failures++;
        if (clearing) fprintf(stderr, "session cleanup could not open %s: %s\n", name, strerror(errno));
      }
    } else if (S_ISDIR(info.st_mode)) {
      walk(scan, child, name, depth + 1);
    } else {
      uint64_t before = scan->attribute_failures + scan->hardlinks;
      protect_file(scan, child);
      if (clearing && before != scan->attribute_failures + scan->hardlinks)
        fprintf(stderr, "session cleanup failed or skipped: %s\n", name);
      close(child);
    }
    free(name);
  }
  closedir(directory);
}

static void prune(struct scan *scan) {
  struct directory_key key, next;
  int result = bpf_map_get_next_key(scan->map, NULL, &key);
  while (!result) {
    uint64_t generation = 0;
    result = bpf_map_get_next_key(scan->map, &key, &next);
    if (bpf_map_lookup_elem(scan->map, &key, &generation) ||
        (generation != scan->generation && bpf_map_delete_elem(scan->map, &key)))
      scan->watch_failures++;
    if (!result) key = next;
  }
}

// Check argument types rather than silently watching the wrong pointer on an
// incompatible kernel. Raw fexit context helpers accommodate varying arities.
static bool pointer_to(const struct btf *btf, int id, const char *name) {
  id = btf__resolve_type(btf, id);
  const struct btf_type *type = btf__type_by_id(btf, id);
  if (!type || !btf_is_ptr(type)) return false;
  id = btf__resolve_type(btf, type->type);
  type = btf__type_by_id(btf, id);
  return type && btf_is_struct(type) &&
    !strcmp(btf__name_by_offset(btf, type->name_off), name);
}

static bool signature(const struct btf *btf, const char *name, int argument,
                      const char *type_name) {
  int id = btf__find_by_name_kind(btf, name, BTF_KIND_FUNC);
  if (id < 0) return false;
  const struct btf_type *function = btf__type_by_id(btf, id);
  const struct btf_type *proto = btf__type_by_id(btf, function->type);
  if (!proto || !btf_is_func_proto(proto)) return false;
  if (argument < 0) return pointer_to(btf, proto->type, type_name);
  return btf_vlen(proto) > argument &&
    pointer_to(btf, btf_params(proto)[argument].type, type_name);
}

static bool supported_kernel(void) {
  struct btf *btf = btf__load_vmlinux_btf();
  if (!btf || libbpf_get_error(btf)) return false;
  bool supported = signature(btf, "vfs_create", 1, "inode") &&
    signature(btf, "vfs_mkdir", 1, "inode") &&
    signature(btf, "vfs_link", 2, "inode") &&
    signature(btf, "vfs_rename", 0, "renamedata") &&
    signature(btf, "do_filp_open", -1, "file");
  btf__free(btf);
  return supported;
}

static void report(const struct scan *scan, uint64_t last_success, uint64_t errors,
                   int root_error, bool replaced) {
  printf("{\"schemaVersion\":1,\"ok\":%s,\"lastSuccessfulScan\":%llu,"
    "\"protectedFiles\":%llu,\"skippedHardlinks\":%llu,\"scanFailures\":%llu,"
    "\"attributeFailures\":%llu,\"watchFailures\":%llu,\"eventErrors\":%llu,\"eventLosses\":0,"
    "\"rootErrno\":%d,\"rootReplaced\":%s,\"mode\":\"%s\",\"fallbackReason\":\"%s\"}\n",
    (!root_error && !scan->failures && !scan->attribute_failures && !scan->watch_failures &&
      !scan->hardlinks && !errors) ? "true" : "false",
    (unsigned long long)last_success, (unsigned long long)scan->protected,
    (unsigned long long)scan->hardlinks, (unsigned long long)scan->failures,
    (unsigned long long)scan->attribute_failures,
    (unsigned long long)scan->watch_failures, (unsigned long long)errors,
    root_error, replaced ? "true" : "false",
    fallback_reason ? "periodic" : "bpf", fallback_reason ? fallback_reason : "");
  fflush(stdout);
}

int main(int argc, char **argv) {
  if (argc != 3 || (strcmp(argv[1], "--root") && strcmp(argv[1], "--clear-root") && strcmp(argv[1], "--periodic-root")) || argv[2][0] != '/' ||
      !strcmp(argv[2], "/") || geteuid() != 0) {
    fprintf(stderr, "usage (root only): nosh-sessions-monitor --root|--clear-root|--periodic-root /absolute/sessions\n");
    return 2;
  }
  clearing = !strcmp(argv[1], "--clear-root");
  if (clearing) {
    int slash = open("/", O_PATH | O_DIRECTORY | O_CLOEXEC);
    if (slash < 0) return 1;
    int root = session_open_beneath(slash, argv[2] + 1, O_RDONLY | O_DIRECTORY, false);
    close(slash);
    if (root < 0) { if (errno == ENOENT) return 0; perror(argv[2]); return 1; }
    struct scan scan = {.root = root, .map = -1};
    int fd = dup(root);
    if (fd < 0) { close(root); return 1; }
    walk(&scan, fd, ".", 0);
    close(root);
    fprintf(stderr, "session cleanup: %llu entries cleared/verified, %llu scan failures, %llu attribute failures, %llu skipped hardlinks\n",
      (unsigned long long)scan.protected, (unsigned long long)scan.failures,
      (unsigned long long)scan.attribute_failures, (unsigned long long)scan.hardlinks);
    return !!(scan.failures || scan.attribute_failures || scan.hardlinks);
  }
  if (sizeof(void *) != 8) {
    fprintf(stderr, "session monitor: a 64-bit kernel/userspace is required\n");
    return 1;
  }
  pid_t parent = getppid();
  if (parent == 1 || prctl(PR_SET_PDEATHSIG, SIGTERM) || getppid() != parent)
    return 1;
  signal(SIGTERM, stop);
  signal(SIGINT, stop);
  struct nosh_sessions_bpf *bpf = NULL;
  if (!strcmp(argv[1], "--periodic-root")) {
    fallback_reason = "periodic scanning explicitly requested";
  } else if (!supported_kernel()) {
    fallback_reason = "unsupported or unavailable kernel BTF hooks";
  } else {
    bpf = nosh_sessions_bpf__open_and_load();
    if (!bpf) fallback_reason = "BPF loading failed";
    else if (nosh_sessions_bpf__attach(bpf)) fallback_reason = "BPF attachment failed";
  }
  if (fallback_reason) {
    nosh_sessions_bpf__destroy(bpf); bpf = NULL;
    fprintf(stderr, "session monitor: %s; scanning every 60 seconds\n", fallback_reason);
  }
  int slash = open("/", O_PATH | O_DIRECTORY | O_CLOEXEC);
  if (slash < 0) { nosh_sessions_bpf__destroy(bpf); return 1; }
  int map = bpf ? bpf_map__fd(bpf->maps.directories) : -1;
  int changes = bpf ? bpf_map__fd(bpf->maps.changes) : -1;
  uint64_t generation = 0, observed = 0, last_scan = 0, due = 0, last_success = 0;
  uint64_t prior_errors = 0;
  struct directory_key previous = {0};
  bool have_previous = false;
  while (!stopping) {
    uint64_t sequence = 0, errors = 0;
    uint32_t key = 0;
    bool event_failed = bpf && bpf_map_lookup_elem(changes, &key, &sequence);
    key = 1;
    if (bpf && (event_failed || bpf_map_lookup_elem(changes, &key, &errors) || errors)) {
      fallback_reason = "BPF event monitoring failed";
      nosh_sessions_bpf__destroy(bpf); bpf = NULL;
      map = changes = -1;
      last_scan = 0; due = 0; errors = 0;
    }
    uint64_t now = milliseconds();
    if (sequence != observed && !due) due = now + 100;
    observed = sequence;
    if (!last_scan || now - last_scan >= (bpf ? 30000 : 60000) || (due && now >= due) ||
        errors != prior_errors) {
      struct scan scan = {.root = -1, .map = map, .generation = ++generation};
      scan.root = session_open_beneath(slash, argv[2] + 1, O_RDONLY | O_DIRECTORY, false);
      int root_error = scan.root < 0 ? errno : 0;
      bool replaced = false;
      if (scan.root >= 0) {
        struct stat info;
        if (fstat(scan.root, &info)) {
          root_error = errno;
        } else {
          struct directory_key current = directory_key(&info);
          replaced = have_previous && (current.device != previous.device ||
            current.inode != previous.inode);
          previous = current;
          have_previous = true;
          int walk_fd = dup(scan.root);
          if (walk_fd < 0) scan.failures++;
          else walk(&scan, walk_fd, ".", 0);
        }
        close(scan.root);
      }
      if (bpf) prune(&scan);
      if (bpf && scan.watch_failures) {
        fallback_reason = "BPF directory watch failed";
        nosh_sessions_bpf__destroy(bpf); bpf = NULL;
        map = changes = -1;
        // The filesystem scan completed; map failures do not invalidate marking.
        scan.watch_failures = 0;
      }
      if (!root_error && !scan.failures && !scan.attribute_failures && !scan.watch_failures &&
          !scan.hardlinks && !errors && !stopping) last_success = (uint64_t)time(NULL);
      if (!stopping) report(&scan, last_success, errors, root_error, replaced);
      last_scan = milliseconds();
      prior_errors = errors;
      due = 0;
    }
    struct timespec delay = {.tv_nsec = 25000000};
    nanosleep(&delay, NULL);
  }
  close(slash);
  nosh_sessions_bpf__destroy(bpf);
  return stopping ? 0 : 1;
}
