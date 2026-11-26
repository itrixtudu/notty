// SPDX-License-Identifier: GPL-2.0-only
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>

struct directory_key { __u64 device; __u64 inode; };
struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 65536);
  __type(key, struct directory_key);
  __type(value, __u64);
} directories SEC(".maps");

// A sequence counter coalesces notifications without a lossy event queue.
struct {
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __uint(max_entries, 2);
  __type(key, __u32);
  __type(value, __u64);
} changes SEC(".maps");

static __always_inline void increment(__u32 key)
{
  __u64 *value = bpf_map_lookup_elem(&changes, &key);
  if (value) __sync_fetch_and_add(value, 1);
}

static __always_inline void notify(struct inode *directory)
{
  if (!directory) return;
  struct directory_key key = {
    .device = BPF_CORE_READ(directory, i_sb, s_dev),
    .inode = BPF_CORE_READ(directory, i_ino),
  };
  if (bpf_map_lookup_elem(&directories, &key)) increment(0);
}

static __always_inline int changed(void *ctx, __u32 argument, int mkdir_result)
{
  __u64 result = 0, directory = 0;
  if (bpf_get_func_ret(ctx, &result) ||
      bpf_get_func_arg(ctx, argument, &directory)) {
    increment(1);
    return 0;
  }
  // mkdir returns either int or dentry* on supported 64-bit kernels.
  // Reject both zero-extended int errors and ERR_PTR values.
  if (result && (!mkdir_result || result <= 0xffffffffULL ||
                 result >= (__u64)-4095)) return 0;
  notify((struct inode *)directory);
  return 0;
}

SEC("fexit/vfs_create") int created(void *ctx) { return changed(ctx, 1, 0); }
SEC("fexit/vfs_mkdir") int mkdir_done(void *ctx) { return changed(ctx, 1, 1); }
SEC("fexit/vfs_link") int linked(void *ctx) { return changed(ctx, 2, 0); }

SEC("fexit/vfs_rename") int renamed(void *ctx)
{
  __u64 result = 0, argument = 0;
  if (bpf_get_func_ret(ctx, &result) || bpf_get_func_arg(ctx, 0, &argument)) {
    increment(1);
    return 0;
  }
  if (result) return 0;
  struct renamedata *data = (struct renamedata *)argument;
  // Read the explicit parents: old_dentry may already be under new_parent
  // at fexit, so following its d_parent would lose the source directory.
  notify(BPF_CORE_READ(data, old_parent, d_inode));
  notify(BPF_CORE_READ(data, new_parent, d_inode));
  return 0;
}

// Filesystems may create files through atomic_open without vfs_create.
SEC("fexit/do_filp_open") int opened(void *ctx)
{
  __u64 result = 0;
  if (bpf_get_func_ret(ctx, &result)) { increment(1); return 0; }
  if (!result || result >= (__u64)-4095) return 0;
  struct file *file = (struct file *)result;
  if (!(BPF_CORE_READ(file, f_mode) & 2)) return 0; // FMODE_WRITE
  notify(BPF_CORE_READ(file, f_path.dentry, d_parent, d_inode));
  return 0;
}

char LICENSE[] SEC("license") = "GPL";
