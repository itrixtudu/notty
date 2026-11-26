# Continuous Codex session marking

`nosh-guardd` can continuously mark regular files below one host
`~/.codex/sessions` directory append-only. It supervises the bundled
`nosh-sessions-monitor` helper and reports its status at `GET /v1/health` under
`sessionMonitor`. The standalone installer offers this feature with a default-Yes prompt; it is independent of guarded workloads.

## Enable

Build and install a host bundle containing this component using the existing
Docker bundle workflow. Supply any missing tools, packages, images, or artifacts
yourself; this feature does not install dependencies. The helper needs root,
`CAP_LINUX_IMMUTABLE`, BPF tracing privileges, a 64-bit kernel/userspace, kernel BTF, fexit attachment support,
`bpf_get_func_arg/ret` for BPF mode, readable `/proc/self/fdinfo`, and a filesystem supporting `FS_APPEND_FL`.
The daemon's existing root service supplies privileges; this does not add
capabilities to Codex containers.

`nosh install` asks `Enable append-only protection for PATH? [Y/n]` on first
configuration. Enter enables the monitor for the invoking user's session tree,
creates missing directories with that user's ownership, and verifies health.
`--enable-session-protection`, `--disable-session-protection`, and
`--codex-sessions-root PATH` support explicit choices; `--yes` accepts the default.
Use `--rebuild-guard` when configuring an already installed standalone Guard.
Existing recorded choices survive rebuilds and installation refreshes.

`nosh uninstall --guard` asks whether to remove append-only attributes, also
with `[Y/n]`. It stops the monitor first, then clears only that flag on files and
directories in the recorded tree. Session contents and other attributes remain.
This includes flags previously applied manually. Symlinks and nested mounts are
not followed; hard-linked files are skipped and reported as incomplete cleanup.
`--clear-session-attributes` and `--keep-session-attributes` select the behavior
without prompting; `--yes` chooses clearing. Failures retain the installer for
retry. User-only launcher removal does not stop the host monitor or clear flags.
These prompts belong to the standalone Guard installation lifecycle; direct
package-manager installation still uses the manual configuration below.

Configuration is recorded in `/etc/nosh-guard-sessions.conf`, with the managed
drop-in at `nosh-guardd.service.d/50-nosh-sessions.conf`. Uninstall removes those
files and preserves unrelated overrides. Noninteractive first installation or
removal requires an explicit choice or `--yes`.

For manual configuration, create a root-owned systemd drop-in using `sudo systemctl edit nosh-guardd`:

```ini
[Service]
Environment=NOSH_GUARD_CODEX_SESSIONS_ROOT=/home/kross/.codex/sessions
ReadWritePaths=-/home/kross/.codex/sessions
```

Use the same absolute host path in both settings. Then run
`sudo systemctl daemon-reload` and `sudo systemctl restart nosh-guardd`.
Do not change `ProtectHome=read-only` or grant write access to all of `/home`.
The configured path must end in `/.codex/sessions`, with no symlink components.
No session directory is created by the monitor. If it is absent at service
startup, create it through the normal Codex workflow and restart the service so
systemd can establish its write exception. A replaced root may also require a
service restart to refresh that mount namespace exception.

Unprivileged launchers read `/run/nosh-session-monitor.json`. Guard publishes it
atomically, owned by root with mode `0644`, on startup, scans, and failures, and
removes it on orderly shutdown. The launcher rejects invalid ownership, permissions,
symlinks, oversized documents, mismatched roots, and timestamps older than 120
seconds. It never queries or changes permissions on the root-only management
socket. A missing or stale status file warns and permits launch.

Inspect the same status without sudo:

```sh
cat /run/nosh-session-monitor.json
```

Administrators can also inspect the existing management socket:

```sh
sudo curl --unix-socket /run/nosh-guardd.sock http://localhost/v1/health
```

`status: healthy` means the latest scan completed without errors or skipped hard
links and the helper is reporting. `mode: bpf` indicates event-triggered marking;
`mode: periodic` indicates a successful best-effort fallback scanning every 60
seconds. `fallbackReason` explains why BPF is unavailable. `degraded` includes
missing roots, permission or attribute failures, stale reports, and helper exits.
Counters distinguish scan, attribute, directory-watch, and BPF event errors.
`lastSuccessfulScan` is Unix time in seconds; zero means none has succeeded.
These diagnostics do not change network/workload admission gates.

Remove these two settings and restart the service to disable monitoring.
Already applied attributes remain in place. The monitor never removes flags or
deletes session history. Nosh mounts the full host `.codex` profile read/write;
it does not maintain isolated Codex state or perform launch-time marking.
Launch warns and continues if monitoring is disabled, unavailable, degraded,
or configured for a different profile.

## Behavior and limits

The BPF programs attach before the startup scan, observe successful VFS creates,
mkdirs, links, renames, and writable opens (including atomic-open creation), and
match directory device/inode identities. The loader checks the relevant kernel
BTF argument types before attaching. If BTF detection, BPF loading, attachment,
event reads, or directory watches fail, the helper releases its BPF resources
and continues scanning immediately and every 60 seconds. No launch signal,
cron job, extra service, or shell `chattr` invocation is needed. BPF is retried
on the next helper/service restart; explicitly disabled monitoring stays disabled.
Launch reports working periodic fallback separately from scan failures.

Notifications increment a shared sequence counter, avoiding a bounded event
queue and its overflow. `eventLosses` is therefore zero; helper-context failures
are reported separately as `eventErrors`. Events coalesce for 100 ms. A full
scan also runs every 30 seconds, rebuilding watched directory identities and
covering newly discovered subtrees. There is no BPF pin or enforcement policy
left behind when the helper exits. The daemon retries exits after five seconds
and terminates a helper that has not reported for 120 seconds, allowing time
for the one-minute fallback interval and scanning.

The native helper resolves descendants relative to an open root descriptor
using component-by-component `openat` calls with `O_NOFOLLOW`. It rejects parent
traversal and compares mount IDs from `/proc/self/fdinfo` to reject nested mounts,
including bind mounts on the same filesystem. Failure to determine mount identity
is an error. This avoids the service's observed `openat2` failure without relaxing
its restrictions. The helper preserves
existing inode flags, applies `FS_APPEND_FL`, and reads the flag back. It skips
nonregular files and marks hard-linked regular files as degraded rather than
changing an inode potentially shared outside the tree. Scan limits are 128
directory levels and one million entries; exceeding them reports degradation.

This is asynchronous marking, not atomic creation-time enforcement. Concurrent
creation, rename, linking, or replacement can race a scan; periodic reconciliation
repairs coverage but cannot undo mutations during the gap. In fallback mode,
new files can remain unprotected for 60 seconds plus scanning time. Directory flags are
unchanged. Archiving, deletion, and rewrite operations on protected files can
fail; administrators can deliberately clear flags for maintenance. Privileged
administrators are outside this protection boundary.

## Validation

Inside the supplied build/test container:

```sh
node --test tests/nosh-session-monitor.test.cjs
make -C bpf/nosh_sessions CLANG=clang-14 loader
```

The release audit compiles this loader and the host bundle includes its embedded
BPF object. Installation, removal, and deployed-byte verification include the
helper. No separate runtime object download is needed.

For a privileged, disposable test container with BPF tracing and
`CAP_LINUX_IMMUTABLE`, mount a disposable writable directory on an attribute-capable
filesystem and run:

```sh
NOSH_SESSIONS_KERNEL_TEST=1 python3 bpf/nosh_sessions/tests/kernel.py \
  bpf/nosh_sessions/build/nosh-sessions-monitor /scratch
```

The test only clears flags on its own temporary fixtures during cleanup. It
checks prompt marking (before the periodic sweep), appends, destructive
operations, moved subtrees, symlinks, hard links, restart, and missing roots.
Separately exercise a real Codex session against a disposable session root,
confirm continuing JSONL writes and resume, and inspect degraded status on a
filesystem that rejects the attribute. These checks require supplied runtimes;
the deterministic tests do not establish kernel or Codex compatibility.

## Host verification after implementation

Rebuild/install on the host with Docker available and sudo access:

```sh
nosh install --rebuild-guard --enable-session-protection
cat /run/nosh-session-monitor.json
nosh
```

Expect `sessionMonitor.enabled: true`, `ok: true`, and `status: healthy`.
`mode` should be `bpf` when hooks work, otherwise `periodic` with a nonempty
`fallbackReason`. Periodic mode should produce the launch message
“BPF unavailable; append-only session scanning active every 60 seconds.”
Attribute/permission failures must still show degraded health. Confirm
`rootErrno: 0`, a nonzero `lastSuccessfulScan`, and increasing timestamps across
scans. Launch must no longer report management-socket permission errors.

For the disposable-tree kernel test, use the privileged test container described
above, with Python 3, libbpf, the compiled helper, and an attribute-capable scratch
mount already supplied. Run both modes (the periodic suite takes several minutes):

```sh
NOSH_SESSIONS_KERNEL_TEST=1 python3 bpf/nosh_sessions/tests/kernel.py \
  bpf/nosh_sessions/build/nosh-sessions-monitor /scratch
NOSH_SESSIONS_KERNEL_TEST=1 NOSH_SESSIONS_PERIODIC_TEST=1 \
  python3 bpf/nosh_sessions/tests/kernel.py \
  bpf/nosh_sessions/build/nosh-sessions-monitor /scratch
```

The native diagnostic option `--periodic-root PATH` exercises the same scan loop
without attempting BPF. The first test requires actual BPF mode; the second
requires periodic mode. Both check append protection, subsequent file marking,
missing-root recovery, restart, and cleanup. They do not install dependencies.

The descriptor traversal tests need only the existing C compiler and Python in
the implementation container (no BPF privileges):

```sh
python3 -B tests/nosh-session-traversal.test.py
node --test tests/nosh-session-monitor.test.cjs
python3 -B tests/nosh-codex-profile.test.py
```
