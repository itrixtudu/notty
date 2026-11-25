# Disposable QEMU tests

The optional QEMU harness exercises Notty and Nosh Guard in a fresh Ubuntu
24.04 LTS amd64 guest. It uses the existing container builds and installer;
it does not change daily Nosh startup, enable bubblewrap, or replace release
approval checks.

Run the harness from a Linux x86-64 host as a regular user. Install Python 3,
Git, OpenSSH client tools (`ssh`, `scp`, `ssh-keygen`), `qemu-img`,
`qemu-system-x86_64`, and `cloud-localds`. On Ubuntu, the QEMU and cloud-init
tools are supplied by `qemu-system-x86`, `qemu-utils`, and `cloud-image-utils`.
KVM requires hardware virtualization and access to `/dev/kvm`; the harness
does not change device permissions or elevate QEMU. The host does not need
Node.js, npm, or Docker. Docker and Buildx run inside the guest, and all
package-manager commands for the project run inside guest containers.

The host downloads the pinned Ubuntu image; the guest needs outbound access
to download packages and the dependencies used by the existing container
builds. This is an integration test environment, not an offline build.

## Run a suite

For seeded image composition, network/tool restrictions, and signed iptables
gateway tests, use the [profile matrix runner](nosh-profile-matrix.md). It
replays its Docker manifest through `--suite matrix --matrix-manifest PATH`
without requiring an upgrade baseline.

Run `./scripts/qemu-test.sh` without arguments for a quick start and host
prerequisite check. This performs the same checks as `doctor`; starting a VM
requires the explicit `run` command. Use `--help` for all options and examples.

```bash
# Check host dependencies and KVM availability.
./scripts/qemu-test.sh doctor

# Clean install and terminal smoke checks.
./scripts/qemu-test.sh run --suite smoke --ref HEAD --accel kvm

# Include enforcement and lifecycle checks against a chosen prior revision.
./scripts/qemu-test.sh run --suite full --ref HEAD \
  --baseline-ref <previous-commit> --accel kvm

# Explicit software emulation for hosts without KVM.
./scripts/qemu-test.sh run --suite smoke --ref HEAD --accel tcg
```

Each run prints its report path at startup and a copyable `tail -n 80 -F`
command as boot or a guest test stage starts. Run the printed command in
another terminal to watch live output. The commands use that run's exact
paths, including custom temporary and output directories. If the log has not
appeared yet, `tail -F` waits for it. Ctrl+C in the viewing terminal stops only
the viewer. Boot logs live in the temporary runtime directory during the run
and are copied into the report directory when it finishes.
Failed or timed-out commands that write to a stage log include its path in
the error message and report.
Stages print their start, completion status, and elapsed time. Matrix runs also
forward individual check progress without streaming raw build output. When
invoked through `test-profile-matrix.sh`, the parent runner summarizes exported
check failures with short excerpts and host-local log paths; see
[matrix results](nosh-profile-matrix.md#results-and-cleanup).

`--ref` and `--baseline-ref` select committed Git revisions. Local edits and
untracked files are not part of either guest checkout: commit the changes you
intend to test first. The selected commits and reachable Git tags travel to
the guest in a Git bundle, without copying the host home directory or Git
credentials. The harness scripts themselves are transferred from the current
workspace separately, and their hashes are recorded with the source commits.
The full suite requires an explicit, compatible baseline revision at a
different commit, containing the Guard build and installation interfaces
exercised by the harness.

| Option | Default | Meaning |
| --- | --- | --- |
| `--suite` | `smoke` | `smoke`, `full`, or `matrix` |
| `--matrix-manifest` | none | Seeded case manifest; required by `run --suite matrix`, rejected with other suites |
| `--ref` | `HEAD` | Candidate Git revision |
| `--baseline-ref` | none | Prior Git revision; required by `full` |
| `--accel` | `kvm` | `kvm` or explicit `tcg`; no automatic fallback |
| `--cpus` | `4` | Guest virtual CPUs |
| `--memory-mib` | `4096` | Guest RAM in MiB |
| `--disk-gib` | `64` | Sparse guest disk capacity in GiB |
| `--runtime-dir` | System temporary directory | Existing directory for disposable VM disks and keys |
| `--boot-timeout` | `600` for KVM, `1800` for TCG | Boot/provisioning deadline in seconds |
| `--timeout` | `7200` | Per-stage command deadline in seconds |
| `--output-dir` | `.release-audit/qemu` | Reports and run artifacts |

Before creating a VM, the harness checks host free space: the full virtual
disk capacity plus 4 GiB on the runtime filesystem, and 2 GiB on the output
filesystem. The full suite budgets a second disk for its rollback checkpoint.
Budgets are combined for paths on the same filesystem (70 GiB for the default
smoke/matrix run, 134 GiB for full). These checks do not reserve space against
other processes. Diagnostic export errors still trigger runtime cleanup.

TCG can be substantially slower than KVM. Increase the explicit timeouts when
needed; an expired deadline is a failed or blocked run, never a passing skip.
Missing host tools, unavailable acceleration, failed provisioning, or missing
guest kernel/eBPF prerequisites must be resolved before treating a VM run as
validation.

## What the suites exercise

The smoke suite boots the guest, records its prerequisites, builds a Guard
host bundle inside Docker against the guest's BTF, and installs it with deep
verification. It starts Nosh and checks terminal creation, input, output,
resize, and close over both HTTP and SSE. After requesting terminal
termination, it waits up to 15 seconds for the terminal to disappear from the
session list. A terminal that remains listed fails the check. The harness
collects evidence, including the server log when smoke checks fail, and
disposes of the guest after the run.

The full suite adds profile building and the scoped network learn, audit,
and enforce lifecycle. Two guest-local literal-IP endpoints provide a
controlled test: both are reachable while learning, audit records the
disallowed endpoint while allowing traffic, and enforcement permits the
approved endpoint while denying the other with matching Guard evidence.
Temporary test keys exercise approval and activation. Full standalone
`enforce` is separately expected to reject admission with
`GUARD_STANDALONE_INGRESS_UNAVAILABLE`, as documented in
[Nosh Guard](nosh-guard.md); a scoped egress test must not be presented as
proof of full standalone ingress enforcement.

Lifecycle checks cover daemon restart, guest reboot, installation of the
baseline, upgrade to the candidate, rollback to a powered-off VM checkpoint,
uninstall, and explicit purge. The checkpoint is taken before introducing
test signing keys. Restoring it validates guest recovery; it does not claim
that the product provides an installer downgrade command.

Project checks reuse the existing container audit path. Results from
development commits remain development evidence and do not become release
certification. Live KVM full and TCG smoke runs are required before declaring
the VM feature validated; offline harness tests alone cannot establish
kernel, Docker, eBPF, or terminal integration behavior.

## Isolation and evidence

The manifest selects a dated, checksum-verified cloud image. Each run writes
to its own qcow2 overlay; the reusable base image is not booted with writable
storage. QEMU uses user-mode networking with both IPv4 and IPv6 explicitly
enabled and loopback-only SSH forwarding. IPv4 supplies guest DHCP, DNS, and
SSH access; specifying only `ipv6=on` disables IPv4 in QEMU.
The host does not share directories, Docker sockets, SSH agents, provider
credentials, or release-signing keys with the guest. User-mode networking
still provides the outbound connectivity needed by provisioning and builds.

SSH keys are generated for the run. The client private key remains in the
host's private runtime directory; the guest host key is pinned independently
so a forwarded-port collision cannot connect the harness to another guest.
The per-run rollback checkpoint includes the guest's SSH host identity but
predates test signing keys. Those signing keys are created only for the
relevant guest checks. No private keys belong in the reusable base image,
exported reports, or console logs. Interruptions and timeouts must clean up
only processes and files owned by the current run. The harness exports
diagnostic evidence before removing writable disks, temporary keys, and
runtime sockets.

Each run writes `report.json` in
`.release-audit/qemu/<UTCtimestamp>-<pid>/` (or the chosen output directory).
Keep it with the stage logs, exported `guest/` and `guest-cleanup/` results,
`serial.log`, and `qemu.log` when reviewing a result. Together they record
candidate and baseline commits, image and artifact hashes, the guest kernel and
architecture, cgroup/BTF capabilities, Docker/QEMU versions, actual
acceleration, and individual outcomes. Interrupted or failed runs attempt
to export available guest results to `guest-failure/` before disposal.

`doctor` reports `ready` or `blocked`. Run reports use `passed`, `failed`, or
`blocked`; the corresponding exit codes are `0`, `1`, and `2` (`130` for
interruption). A missing prerequisite is not evidence of passing the
remaining checks. Reports and diagnostic logs remain after the private
runtime directory, overlays, checkpoints, and keys are removed. The verified
base image is retained read-only in the shared
`${XDG_CACHE_HOME:-$HOME/.cache}/nosh/qemu/<sha256>.qcow2` cache, also used by
persistent sessions. Different output directories reuse the same cached image.
An explicit workspace refresh preserves VM disks, results, and shared caches;
see [refresh and recovery](nosh-refresh.md).

A live KVM smoke run passed on 2026-09-30 for candidate commit
`80686a3ad7b2ac69b763a42875e1b524166a378b`, using the workspace harness recorded
in run `20260930T174037Z-518273`. All 12 stages passed, including guest
provisioning, installation, HTTP/SSE terminal checks, uninstall preservation,
explicit purge, evidence export, and shutdown. The saved evidence is under
`.release-audit/qemu/20260930T174037Z-518273/` on the test host.
KVM full and TCG smoke validation remain outstanding.

Blocked runs print the reason and, for missing host tools, the relevant
Debian/Ubuntu package command. For example, missing `cloud-localds` requires
`sudo apt-get install cloud-image-utils`. After installing it, rerun the same
suite command; QEMU itself still runs as your regular user.

The deterministic harness tests are included in the repository's container
test suite. Run the normal Docker-backed `./scripts/release-audit.sh` baseline; never
run `npm`, `npx`, or `npm exec` on the host. The QEMU suites remain opt-in and
are not added to the regular release gate.

## Refresh the pinned guest

[The manifest](../config/qemu-test.json) pins the 20260926 Noble amd64 cloud
image by SHA-256 and the `20260928T000000Z` Ubuntu package snapshot. The image
hash comes from the dated official
[SHA256SUMS](https://cloud-images.ubuntu.com/noble/20260926/SHA256SUMS).
Docker and Buildx versions come from that snapshot's
[noble-updates/universe package index](https://snapshot.ubuntu.com/ubuntu/20260928T000000Z/dists/noble-updates/universe/binary-amd64/Packages.xz);
`libbpf1` comes from
[noble/main](https://snapshot.ubuntu.com/ubuntu/20260928T000000Z/dists/noble/main/binary-amd64/Packages.xz),
and the remaining direct package versions come from
[noble-updates/main](https://snapshot.ubuntu.com/ubuntu/20260928T000000Z/dists/noble-updates/main/binary-amd64/Packages.xz).
Dependencies resolve within the same fixed archive snapshot. Ubuntu describes
the timestamp and retention behavior in its
[snapshot service documentation](https://snapshot.ubuntu.com/).

To refresh the guest, select a dated official image, verify its published
SHA-256, and choose an archive snapshot at least as recent as the image.
Resolve every direct package's exact version from that snapshot, retaining
the distribution's archive signature verification. Commit the image and
package pins together, then run KVM full and TCG smoke suites and review the
changed kernel/BTF and Docker evidence. Do not substitute a moving `current`
URL, remove checksum verification, or fall back to the latest archive after
a failed download. Dated images can be removed upstream; retain a verified
cache or explicitly refresh the manifest when that happens.

## Persistent Codex sessions

The disposable `qemu-test.sh` harness still uses isolated guest state. For daily
Codex work, select the persistent QEMU backend with `nosh --qemu` (or invoke
`./scripts/nosh.sh --qemu` before installing the `nosh` command):

```sh
nosh --qemu
nosh --qemu attach
nosh --qemu status
nosh --qemu stop
nosh --qemu reset
```

The session name defaults to `<workspace-directory>-qemu`, for example
`notty-qemu` from `~/notty`. Run lifecycle commands from the same directory, or
select the workspace with `--workdir PATH`. Use `--name NAME` to override the
default or access an existing named session, including the former `codex` default.

`scripts/nosh-qemu.sh` remains the direct backend entrypoint.
With no command, the launcher defaults to `start`, like `nosh`. `start` attaches
to an already-running session; otherwise it provisions the pinned guest and
builds its Nosh Docker image once. It opens `/bin/bash` in the container.
For the host audit broker, collector, and query commands, an installed Nosh
package uses the Node runtime from the current manifest-bound Guard release; it
does not require `node` on the host `PATH`. A source checkout without a verified
Guard installation uses `node` from `PATH` as a development fallback.
Run `codex resume` there. Exiting that shell
leaves the VM running; `stop` stops the container and shuts down the VM. Use
`start --detach` to start without entering the shell. Startup prints a live log
command; `serial.log`, `install.log`, and `virtiofs.log` are beside `session.log`.
The default storage is `${XDG_STATE_HOME:-$HOME/.local/state}/nosh/qemu/NAME`.
`--accel tcg` explicitly selects software emulation; KVM is the default.

The workspace defaults to the current directory; use `--workdir PATH` to override
it. The host workspace retains its absolute path in both the guest and container.
The selected `${CODEX_HOME:-$HOME/.codex}` is exported read/write and mounted as
the inner container's Codex home. The inner container uses its image's own home
and `.bashrc`. No Codex state copy or configuration snapshot is created on the
host or VM disk.

```sh
nosh --qemu start --name editable-skills \
  --agent-skills rw
```

The version 3 manifest binds mount identities, not file contents. Login, token
refresh, and settings changes write directly to the host profile. External
`.agents/skills` directories retain their explicit skills access preference.
Replacing a mounted directory requires recreating the VM; editing files does not.
The host BPF monitor marks session files append-only asynchronously. An unavailable
or degraded monitor produces a warning without blocking startup.

Every Nosh Codex workload holds a shared profile lease. Host Codex and other
Nosh workloads may use the same profile concurrently. Symlinked
resource paths, hard-linked inputs and workspace/state overlap are rejected.
Append-only source-log enforcement is unavailable in Stage 1 and is not implied
by read-only inputs or the separate audit ledger.

The VM disk retains Docker installations/images and can be restarted. `reset`
requires a stopped session and deletes only its managed VM files; it never
rolls back host history or the workspace. A named session records its workspace,
profile and access modes. To change those, stop and reset that VM or choose a
new name. Reset requires rebuilding the guest image. Do not copy session disks
as a way to snapshot Codex history: history lives on the host.

Host prerequisites add a current Rust `virtiofsd` with `--uid-map`, `--gid-map`,
`--translate-uid`, `--translate-gid`, `--readonly`, namespace sandboxing and cache
controls. Guest Docker root requests map to the host caller; file ownership
remains the caller’s UID/GID. Rootless user namespaces
must work on the host. Each export has its own daemon, with matching host/guest
UID/GID mapping and QEMU shared memory. See the
[virtiofsd documentation](https://gitlab.com/virtio-fs/virtiofsd/-/blob/main/README.md)
for host packaging and rootless configuration. The launcher does not fall back
to privileged daemons or disable the namespace sandbox.

The same unconditional input protection applies to ordinary Docker, setup and
Guard launches. Resource flags only configure permitted optional assets; they
cannot enable writable credentials or profile configuration.

### Host-witnessed audit ledger

Every persistent-VM start creates a new audit run. A host-side broker keeps its
ledger, signing key, and private Codex transcript cursor below
`${XDG_STATE_HOME:-$HOME/.local/state}/nosh/qemu/.audit`, outside every virtiofs
export and outside the VM reset directory. The authenticated SSH connection
forwards one mode-0600 Unix socket into the guest. The launcher mounts only that
socket into the managed Docker container at `/run/nosh-audit.sock` and fixes the
run ID and canonical workspace key in its environment. The guest receives no
ledger path, signing key, management socket, or capability for another run.

Startup waits for the broker and for the transcript collector's durable readiness
record before booting the workload. A broker, collector, or SSH tunnel exit fails
the session closed. A guest watchdog also stops the nested container and powers off
the VM when the forwarded capability becomes unreachable, including after an
abrupt host-supervisor exit. Normal stop and failure paths stop the live collector,
perform one final transcript scan while the broker is available, and then append
the terminal session event. A failed final scan records `source.discontinuity`
where possible and leaves the session failed. VM reset removes managed guest files
but retains the host audit ledger.

Query the current run live or after VM shutdown with the regular audit interface:

```sh
nosh --qemu audit status --workdir "$PWD"
nosh --qemu audit view --workdir "$PWD" --limit 100
nosh --qemu audit follow --workdir "$PWD"
nosh --qemu audit verify --workdir "$PWD" --full
nosh --qemu audit export --workdir "$PWD" --full \
  --output /private/new-qemu-audit-export
```

The private registry binds discovery to the current canonical path, workspace
hash, and device/inode identity. A live query also checks the broker's returned
run and workspace. Offline queries verify the retained binding, hash chain, and
signed checkpoints before returning data. `nosh audit` selects this path
automatically when `.nosh/project.json` contains only the QEMU environment. For a
project configured for both environments, the unqualified command selects Guard;
use `nosh --qemu audit` for the VM ledger. With no live broker, `follow` drains all
retained pages and exits after it catches up.

The host ledger is append-only and tamper-evident; the mounted Codex session JSONL
files remain writable source data. A guest holding the run capability can query
and submit events for that run, but those records are signed as
`runner-untrusted`; it cannot claim host-reserved source or event namespaces or
the server-derived producer trust class. It also cannot access the ledger
filesystem or signing key, rewrite accepted records, or select another project's
run. The signing chain detects retained-ledger changes. The host account
that owns the state, and host root, remain inside the trust boundary and can delete
evidence or roll a retained ledger back to an older signed prefix. Independently
retain the expected signing key ID and final head hash with each verified export
when detection of deletion or rollback across host compromise matters.

Persistent QEMU does not yet have a Guard DNS/L4/HTTP evidence importer. Each run
therefore records `network.capture.incomplete` with no observed layers, the
missing DNS, L4, HTTP request/response and body-hash layers, and reason
`qemu-network-sensor-not-configured`. Do not interpret the QEMU ledger as complete
network-request evidence until a host-observed sensor is configured.

### Persistence validation

Deterministic policy, identity, lifecycle and layout tests run with the normal
container test suite. The real opt-in VM test uses a synthetic profile and
workspace, never personal Codex history:

Before running it on the host, verify that the pinned guest image is already in
the configured cache and that the guest has the required tools and local Docker
images. The existing QEMU provisioning path can download a missing cloud image
and its cloud-init bootstrap can run `apt-get update` and install guest packages.
Inspect and approve any provisioning commands separately on the host; a passing
host `doctor` check does not establish that guest provisioning is complete. Do
not invoke the live test to acquire missing dependencies automatically. No image
download, package installation, or live VM launch was performed during this
implementation session.

```sh
python3 -B scripts/qemu/codex-persistence.py --accel kvm
python3 -B scripts/qemu/codex-persistence.py --accel tcg
```

It checks host → guest → Docker writes, session/archive files, symlinks, atomic
renames, fsync, file locking, SQLite WAL/mmap, read-only credentials/resources,
writable opt-ins, shared host leases, VM restart and reset persistence.
Failed fixtures/logs are retained for inspection. These live KVM/TCG checks must
run on a provisioned host; they were not executed in the implementation
container, which lacks QEMU, virtiofsd, SSH and Docker.
