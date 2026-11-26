# Build and restriction matrix

`scripts/test-profile-matrix.sh` is an opt-in integration suite for image
composition, build-network learning, runtime network policy, tool environment
policy, and signed external iptables gateway activation.

```sh
./scripts/test-profile-matrix.sh doctor
./scripts/test-profile-matrix.sh plan --seed 42
./scripts/test-profile-matrix.sh run --seed 42 --ref HEAD
```

The default runs Docker first, then QEMU. Each round covers base, Zig,
Durdraw, and Zig+Durdraw in seeded shuffled order, with an ordinary clean
build and a clean `build net learn --http-capture none` build for each.
QEMU replays the exact manifest. `--rounds N` repeats complete coverage;
randomness never removes a combination. Both environments test the selected
committed Git revision. Commit product changes before selecting them with
`--ref`; the live harness is copied separately and its hashes are recorded.

This is the reviewed Zig/Durdraw matrix, not an exhaustive matrix of the expanded
image-feature catalog. Its `base` case uses the legacy `local` development target
without either optional feature; it is not the lean RUN `base` target. Additional
catalog features do not change the seeded cases. Missing Zig or Durdraw entries
still block the run. Setup's DEV/BUILD/RUN compositions have separate tests.

The Docker pass builds a disposable privileged systemd test host with its
own Docker daemon. It receives a Git bundle and test helpers, without host
home directories, signing keys, Docker sockets, or writable host cgroup
mounts. It uses the native kernel and needs rootful local Docker, usable
private cgroup v2 delegation, BTF, eBPF, IPv6, and nested Docker support.
The QEMU pass uses the existing fresh Ubuntu guest and its own kernel.
Its prerequisites are documented in [Disposable QEMU tests](nosh-qemu.md).
Infrastructure containers are privileged test machinery, not a boundary for
executing hostile harness code.

The test host mounts separate disposable volumes at `/var/lib/docker` and
`/var/lib/containerd`. Docker 29's default image store puts snapshots in the
latter, so mounting only the former can cause nested overlay mount failures
([Docker storage documentation](https://docs.docker.com/engine/daemon/)).
Both volumes are removed during cleanup. Before installation, the test host
requires at least 64 GiB free on their backing filesystems.

Use `--backend docker` or `--backend qemu` to select one environment.
QEMU defaults to KVM; `--accel tcg` explicitly requests software emulation.
QEMU defaults to 4 GiB RAM; `--qemu-memory-mib N` overrides it. The disposable
Docker test host also has a 4 GiB memory limit. Each uses four CPUs.
`--timeout SECONDS` defaults to 7200 per build/scenario. The orchestrator
allows a longer aggregate deadline for the complete matrix. Container builds
need internet access; restriction probes use controlled local endpoints.

When invoking QEMU directly, the corresponding resource switches are
`--runtime-dir`, `--disk-gib`, and `--memory-mib`; the matrix prefixes these with
`--qemu-`. `--accel` and `--timeout` have the same names in both commands.

QEMU uses a 64 GiB virtual disk by default. Before startup it checks for enough
host space to back that disk plus 4 GiB for temporary files and 2 GiB for results;
budgets are added when paths share a filesystem (70 GiB by default). This is
a preflight budget, not a reservation or a guarantee against other disk users.
Use `--qemu-disk-gib N` to size the guest and `--qemu-runtime-dir /path` to place
temporary VM files on another filesystem; that directory must already exist.
`--output-dir /path` moves results and the downloaded base-image cache separately.
Diagnostic export failures still dispose of the VM and temporary disk.

## What is asserted

For every output image, runtime checks cross unapplied, read-only, and
implementation tool policy with unprofiled, learn, audit, and enforced
network behavior. No network profile means ordinary networking, not
`--network none`. Learning allows both endpoints. Audit records would-deny
decisions while permitting traffic. Scoped egress enforcement allows A and
denies B with complete matching kernel evidence and unchanged destination
request counts. Build evidence is checked separately and never used as a
runtime approval.

Tool reports come from synthetic history. The real review model creates a
digest-bound proposal, and installed Guard checks and applies it. The suite
probes workspace writes, protected configuration and credentials, immutable
policy/root filesystem, scratch, agent state, privileges, and control-socket
absence. History commands are never replayed. Tool classifications do not
enforce an executable allowlist. Zig compiles a small ELF file; generated
scratch binaries are not executed because guarded scratch is `noexec`.
Durdraw is checked headlessly.

After runtime cases, each image runs through a separate routed IPv4 gateway
without eBPF filtering. Real signed projection, approval, grant, verification,
diff, apply, and live status exercise the `gateway-iptables` backend. Probes
require upstream counts and actual drop counters, and check the NAT source.
A second fixture deliberately fails its real DNS service startup and must
retain quarantine. Tampered leaves and replayed grants must leave rules
unchanged. These literal IPv4 tests do not certify FQDN or IPv6 policy parity;
the test workload has no alternate network route.

## Results and cleanup

Results are private files under `.release-audit/profile-matrix/<run>/`:
the seed/case manifest, JSON report, readable summary, backend logs, image
identities, policy digests, profile evidence, network counts, gateway rules,
and cleanup receipts. `--output-dir PATH` selects another report root.
Private test signing keys are removed and excluded from exported evidence.

The original terminal shows each backend stage and matrix check as it starts
and finishes, including status and elapsed time. Build and provisioning output
stays in the log files. At completion, the terminal and `summary.txt` list all
failed or blocked checks in execution order, outcome counts, and direct absolute
paths to the exported local logs. Each failure includes the last 20 log lines
(at most 4 KiB); shortened excerpts are marked as truncated. Displayed excerpts
omit terminal control sequences; the complete original logs remain unchanged.

QEMU failures are summarized from `guest-failure/` as well as normal `guest/`
exports, so reading a chain of wrapper logs is unnecessary. When guest evidence
could not be exported, the summary shows available backend-stage diagnostics
and identifies missing evidence. Export and cleanup problems are listed
separately from the original test failure. The JSON report retains the original
backend error and adds `failures`, `counts` (when worker results are available),
`evidenceReports`, and `diagnosticErrors`. Worker checks also record relative
`log` paths and command `exitCode` values when available.

Exit codes are `0` for complete success, `1` for failure, `2` for missing
prerequisites, and `130` for interruption. Missing capabilities never count
as passing skips. Failed build teardown or unverified scenario cleanup stops
that environment; the other selected environment can still run. Cleanup
removes only owned resources. Reports survive disposal of containers and VMs.

This suite is separate from the release gate and does not claim standalone
ingress enforcement. Deterministic orchestration tests are included in the
container-only test suite. Run `./scripts/release-audit.sh` for the normal
baseline. Live Docker, KVM, and TCG validation require a capable test host;
syntax checks and simulated orchestration are not live enforcement evidence.
