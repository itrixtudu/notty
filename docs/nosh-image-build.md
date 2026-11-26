# Project container image outputs

`nosh image build` exports a project Dockerfile as an OCI or Docker archive using
Rootless BuildKit or a disposable QEMU guest. Configure it in `nosh setup` under
**Build / CI → Container image output**. Existing Nosh environment-image builds,
BUILD commands, and BuildKit network profiling retain their existing workflows.

This first interface builds one Dockerfile for the native Linux architecture.
Dockerfile, Dockerignore, Compose, and Bake discovery provides suggestions;
Compose and Bake files are not executed. There is no automatic import, push,
deployment, or image execution, and builders receive no host Docker socket.

## Configure and build

1. Open `nosh setup` in the project and select **Build / CI**.
2. Enable **Build an OCI or Docker archive**. Choose a context relative to the
   workspace and a Dockerfile relative to that context. Optionally set a target
   stage, tag, archive format, and native platform.
3. Select **Auto**, **Rootless BuildKit**, or **Disposable QEMU**, then use
   **Check backends** to see prerequisites. Auto prefers rootless when host
   policy permits it, then tries QEMU availability. An explicitly selected
   backend never falls back, and an executing build is never retried with less
   isolation after failure.
4. Review networking and resource limits, save, then choose **Build** or run:

```sh
nosh image doctor
nosh image build
```

With container image output enabled, `nosh setup build build` invokes this same
archive build. The ordinary BUILD mode, execution image, and command do not
control this output. Disable the output to resume the ordinary BUILD action.

The optional `.nosh/setup.json` field `workloads.build.containerImage` contains
the project request: `enabled`, `backend`, `context`, `dockerfile`, `target`,
`format`, `tag`, `platform`, `maxSeconds`, `network`, and `limits`. Saving it does
not grant host authority. Dockerignore rules apply to the bounded source
snapshot; escaping symlinks, hardlinks, and special files are rejected. The
builder receives the captured context, not a writable workspace mount.

## Host policy and resource limits

Use `nosh setup` → **Host setup** to set `host.containerBuildPolicy`. It lives
in the private repository profile at
`${XDG_CONFIG_HOME:-$HOME/.config}/nosh/repositories/<workspace-key>/profile.json`,
with a separate host-side workspace binding. It is not read from project files.
Portable project settings cannot weaken this policy.

`allowedBackends` controls which builders may run. `minIsolation: shared-kernel`
permits rootless execution; `minIsolation: qemu` requires a guest kernel boundary
even when the project requests Auto. `allowUnrestrictedNetwork` controls
project-build network authorization. The policy also sets duration and resource
ceilings, plus `qemuPreparedImage` and `qemuAccel` for QEMU. Requests exceeding a
ceiling fail instead of silently changing the requested build.

The initial defaults allow both backends, require at least shared-kernel
isolation, and keep project builds offline. Default project limits and host
ceilings are:

| Setting | Default |
| --- | --- |
| `maxSeconds` | 1,800 seconds |
| `limits.cpus` | 4 CPU equivalents |
| `limits.memoryBytes` | 4 GiB |
| `limits.pids` | 1,024 processes/tasks |
| `limits.scratchBytes` | 64 GiB |
| `limits.contextBytes` | 2 GiB |
| `limits.artifactBytes` | 8 GiB |
| `limits.logBytes` | 64 MiB |

Both backends require a nonroot Linux operator and a working user systemd
manager with cgroup v2 CPU, memory, and process controls. Audit records use a
root-owned system Node executable or the installed Nosh Guard bundle's runtime.
The worker runs in a
verified resource scope with swap disabled. Scratch storage is bounded, and
context, archive, log, and duration ceilings are enforced separately. A missing
control makes the backend unavailable; it does not enable a weaker fallback.

An operator launch records the resolved backend, host-policy revision and
digest, request digest, source identity, and captured-context digest. Private
request records are frozen before backend execution. This is an operator-owned
CLI; an agent request service and reusable agent approval grants are not part of
this interface. Processes running with the operator's host account remain
within that account's trust boundary.

## Backend prerequisites

### Suggested host packages

Run `nosh install --dry-run --workdir /path/to/project` to review requirements
without starting installation. The report groups dependencies by functionality:

| Group | What it enables |
| --- | --- |
| Core Nosh installation | Docker/Buildx, Guard and user launchers; required checks remain blocking. |
| Shared image-build isolation | CPU, memory and process containment, plus audit logging, for both builders. |
| Rootless image builds | Standalone BuildKit, user namespaces and bounded FUSE scratch storage; optional `slirp4netns` provides network support. |
| QEMU | Guest execution and image building. VM workspace sharing needs Rust `virtiofsd`; image builds instead need a validated prepared guest. |
| Image import | Docker archive import; Skopeo additionally enables OCI import. Import tools are independent of build readiness. |
| Bash shell integration | Optional `bash-completion` loader for the system-wide, Git-tagged completion offered during installation. |

For example, a host with working Docker CE but missing the standalone BuildKit
pair and FUSE storage support shows:

```text
Rootless image builds: unavailable
  Missing tools: buildkitd, buildctl, fuse2fs
  Suggested packages for full functionality:
  Suggested packages: fuse2fs
  Run manually: sudo apt-get --no-remove install fuse2fs
  Standalone BuildKit ... (linux/amd64)
  [copyable download, checksum verification, and binary installation commands]
  Host setting: sudoedit /etc/fuse.conf; uncomment user_allow_other.

QEMU: partially available (static checks)
  VM runtime prerequisites: host tools found; mapping-feature check deferred
  Image-build prerequisites: unavailable
  Guest preparation is separate from host packages.
  After host prerequisites are met, run manually: nosh image prepare qemu --workdir /path/to/project
```

The package command includes only missing executables; tools already provided
by Docker CE or another installation are reused. Shared packages, such as
`uidmap` for both ID-mapping commands, appear once per command. A missing tool
whose provider is already installed produces a package-integrity diagnostic.
Nosh does not suggest replacing Docker CE with Ubuntu's Docker packages or use
Buildx as a replacement for standalone BuildKit.

APT suggestions are supported for Ubuntu and Debian and require a successful,
time-limited `apt-get --simulate --no-remove` check. Simulation uses local
package metadata only: no `apt update`, installation, or download is performed.
Conflicts, package removals, Docker-family changes, unavailable APT, and simulation
failures are reported without an unverified installation command. Other
distributions receive the missing tool names instead of guessed package commands.

The host BuildKit recipe currently pins v0.35.0, independently of the QEMU guest
image pin, with verified upstream checksums for Linux amd64 and arm64. It extracts
and installs only the matched `buildkitd`/`buildctl` pair under `/usr/local/bin`;
it does not replace `runc` or start a daemon. Unsupported platforms receive the
official release page and a request to provide matching tools. Recipe checksums
come from the [upstream release assets](https://github.com/moby/buildkit/releases/expanded_assets/v0.35.0).

Interactive installation asks before showing optional setup instructions, then
offers **Recheck** or **Continue**. Accepting the prompt only displays instructions.
Dry runs and unattended runs print them without prompting. Core prerequisites
remain mandatory; optional groups can remain unavailable. FUSE settings,
subordinate IDs, KVM access or explicit TCG selection, and guest preparation
remain separate manual steps. Package installation alone does not prove that
kernel or guest prerequisites are ready; recheck with `nosh image doctor` as your
normal host user. Optional networking still needs host policy permission.

### Runtime checks

Rootless BuildKit shares the host kernel. It requires working user namespaces,
subordinate UID/GID ranges of at least 65,536, `newuidmap`, `newgidmap`,
`rootlesskit`, `buildkitd`, `buildctl`, `runc`, and `bwrap`. Bounded scratch uses
`mkfs.ext4`, `fuse2fs`, a working `/dev/fuse`, and `fusermount3` or `fusermount`.
The host must permit `user_allow_other` in `/etc/fuse.conf`; the mount stays
inside private per-build state. `/run/user/<uid>` must be private and usable.
Unrestricted networking additionally requires `slirp4netns`.

Each rootless build starts its own daemon, namespaces, socket, and fixed-size
ext4 filesystem. The native snapshotter and process sandbox stay enabled. A
read-only system view and explicit source snapshot keep the builder separate
from the operator's home, credentials, and host daemon sockets. `doctor` probes
the namespace combination because kernel, AppArmor, or seccomp policy can block
it even when every executable exists.

QEMU requires an x86-64 Linux host, `qemu-system-x86_64`, `qemu-img`,
`cloud-localds`, OpenSSH client tools, and Git. KVM is the default and requires
access to `/dev/kvm`; set host policy `qemuAccel: tcg` explicitly to use software
emulation. The backend needs at least 1 GiB memory, 8 GiB scratch, and 64
processes. Prepare its pinned guest before the first build:

```sh
nosh image prepare qemu
```

This explicit operator command authorizes the pinned provisioning downloads
independently of `allowUnrestrictedNetwork`. QEMU must still be permitted by host
policy, and resource ceilings still apply. It downloads the checksum-pinned
Ubuntu base, installs pinned packages, and caches the digest-pinned builder.
Ordinary offline builds do not provision or download these prerequisites.
See [QEMU image builds](nosh-image-build-qemu.md) for prepared-image storage,
verification, and guest lifecycle details.

Only native `linux/amd64` and `linux/arm64` are accepted by the common interface;
rootless availability follows the host architecture. QEMU currently supports
native `linux/amd64` only. Cross-platform builds, binfmt installation, and
multi-platform exports are not enabled.

## Networking

`network: none` is the default and blocks the entire builder's outbound network,
including base-image and external Dockerfile-frontend retrieval. This is stricter
than disabling networking only for Dockerfile `RUN` instructions. A `FROM
scratch` Dockerfile can build from local context; an unavailable registry base
causes an offline build to fail.

`network: unrestricted` requires both that project selection and
`allowUnrestrictedNetwork: true` in the private host policy. It permits registry
and build traffic without endpoint filtering. Restricted endpoint allowlists,
Guard network enforcement, and network-profile collection are not supported by
these archive backends. Existing [build profiling](nosh-build-profiling.md)
remains the separate workflow for network evidence.

## Results, cancellation, and import

The CLI prints a build ID. Inspect or cancel it with:

```sh
nosh image status BUILD_ID
nosh image logs BUILD_ID
nosh image cancel BUILD_ID
```

Successful output appears in `artifacts/build-<id>/` as `image.oci.tar` or
`image.docker.tar`, together with `build.log`, `manifest.json`, and `SHA256SUMS`.
The archive is validated before acceptance. The authoritative retained files
and append-only signed lifecycle ledger live under
`${XDG_STATE_HOME:-$HOME/.local/state}/nosh/image-build/runs/<id>/`; workspace
copies do not authorize import. Lifecycle records describe build decisions and
results, not complete network activity. As with other user-owned ledgers, the
host account can delete retained state or roll it back to an earlier prefix.

Cancellation, deadline expiry, and failures stop the worker resource scope and
remove disposable backend state. If cleanup cannot be verified, recovery state
is retained and import is refused. Logs and manifests remain available for
diagnosis.

To import a successful archive, run a separate interactive operator action:

```sh
nosh image import BUILD_ID
# For an OCI archive needing a destination tag:
nosh image import BUILD_ID --tag my-project:dev
```

Import requires a terminal and typing `import`; there is no automatic yes flag.
It revalidates the retained archive and digest, then uses a local Docker Unix
socket. Docker archives use `docker load` and retain their archive tags. OCI
archives require `skopeo`; supply `--tag` when the archive has no single tag.
Import never starts the resulting image.
