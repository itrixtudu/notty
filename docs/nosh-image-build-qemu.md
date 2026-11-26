# QEMU container image builds

The QEMU image backend uses a fresh guest disk for every build and copies a
bounded project snapshot into the guest. It does not attach the persistent Nosh
VM, mount the workspace with virtiofs, or connect to a host Docker daemon.

Prepare the guest explicitly with `nosh image prepare qemu` before
selecting this backend. Preparation downloads the checksum-pinned Ubuntu cloud
image, installs the pinned guest packages, and caches the digest-pinned BuildKit
image. This explicit operator action authorizes those pinned provisioning
downloads independently of the host policy's `allowUnrestrictedNetwork`, which
governs project builds. It requires outbound network access and QEMU permission
in host policy. See [project container image outputs](nosh-image-build.md) for
the shared policy, resource limits, and operator commands.
Preparation publishes a read-only, self-contained qcow2 image and a descriptor
under `$XDG_STATE_HOME/nosh/image-build/qemu/` (defaulting to
`~/.local/state/nosh/image-build/qemu/`). The private host policy's
`qemuPreparedImage` can point to another descriptor; it does not accept arbitrary
unverified VM disks. Changing the pinned guest manifest or BuildKit digest
requires preparation again.

Builds never provision packages or pull the builder image. They verify the
prepared disk's checksum, create a disposable overlay, and generate new SSH
identities. KVM is the default. Set the host policy's `qemuAccel` to `tcg` to
request software emulation explicitly; acceleration never falls back silently.
The current backend supports Linux x86-64 hosts and `linux/amd64` output only.

Offline networking uses QEMU's `restrict=on` outside the guest and a disconnected
builder container inside it. This blocks base-image retrieval as well as build
commands. `FROM scratch` builds need no registry access; other Dockerfiles fail
if their inputs are unavailable offline. Explicitly authorized unrestricted
networking permits registry retrieval and build traffic. Neither mode exposes a
host Docker socket. Restricted endpoint allowlists are not supported yet.

The requested memory ceiling reserves 512 MiB for QEMU's host overhead and needs
at least 1 GiB total. The guest disk includes the prepared operating system and
needs at least 8 GiB; the builder needs a process ceiling of at least 64. CPU,
memory, process, disk, time, output, and log limits remain mandatory. A guest
failure, cancellation, or rejected artifact disposes of the writable disk and
SSH keys. The outer supervisor also removes private runtime state when the
worker is terminated by its resource scope.

Only the fixed output archive leaves the guest. Transfer is bounded, and its
host-computed digest must match the guest's digest before the common artifact
validator accepts it. The result remains an inert archive until a separate
operator import action. Host import never starts the image.

Run the deterministic Python boundary tests inside the existing development or
test container with `python3 -B tests/nosh-image-build-qemu.test.py`. The normal
container test suite runs their Node wrapper. These tests cover command and
transport boundaries, snapshot escapes, artifact identity, and cleanup; they do
not establish live KVM, TCG, cloud-init, BuildKit, or network behavior. Live tests
need the QEMU/OpenSSH/cloud-init host prerequisites documented in
[the QEMU harness guide](nosh-qemu.md), the prepared image, and the build
coordinator's delegated resource scope.
