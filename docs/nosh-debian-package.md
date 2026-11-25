# Ubuntu Debian package

The package includes the base Dockerfile, Zig and Durdraw capability Dockerfiles,
their catalog and pinned installation inputs, and the composition helper.
These must be tracked in Git before packaging; new local untracked profiles are
not silently included. Rebuild/reinstall the package to update these sources.

The tracked CLI payload also includes the project image-build coordinator,
Rootless BuildKit and QEMU backends, audit helper, setup detection, and pinned
QEMU inputs. The package checks that these required sources are tracked before
staging. Optional backend prerequisites and QEMU guest preparation are separate
host steps; see [project container image outputs](nosh-image-build.md).

If `$HOME/notty` also exists, interactive `nosh` launches ask whether to use the
installed or development sources. Set `NOSH_HOME=/usr/lib/notty/nosh` or
`NOSH_HOME="$HOME/notty"` to choose explicitly. Child wizard commands inherit
that selection, and the privileged Guard remains independently installed.
Development image defaults use `nosh-dev...`; installed defaults use `nosh...`.

The first Nosh Debian artifact combines the host `nosh` CLI and Nosh Guard in
one locally built `notty-nosh` package. It targets Ubuntu 24.04 amd64 and is
qualified for the exact running kernel used during the build. Project workload
source, `.nosh/project.json`, Docker images, containers, review evidence, and
signing material are not package-owned.

Build from a normal Docker-authorized account:

```bash
./scripts/build-nosh-deb.sh --output-dir /absolute/private/output
```

Build from a reviewed commit. The packager admits only Git-tracked files and
fails if a required CLI/web setup source is not committed; untracked files never enter
the artifact.

The host wrapper first builds the existing Guard bundle against the read-only
host BTF. It then runs Debian packaging offline in a capability-free, read-only
container. During the build, Node, npm, compilers, and Debian package tools never
run on the host. The installed package carries a manifest-bound Node runtime for
Guard launchers and persistent-QEMU audit processes; npm remains unnecessary.
The output contains the `.deb`, a SHA-256 checksum, an SPDX 2.3 document, and a
build manifest binding the version, source revision, architecture, and kernel.

Review those files before installation, then install through apt so dependencies
and package lifecycle scripts are honored:

```bash
sudo apt install /absolute/private/output/notty-nosh_*.deb
```

The package refuses a different running kernel, missing kernel BTF, a non-amd64
host, or an unremoved legacy Guard bundle. Uninstall the legacy bundle without
purge first so `/etc/nosh-guard` and `/var/lib/nosh-guard` survive migration.
After a kernel update, build and install a fresh kernel-qualified package.

## Uninstall

For a checkout or packaged installation, start as the configured user:

```bash
nosh uninstall
```

The first confirmation removes only launchers, setup-owned user configuration,
and launcher configuration. It preserves policies, evidence,
signing state, Docker data, and every repository `.nosh` directory. A separate
confirmation removes Guard. For a Debian installation that phase delegates to
`apt remove notty-nosh`; direct `apt remove` has the same state-preserving
package behavior but cannot clean configuration in individual users' homes.

Automation can make the phases explicit:

```bash
nosh uninstall --user-only --yes
nosh uninstall --guard --yes
```

`--purge-config` removes Guard configuration and `--purge-state` permanently
removes `/var/lib/nosh-guard`, including evidence. These options never follow
from `--yes`; they must be written explicitly. Without them, package removal
preserves both configuration and state. A direct `apt purge notty-nosh` removes
package configuration but deliberately preserves evidence state; use
`nosh uninstall --guard --purge-state` for the separately confirmed state purge.

The initial artifact is checksummed but not repository-signed. Apt repository
publication, multi-distribution support, arm64, and portable cross-kernel builds
are later release work.
