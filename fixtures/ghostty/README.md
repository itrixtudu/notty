# Pinned Ghostty acceptance fixture

This fixture builds Ghostty using a Nosh development image and then runs the
application and a terminal child command in a separate runtime image. The
headless check is **unmanaged Docker QA**, not a Guard network-enforcement test.

`source.json` pins the Ghostty commit, Zig version, and Node image digest. The
selected commit uses Zig 0.16.0, Blueprint 0.16, and libadwaita 1.5 or newer.
Debian bookworm does not provide the required GTK stack; these fixture images use
Debian trixie. The selected commit precedes Ghostty's Blueprint 0.20 requirement.
The default `zig` feature is 0.16.0; `zig-0-17` is a separate incompatible choice.

## Build and run

Run the following on a host with Docker, from the Nosh repository. All package
installation and compilation take place inside Docker. The example checkout
path must be a new directory.

```bash
fixture_dir="$PWD/fixtures/ghostty"
ghostty_dir="$HOME/ghostty-nosh-fixture"

./fixtures/ghostty/images.sh

git clone https://github.com/ghostty-org/ghostty.git "$ghostty_dir"
git -C "$ghostty_dir" checkout --detach 049014df16c49d0e313f2bcb3fb62edd62fab8f2

dev_image=$(docker image inspect --format '{{.Id}}' ghostty-dev)
docker run --rm --user "$(id -u):$(id -g)" \
  --mount "type=bind,src=$ghostty_dir,dst=$ghostty_dir" \
  --mount "type=bind,src=$fixture_dir/build.sh,dst=/nosh-ghostty-build.sh,readonly" \
  --workdir "$ghostty_dir" "$dev_image" bash /nosh-ghostty-build.sh

cp "$fixture_dir/Dockerfile.nosh-ghostty" "$ghostty_dir/Dockerfile.nosh-ghostty"
docker build \
  -f "$ghostty_dir/Dockerfile.nosh-ghostty" -t ghostty-run "$ghostty_dir"

runtime_image=$(docker image inspect --format '{{.Id}}' ghostty-run)
./fixtures/ghostty/verify-runtime.sh "$runtime_image"
./fixtures/ghostty/headless-qa.sh "$runtime_image" ghostty-qa-display
```

The build mounts only the project and the read-only build script. No agent home,
provider credentials, or host Docker socket enters the build container. The
complete `zig-out` installation tree and `ghostty-artifacts.sha256` remain in the
checkout. If the project has a Docker ignore rule excluding `zig-out`, remove
that rule for this dedicated runtime recipe before building.

The runtime Dockerfile defaults to the two local foundation tags created by
`images.sh`. For CI, push those foundations to your registry and override
`NOSH_FEATURE_BASE` and `NOSH_RUNTIME_BASE` with repository manifest-digest
references. A local image configuration ID is usable for `docker run` but is
not a portable Dockerfile `FROM` reference.

The source gate rejects a different commit, modified tracked files, or the wrong
Zig version. This is a fixed fixture; adopting another source revision requires
updating the pin, dependency checks, and fixture together. Image digest pinning
records the actual output; dependency repositories are not snapshot-locked by
this fixture.

## What the checks establish

`verify-runtime.sh` checks the built image's runner ABI, artifact resources, and
absence of package managers, agents, compilers, and netcat from its command
search path. Those are final-filesystem image properties. This is not executable
denial, and deleting an inherited file does not purge its bytes from older OCI
layers. The build stage remains separate from the runtime filesystem.

`headless-qa.sh` resolves both image tags to immutable IDs before launching. Xvfb
runs in its own container. The application receives a dedicated X11 Unix-socket
volume and a scratch proof volume, with no network, host home, host port, or
Docker socket. The test passes only after Ghostty creates a terminal and its
child writes the expected proof. An application version check alone cannot pass.
The fixture removes both containers and temporary volumes when it exits.

The X11 server disables cookie authentication only within this isolated,
network-disabled fixture. Its private socket is shared only with the test
application; do not publish or reuse it for other workloads.

## Guard observation and enforcement

Use the same immutable `ghostty-run` image ID when creating `GHOSTTY-RUN-NET`.
The raw Docker headless test does not establish observed, activated, or
live-enforced Guard policy state, nor does `--network none` substitute for Guard
allow/deny verification.

A managed headless test additionally needs an adapter that mounts the dedicated
X11 Unix socket and private child-proof volume into a Guard-owned RUN workload.
The current Setup adapter does not expose those mounts. Do not replace them with
unauthenticated TCP X11, a host display, or broad network permissions just to
make profiling run. Until the managed harness adapter exists, report that gate
as unavailable. Network review must distinguish the QA harness from application
traffic; QA display permissions must never silently enter a production input.

After that adapter exists, observe actual application startup and child execution,
review the resulting runtime candidate against the image ID, activate that exact
revision, recreate the managed workload, and demonstrate allowed traffic and a
separate denied destination. Keep this evidence distinct from image-build and
agent-login captures.

Official inputs: [pinned Ghostty build metadata](https://github.com/ghostty-org/ghostty/blob/049014df16c49d0e313f2bcb3fb62edd62fab8f2/build.zig.zon),
[Ghostty build instructions](https://ghostty.org/docs/install/build), and
[Zig release archive checksums](https://ziglang.org/download/index.json).
