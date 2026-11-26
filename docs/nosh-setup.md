# Nosh setup

`nosh setup` stops the current workspace's setup service, waits for cleanup, and
launches it again in a browser. It replaces the
Textual interface. All browser access is through `http://127.0.0.1:<port>`;
there is no LAN, wildcard, IPv6, or remote-access listener.

## Start and stop

Provide Docker before opening the UI. Setup automatically builds a missing image;
the manual build command is also available:

```sh
# Optional prebuild:
nosh setup rebuild
nosh setup --workdir /path/to/project
# Reconnect without restarting; print a private browser link:
nosh setup open --no-browser --workdir /path/to/project
nosh setup web-status --workdir /path/to/project
nosh setup web-stop --workdir /path/to/project
```

The image build uses `docker/Dockerfile.nosh-setup` with the repository root as
its context. `NOSH_SETUP_UI_IMAGE` selects the local image (default
`nosh-setup:latest`). The launcher verifies its setup ABI and resolves its exact
image ID before starting it with `--pull never`. A missing image is built with the selected tag before service startup, with build
progress printed to stderr. Builds may download base images and npm dependencies
inside Docker. Existing images are reused; incompatible images, missing pinned
digests, Docker access errors, and failed builds stop launch with an actionable
error. Setup does not install Docker. Status and stop commands never build.

To rebuild the setup UI, run `nosh setup rebuild`. This directly invokes
`scripts/build-nosh-setup.sh` from the active Nosh installation, honors
`NOSH_SETUP_UI_IMAGE`, and streams the build output to your terminal. No project
setup is required. Rebuilding updates the image without restarting an existing
setup service.

To use the rebuilt image, run these commands from the intended project workspace:

```sh
nosh setup rebuild
nosh setup
```

`nosh setup` interrupts that workspace's active setup jobs, waits for the old
service and UI container to stop, and starts the UI with the current image.
If no service is running, it starts normally. A stop failure prevents a new
launch; other workspaces are unaffected. `web-stop` remains available to stop
without launching again.

Each canonical workspace has one service. Use `nosh setup open` to reconnect to
it without interrupting jobs or restarting it. Opening issues a new single-use
browser link, valid for five minutes. The browser removes
the token from its URL after exchanging it for a session cookie. Keep that link
private. Browser sessions expire when the service stops.

Closing a tab does not stop builds or running environments. Use `nosh setup open`
to reconnect without stopping them.
Setup automatically removes group/other write permissions from caller-owned
directories under `$XDG_STATE_HOME/nosh` (default `~/.local/state/nosh`) used for
source bindings, including when reading status. It preserves binding contents
and rejects symbolic links or directories owned by another user.
**Stop** interrupts the selected job and waits for cleanup. `web-stop` stops jobs
and the UI container; it preserves project settings, review evidence, and job
history. A service restart marks unfinished history as interrupted and never
restarts actions or applies policy automatically.

## Configure a project

Choose the **DEV**, **BUILD**, or **RUN** environment. Each environment has its
own image, command, features (services and tools), and network rule references. Configuration remains a
draft until saved. Actions save and validate first; conflicting revisions are
rejected instead of overwriting another browser's changes. Opening setup alone
does not create settings or adopt a changed workspace/source identity.

The **Policy enforcement** controls show the requested launch behavior:

- **Network:** available for DEV and RUN. Checking it selects `enforce`;
  clearing it selects `unmanaged`, displayed as **Unenforced**. A checked box
  requests enforcement; it is not verification that a running environment is
  protected. Guard and policy admission checks still apply when launching.
- **Executables** (accessible name **Executable enforcement**): executable
  enforcement is not currently available. This control
  and BUILD Network enforcement are disabled, with **“Not currently
  implemented.”** shown on hover or keyboard focus. Existing agent-tool evidence
  and review do not enforce executable hashes.

Observe and Audit are no longer choices in the toolbar. Saved configurations
using those modes keep their explicitly labeled status and behavior until the
user changes the setting. Opening the UI does not rewrite them. The project
document schema and its internal `workloads` keys remain unchanged.

The toolbar actions are separate:

- **Compose** prepares the selected environment image from its recipe or
  Dockerfile. It does not run the BUILD command or produce the configured BUILD
  archive. An existing local image needs no Compose action. The CLI equivalent
  is `nosh setup compose dev --workdir /path/to/project`; `build` and `run` are
  also valid environment arguments.
- **Run** starts DEV or RUN with its saved policy setting. For BUILD it executes
  the configured build command or container-image archive action. Configure one
  of those before using BUILD Run; use Compose to prepare only the image.
- **Profile…** opens **What to collect** before starting a job: **Network
  activity** is available for DEV, BUILD, and RUN; **Executable inventory** for
  DEV and RUN; **Agent history** for DEV. Unsupported combinations remain
  disabled and explained. BUILD archive output cannot be profiled through this
  action.

Network and executable profiling under enforcement is not currently implemented.
Setup rejects those requests rather than silently switching off the selected
enforcement. Agent-tool history remains available independently. Profiling does
not change saved enforcement settings, approve policy, or activate it.

The workspace provides:

- **Project / Images & features:** **Image** chooses the recipe, project Dockerfile,
  or local image; **Services** and **Tools** select image contents; **Command &
  access** configures execution, working directory, mounts, agent homes, and
  devices. BUILD also provides artifact and archive settings. Installing tools
  or selecting services does not grant policy permission. Advanced configuration
  and settings remain in `.nosh/setup.json`.
- **Network policy:** profile the selected environment, manage reusable network
  rules, reopen exact capture revisions, inspect frozen graphs and decisions,
  and explicitly activate a reviewed decision using its fingerprint.
- **Agent activity & files:** opens **Agent activity & filesystem policy**.
  **Collect agent history** gathers recorded DEV requests; **Review agent
  activity** opens their review. **Check filesystem policy**, **Apply filesystem
  policy**, and **Filesystem policy status** operate on the separate container
  filesystem policy. Recorded calls are informational; collecting or reviewing
  them does not implement agent allow/ask/deny controls or automatically accept
  future requests.
- **CI & transfers:** import/export environment configuration and policy files,
  export verification evidence, and execute a saved BUILD configuration.
- **Settings:** personal commands, scoped aliases, host settings/readiness,
  source adoption, and signing preparation.
- **Activity:** bounded live output, exit status, job history, and an interactive
  terminal for running environments or prompts requiring input. Refresh captures to
  see inspections owned by the current user in this workspace. Open a running Burp
  desktop, reconcile ordinary inspection with signed audit events, or open a retained
  private archive. Stopping a capture attached to a live workload also stops that
  workload. Closing a viewer tab leaves the workload running.

For ordinary DEV and RUN, select **Runtime HTTP inspection** in the environment
settings. **Best effort** keeps the workload running after a collector failure.
**Required** stops it. Scan rules record matches without retaining bodies.
Use **Retain a bounded private archive of headers and bodies** when you need to
reopen the traffic itself. [Runtime inspection contract](nosh-http-capture-contract.md#ordinary-dev-and-run-inspection)

In **Images & features**, the field names distinguish image preparation from
runtime configuration:

| Field | Meaning |
| --- | --- |
| Environment label | Optional display label for DEV, BUILD, or RUN; separate from the image name or tag. |
| Image to create | Image name or tag to produce from a recipe or Dockerfile. |
| Image to use | Existing local image selected for the environment. |
| Image source folder | Build context folder, relative to the project. |
| Dockerfile stage | Optional named stage to build. |
| Command to run | JSON argument array; each entry remains a separate argument. |
| Run from folder | Working directory inside the container. |
| Keep agent logins & settings | Agent state selected for persistence. |
| Shared host folders | Explicitly selected host folders mounted into the environment. |

**Tools** means installed software. It is separate from **Executable enforcement**
and from recorded agent activity and filesystem policy.
**Environment label** appears above the image and command panels because it
names the entire environment; changing it does not rename the Docker image.

### Reusable image inheritance

**Images & features → Image inheritance** manages a project-wide graph of tagged
images. Start with **Add base**, choosing a Nosh recipe target or an existing local
image, then select it and **Add feature**. Each feature is a separately reusable
image. Add multiple children to a base to create branches. **Add current
configuration** imports the selected environment's recipe, Dockerfile and tools
into a draft chain in the same order as the existing composer; it does not build
anything or modify the Dockerfile.

Select a node to inspect its declared additions, inherited features, version
overrides and disabled declarations. Built images additionally show their actual
image ID, recorded parent ID and reported feature labels. These declarations are
not a package inventory: arbitrary RUN commands are not analyzed as software
installation or removal. Unlabelled features and earlier ancestry remain unknown.
**Definition changed** detects changed node settings, Dockerfiles and parent
definitions/identities; it is not a claim that every build-context file is current.
Compose again after changing files used by COPY or ADD.

Saved configuration remains visible when a feature or recipe stage disappears
from the installed catalogue, or a selected Dockerfile uses unsupported
`nosh-image` metadata. Setup and `nosh status --no-prompt` identify the affected
environment and image nodes. Correct or remove those selections and save; an
unrelated DEV environment can still run while BUILD needs repair. Unsupported
top-level setup schemas still require an explicitly reviewed format update and
are never converted automatically. Saving unrelated settings preserves invalid
Dockerfile headers verbatim. New unsupported selections are rejected on save.

Image graphs rooted in a Nosh recipe can include Collab and Notty MCP companion
services. Such environments cannot enable X11, Host IPC, or DRI; disable those
host-access settings or select an image without companion services. Paired
workload images must declare `io.notty.workload-broker-abi="1"` and contain that
broker implementation; service images separately require `io.notty.service-abi="1"`.
After upgrading the broker contract, explicitly compose the workload image using
the current recipe. Existing images are never relabelled to bypass this check.

**Add Dockerfile** creates a custom extension under the selected node. Choose its
workspace-relative Dockerfile, context, and optional named stage. The parent-image
argument must be declared globally and used by the selected stage's FROM ancestry:

```dockerfile
ARG NOSH_IMAGE
FROM ${NOSH_IMAGE} AS development
# Your instructions follow. Optional feature labels describe their intent.
LABEL io.notty.feature.my-tool="1.0"
```

Other argument names, such as `BASE_IMAGE`, are supported through **Parent image
argument**. Choose **Dockerfile’s own base** for a root with a literal FROM.
Changing a parent passes a build argument; it does not rewrite Dockerfiles.
COPY dependencies do not imply inherited features. Paths cannot traverse outside
the workspace or contain symlinks. Analysis handles standard continuations and
heredocs; Dockerfiles using backtick escape directives need the standard escape
before the manager can analyze them. Named stages must exist. Bundled development
features require a Nosh base with a named non-root user and cannot extend the lean
runtime target; companion services retain their project-Dockerfile restriction.

**Use for DEV / BUILD / RUN** assigns a node by ID. Save uses Setup's existing
revision checks. **Compose selected** saves the draft and builds only that node
and its ancestors; the toolbar's **Compose** builds the environment's assigned
chain. Each successful node publishes its own tag. Failed or cancelled builds
stop descendants, preserve earlier successful images and retain the previous tag
for the failed node. Progress and Stop are available in **Activity**. Output tags
owned by another workspace require a different tag; missing external base images
must be supplied locally. Composition uses the default Docker Buildx builder so
local parent images remain available, and retains the existing tool-cache policy.
Build instructions may still acquire packages and tool distributions.

Graph settings live in optional `imageGraph: {version: 1, nodes: [...]}` in
`.nosh/setup.json`. Environment references use `{source: "managed", nodeId: "…"}`.
Configuration exports carry the graph; imported custom Dockerfiles must already
be supplied in the destination workspace. Removing a leaf from the graph only
removes its definition, and requires detaching environment assignments first.
Registry operations and Docker image deletion are not part of this manager.

The authenticated `GET /api/setup/image-graph` endpoint inspects saved definitions;
`POST` accepts `{graph, refresh?}` for a read-only draft preview. The existing jobs
endpoint accepts `action: "compose-image"` with `options: {nodeId}` and the saved
revision. No Docker access is added to the UI container.

For host acceptance, provide Docker daemon access, the default
Docker Buildx builder, and the dependencies required by the release audit. From
the source checkout, run:

```sh
./scripts/build-nosh-setup.sh
python3 -B scripts/smoke/nosh-image-graph-smoke.py
bash scripts/smoke/nosh-setup-web-smoke.sh
./scripts/release-audit.sh
NOSH_HOME="$PWD" ./scripts/nosh.sh setup --workdir "$PWD"
```

The graph smoke test creates uniquely tagged scratch fixtures, builds two
branches, verifies inherited feature labels and exact parent IDs, checks that a
failed build preserves the old tag, and cleans up its fixture tags. It does not
pull images or install packages. Expected final output begins `PASS: branching
inheritance`. The Setup-image build runs the UI unit tests and production build
inside Docker; the release audit runs the deterministic Python graph suite through
the existing package-test harness. No eBPF or elevated privileges beyond Docker
access are needed for this graph acceptance test.
The package builders use Git's tracked-file inventory; include the new source
files in the index before testing package output.

In the browser, add a base and two branches, assign different nodes to DEV and
RUN, save and reopen, change a parent, and compose a selected branch. Check the
feature inspector, activity output, conflict handling between two tabs, keyboard
navigation through the image list, and the mobile layout. Capture desktop and
mobile screenshots. These host checks must be reported separately from source
syntax checks; they are not implied by successful static validation.

### Network and transfer configuration

In **Network policy**, open an exact **Capture revision**, then identify the
**Network review ID** and **Reviewed decision fingerprint (SHA-256)** when
activating the reviewed decision. **MCP connection rules** specifies optional
services, their **Service location**, and Ingress or Egress direction.
**Save MCP rules for review** creates review inputs; it does not start services
or grant access. Under **Reusable network rules**, **Include in DEV review** or
**Remove from DEV review** changes the selected inputs (the button names use
BUILD or RUN when that environment is selected). Including rules never activates
them.

In **CI & transfers**, the exports serve different purposes:

| Action | Output |
| --- | --- |
| Export environment configuration | Saved environment settings, accepted by Run saved BUILD. |
| Export verification snapshot | Pinned images, policy references, and verification evidence; not accepted by Run saved BUILD. |
| Export network rule library | Reusable network rule inputs for import and review. |

**Run saved BUILD** takes an **Environment configuration file** and writes its
output to the **Results directory**. Select an exported environment configuration,
not a verification snapshot. These labels do not change the existing file
formats, CLI commands, or API action names.

Workspace file inputs for browser import/export jobs are workspace-relative and
reject traversal and symlinks. The existing CLI remains available for automation.
Host installation, repair, uninstall, and trust bootstrap remain explicit CLI
operations (`nosh install`, `nosh refresh installation`, `nosh uninstall`).
Project setup does not install Guard. Unenforced configuration and operations do
not require Guard; managed actions retain their existing readiness checks.

## Jobs and review authority

One action executes at a time in each workspace. Output and terminal history are
bounded; reloading a page reattaches without replaying input. Terminal input is
sent only to the selected job's PTY, and is not separately recorded. Command
output may itself contain sensitive values, so job history is private local
state, not a sanitized export.

Network and agent activity review share the same authenticated origin. There are no
browser-facing Docker bridge addresses and no review network pool prerequisite.
Review sessions use separate frozen inputs and output directories, identified by
server-issued IDs. Images, graph content, snapshots, decision digests, and policy
validation retain their authority checks. Editing decisions invalidates finalized
state. Saving, reviewing, generating, or importing a file never activates it.

Agent activity classifications are informational, not kernel executable-denial rules.
Network and filesystem policy approval remain separate. BUILD enforcement and the other
unsupported combinations are not enabled by moving setup to the browser.
See [policy review](nosh-policy-review.md), [tool policy](nosh-tool-policy.md),
[build profiling](nosh-build-profiling.md), and
[portable settings](nosh-repository-config.md) for the underlying contracts.

## Service boundary

A user-owned Python helper retains the real host's identity, paths, HOME/XDG
locations, Docker access, signing operations, and existing Guard CLI boundary.
The UI container has no networking (`--network none`), runs as the invoking UID,
and listens only on a private Unix socket. The helper proxies authenticated
browser traffic to that socket and handles typed setup actions itself. Docker,
Guard sockets, signing keys, and the user's home are not mounted into the UI.

Private runtime sockets are under `/tmp/nosh-setup-<uid>/<workspace-hash>`;
private persisted job history is under `$XDG_STATE_HOME/nosh/setup/web-jobs`
(default `~/.local/state/nosh/setup/web-jobs`). Review sessions and their host
bindings persist beside job history and remain separate; the UI sees only the
review session directory.

The listener validates exact Host and Origin, blocks forwarded-host overrides,
requires same-origin mutation headers, and authenticates APIs and terminal
WebSockets. Another local user does not gain access merely by reaching loopback.

No Textual runtime or pip bootstrap remains. Old TUI environments are not deleted
by this replacement; remove an obsolete environment manually only when wanted.

## Validation

The deterministic suites include model persistence, image-only Compose planning,
profiling availability and enforcement rejection, policies, transfers, host
authorization, review isolation, PTY input/resize/cancellation, and restart
behavior. Package tests and builds run inside containers only. In an existing
development container with the required dependencies already provided, run from
the repository root:

```sh
node --test tests/nosh-setup-python.test.cjs tests/nosh-setup-cli.test.cjs
npm --prefix policy-review run test:run
npm --prefix policy-review run build
```

For host acceptance, the operator needs Docker access and the local setup image.
Image building and the release audit can acquire dependencies and are explicit
operator actions. If a dependency is missing, ask the operator to provide it;
do not install, fetch, or search for another copy automatically. The operator
commands are:

```sh
./scripts/build-nosh-setup.sh
bash scripts/smoke/nosh-setup-web-smoke.sh
./scripts/release-audit.sh
```

The smoke check starts an isolated temporary project, verifies authenticated
loopback access, container network isolation, and a settings save, then stops the
service; it should complete successfully. Also check the toolbar at desktop and
mobile widths, keyboard access to disabled-control explanations, environment
isolation, and explicit profiling choices, then capture updated screenshots.
The release audit is the broader baseline and requires its documented
images/dependencies. Do not interpret unit or UI build success as live Docker or
Guard/eBPF acceptance. Profile → Review → Activate → enforced Run must additionally
be exercised on the target host with its installed Guard, approved trust, and
kernel prerequisites; configuration must remain usable when Guard is unavailable.

### Startup and cleanup diagnostics

Setup prints its current phase to stderr, with elapsed-time updates every five
seconds during cleanup, readiness, and image builds. Docker inspection has a
10-second deadline; cleanup waits at most 65 seconds in the launcher. Service
readiness retains its 60-second deadline and 65-second caller deadline.
`web-status` includes `phase` and `elapsedSeconds` while cleanup is underway.
A launcher timeout does not release ownership of unfinished cleanup or launch a
replacement. Failed UI-container cleanup retains the service lock and container
identity: inspect the reported container and service log, resolve the Docker
error, then retry `nosh setup web-stop` or `nosh setup` in that workspace.

The private URL is flushed before browser opening. Browser opening waits at most
five seconds; failure leaves setup ready and reports how to open the URL manually.
Image builds keep streaming output and are not limited by readiness deadlines.

## Tool cache for metered connections

Nosh retains completed Ollama, Codex, and Antigravity distributions under
`${XDG_CACHE_HOME:-~/.cache}/nosh/tools`, shared across workspaces. Cache hits
verify stored file hashes and do not check upstream versions. The cache remains
available after Docker build-cache cleanup. Acquisition runs inside Docker.

Before travelling, explicitly populate the cache on an unmetered connection:

```sh
nosh cache fetch ollama codex antigravity
nosh cache status
nosh cache mode cache-only
```

In **Settings → Personal commands and aliases → Tool downloads**, select
**Cached tools only** and save. The choice applies to subsequent build jobs.
`NOSH_TOOL_CACHE_MODE=cache-only` overrides the saved preference for one invocation.
Missing or invalid bundles stop a cache-only build before tool acquisition.

Restore normal cache-first behavior with `nosh cache mode prefer-cache`.
`nosh cache fetch --refresh codex` explicitly acquires an updated distribution;
fetch is an explicit download action even when builds are configured cache-only.
Failed refreshes preserve the selected previous version. Docker `--no-cache`
does not refresh these tools. `nosh cache prune` removes superseded bundles and
abandoned staging directories while retaining current selections.

Use the Nosh build wrappers so they supply the selected read-only tool build
context. Direct builds of the bundled tool recipes require that named context.
Ollama model weights, host tool updates, base images, and apt/npm packages are
outside this cache. Cache-only is not a promise that an entire build is offline.

Cache validation uses the provided Docker daemon and a local `nosh-dev:latest`
image (override with `NOSH_CACHE_SMOKE_IMAGE`). It never pulls a missing image:

```sh
python3 -B scripts/smoke/nosh-tool-cache-smoke.py
# After the operator has populated the real distributions:
python3 -B scripts/smoke/nosh-tool-cache-smoke.py --real
```

Both checks rebuild twice with Docker build networking disabled and verify the
installed versions. The default uses tiny fixtures; `--real` uses the existing
cache without acquiring anything. Rebuild the Setup UI with `nosh setup rebuild`
and restart it with `nosh setup` to display the new selector in an existing
installation. UI rebuilding and cache population may download dependencies;
perform those explicit operator actions on an appropriate connection.

## Default DEV images

In **Images & features**, the DEV image is this project's default. Choose
**Use global default** to inherit the image selected under **Settings → Global
default DEV image**. Personal settings use `~/.config/nosh/defaults.json`
(or `$XDG_CONFIG_HOME/nosh/defaults.json`). The global image is optional and
installation does not set it.

Plain `nosh` uses the project image first, then the global image. With neither
selected it opens Setup in an interactive terminal; noninteractive callers get
an actionable command. A selected but missing image is an error, not permission
to substitute another image. BUILD, RUN, and companion service selections are
independent. Selecting an image does not activate network enforcement.

`nosh install` prepares the bundled development, companion service, and Setup
images before installing host components and launchers. Compatible images are
reused. Custom image overrides must already be supplied locally. If preparation
fails, completed images remain available and rerunning installation resumes the
checks. `nosh install --dry-run` previews preparation without building.

### Containers removed outside Nosh

After deleting both Docker containers, run `nosh` again. Nosh confirms their
absence, retires the stale pair record, and launches the saved setup. Host-side
setup and persistent service data remain intact. No reset or reinstall is needed.

If only one container remains, preserve any files needed from its writable layer,
then run `nosh rm` followed by `nosh start`. Removal targets the recorded pair IDs.
`nosh status --no-prompt` reports observed pair presence without repairing it.

New ordinary service pairs use private runtime directories keyed by pair ID.
Recreating removed containers therefore does not reuse stale broker sockets or
readiness markers. Persistent service authentication state is retained. Startup
failures report container exit state and bounded, redacted logs before cleanup;
failed cleanup retains the pair record and prints the targeted removal command.
