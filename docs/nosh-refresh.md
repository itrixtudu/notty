# Reinstall and refresh Nosh

## Fresh standalone reinstall

`nosh reinstall` rebuilds and reinstalls Nosh from the selected standalone
checkout, clears Nosh's generated state, and resets the selected workspace's
generated configuration. Run it as your normal user from a host terminal
outside Nosh. Privileged Guard operations use sudo. Package installations and
runtime backend selectors (`--docker`, `--qemu`, `--bwrap`) are not supported by
this command.

Interactive reinstall authenticates with sudo before privileged discovery.
Dry runs and invocations without a terminal do not prompt for a password. If
credentials are required, run `sudo -v` in your normal host terminal and retry
the printed command. Do not run the entire reinstall command under sudo.
Discovery failures occur before rebuilding, cleanup, or creation of a recovery
journal; only failures after journaling provide a resume command.

```sh
nosh reinstall --dry-run
nosh reinstall --workdir /absolute/path/to/project
```

The workspace defaults to the current directory. Invoking `nosh reinstall`
authorizes its documented changes; there is no ordinary confirmation prompt
or `--yes` flag. Review `--dry-run` first to inspect the selected checkout,
workspace, resources, and reset scope without building or removing anything.

| Option | Effect |
| --- | --- |
| `--workdir PATH` | Select the workspace whose generated configuration will be reset. |
| `--dry-run` | Inspect the plan without applying changes. |
| `--resume RUN_ID` | Continue the recorded reinstall after an interruption. |

Reinstall prepares and verifies replacement core Nosh images and the Guard
bundle before uninstalling anything. Builds use the normal Docker cache. A
missing prerequisite or failed build stops preparation while the existing
installation remains available; provide the missing dependency or correct the
reported failure before retrying.

The reset removes **all verified Nosh containers across projects**, including
their writable layers. It clears Nosh configuration, authentication state,
policies, evidence, and runtime records. The selected workspace's
`.nosh/setup.json`, `.nosh/project.json`, and `.nosh/policy/` are reset. Other workspaces retain
their files and configuration, but their removed containers must be recreated
and managed policies reviewed again against the fresh installation.

Guard's complete configuration reset checks the entire `/etc/nosh-guard` tree
before teardown. Symlinks, multiply linked files, non-root ownership, writable
paths, and mounted subtrees stop the operation for inspection. The separate
session-protection configuration and session attributes remain preserved.

Reinstall preserves host agent profiles and credentials, Codex sessions and
session protection, source files, Dockerfiles, unknown workspace files, and the
Nosh tool cache at `${XDG_CACHE_HOME:-~/.cache}/nosh/tools`. It retains its own
recovery journal and coordination state until recovery is complete. It does
not perform a global Docker prune or remove containers whose Nosh ownership
cannot be verified.

Burp capture discovery reads validated ownership receipts directly; it does not
require the installed Guard CLI to support the new `capture` commands. Privileged
inventory uses a read-only helper restricted to `/var/lib/nosh-guard/burp`.
After preparation, cleanup runs with the verified replacement bundle's Node
runtime and capture manager. Attached runtime jobs stop through Guard's run
lifecycle API; owner BUILD jobs use their recorded process identity. Missing
already-removed resources are safe to resume, while changed identities or
inspection failures retain the records and block cleanup.

HTTP capture networks without a verified cleanup owner block reinstall before
purge; the diagnostic prints the exact network inspection command and retains
ownership records. Named volumes are retained when exclusive Nosh ownership
cannot be established. No shared or unverified volume is pruned.

Successful completion does not start a workspace or open Setup automatically.
Configure the selected project again:

```sh
nosh status --no-prompt --workdir /absolute/path/to/project
nosh setup --workdir /absolute/path/to/project
```

Status should report that project setup is unconfigured. Configure, review,
and activate the policies required by the chosen workload before starting it.

Registered QEMU sessions block reinstall before any build or cleanup. Inspect them
with `nosh --qemu status`, preserve needed VM files, and explicitly reset those
sessions before retrying. Guard profiling builds must finish or be explicitly
aborted before the installation reservation can proceed; their state is retained.

### Resume an interrupted reinstall

The journal lives at
`${XDG_STATE_HOME:-~/.local/state}/nosh/reinstall/runs/RUN_ID`. Failures report
the run ID, completed stage, and recovery command. Resume that run instead of
starting a separate reset; preparation and cleanup are rechecked against their
recorded identities.

```sh
nosh reinstall --resume RUN_ID --dry-run
nosh reinstall --resume RUN_ID
```

If the installed launcher has already been removed, use the preserved checkout:

```sh
/absolute/path/to/notty/scripts/nosh.sh reinstall --resume RUN_ID
```

The interrupted operation keeps its reservation against competing Nosh launches
until recovery finishes. The journal remains available even when other Nosh
state has been cleared.

CLI and lifecycle fixture tests run in containers and do not execute a real
reinstall. A host acceptance run removes the inventoried containers and resets
state; run it only when those documented effects are intended.

## Development installation reset

When using Nosh to develop Nosh, run the test reset from a normal host terminal
outside the Nosh environment being removed. The root `reset.sh` resolves its own
checkout; it does not depend on an installed `nosh` launcher or a hard-coded
`~/notty` location. `--workdir PATH` selects another test project.

```sh
./reset.sh --dry-run
./reset.sh
./scripts/nosh.sh install
# In a fresh Bash terminal, using the project path printed by install:
nosh setup --workdir /absolute/path/to/project
```

Running `./reset.sh` authorizes its documented cleanup. It inventories resources
and proceeds without an ordinary confirmation prompt; no `--yes` option is needed
or accepted. If registered projects, Docker ownership labels, or Guard sessions
identify shared dependencies, reset names them, explains the interruption and
rebuild requirements, and asks
for confirmation before any changes. Declining or reaching end-of-input before
that confirmation makes no changes, including no permission repairs. A cancelled
reset explains how to retry when the shared effects are acceptable.

Reset stops setup services, cancels reviewed image builds, stops reviewed
Docker and QEMU sessions, and removes the selected project's containers and VM
disks. It removes unused Nosh images identified by ownership/ABI labels,
including the setup UI image; images consumed by unselected containers are
listed and retained. It never runs a global Docker prune. Listed shared Nosh sessions
are stopped only after the shared-impact confirmation; their containers, VM
disks, project files and private state are retained.

Guard software/configuration and managed launchers are removed through the
existing uninstaller. The selected project's active Guard approvals are cleared
when Guard is available. Shared Guard evidence/history is retained. Host-side
project settings and source bindings are cleared; broader Nosh/Notty user
namespaces are cleared only when no other registered project owns them.
Coordination locks remain available so cleanup and new launches cannot use
different lock files. Custom QEMU roots are inventoried before configuration is
removed. The output reports any retained resources.

**The entire project `.nosh` tree, Dockerfiles, source, and host agent credentials
and history are preserved.** Reset never calls the workspace settings flush
described below. Unknown files and unsupported JSON versions in `.nosh` are
preserved byte for byte. A failed operation reports incomplete cleanup; rerun
the reset after correcting the failure. It also accepts an already absent
installation. Do not run it inside the development container itself.

For caller-owned Nosh cleanup paths with group/other write permissions, reset
removes those write bits automatically and continues in the same invocation
(for example, `0775` becomes `0755`). The inventory lists the repairs without
applying them. After any shared-project confirmation, reset rechecks ownership
and identity and repairs only the exact paths through verified file descriptors.
It does not follow symlinks, take ownership of someone else's files, change XDG
root permissions, or recursively change permissions. `--dry-run` never repairs
permissions or performs cleanup.

Every blocking error reports the failed condition, why user involvement is
needed, the next diagnostic or corrective step, and an exact command to resume
for the same project. It distinguishes failures before changes from interruptions
after cleanup has started. When ownership or a safe repair is uncertain, it
provides an inspection command instead of guessing. Keep running `reset.sh` as
the normal user; privileged cleanup may still require sudo authentication.

Install checks host prerequisites before building Guard or changing launchers.
It adds one managed PATH block to Bash's interactive startup file and active
login startup file, preserving unrelated shell content. Reset removes only
those managed blocks. Install prints the source checkout, an explicit project
setup command, and a PATH command for the current shell. New Bash terminals
load the configured launcher path automatically.

Host verification requires Linux with systemd and kernel BTF, Docker Engine and
Buildx accessible to the normal user, sudo for Guard operations, and the QEMU
packages listed in the README. No dependency acquisition is performed by the
reset. Run the commands above on the host: the preview must make no changes;
reset must report preserved project files; install must create working launchers;
setup must open the selected project's saved configuration and rebuild a missing
setup UI image. A separate temporary project without `.nosh` tests first-time
project defaults without deleting the development project's configuration.

The fixture-only reset, Bash PATH, installer, and setup tests run inside a
container. They do not establish live Docker or kernel/Guard behavior. The full
host release baseline remains `./scripts/release-audit.sh` once its required
dependencies are supplied.

## Refresh while retaining an installation workflow

`nosh refresh installation` reviews the selected installation and workspace, prepares replacement
software, then uninstalls and reinstalls it after confirmation. It keeps existing
settings and history by default. Use `--project-only` for a quicker loop that resets
this workspace's setup and active policy bindings without reinstalling software.

```sh
nosh refresh installation --dry-run
nosh refresh installation
nosh refresh installation --project-only --workdir /path/to/project
```

Run as your normal user; privileged Guard steps use sudo. Refresh is a host
operation, so omit `--docker`, `--qemu`, and `--bwrap`. Actual changes require an
interactive terminal. `--dry-run` only inventories existing files and resources;
it can run noninteractively and does not stop, build, uninstall, or remove anything.
Schema metadata is pretty-printed through `jq` when available, with color in a
terminal unless `NO_COLOR` is set or `TERM=dumb`. Redirected output and the
Python fallback use plain formatted JSON.
The workspace defaults to the current directory. The selected Nosh installation
is shown before confirmation; `NOSH_HOME` selects an explicit source as described
in the [setup guide](nosh-setup.md#installed-package-and-development-checkout).

The running Guard installation must support the workspace maintenance API
(`workspace status`, `reserve`, `flush`, and `release`). Install the current Guard
bundle or package first if these commands are unavailable. Refresh checks that
capability before applying removal; preparing a new bundle does not upgrade the
daemon that is currently running.

| Option | Effect |
| --- | --- |
| `--workdir PATH` | Select the workspace to inspect and refresh. |
| `--project-only` | Confirm a workspace setup and active-policy reset; skip software reinstall. |
| `--dry-run` | Display the inventory and schema information without changes. |
| `--resume RUN_ID` | Review and resume the recorded plan from an interrupted run. |
| `--package PATH` | Supply a local replacement `notty-nosh` Debian package. |

## What refresh asks

A full refresh offers a workspace reset separately. Keeping the default preserves
the saved DEV/BUILD/RUN selections and private host settings. Refresh then asks
about each workspace container: removing it deletes its writable layer, so copy
out anything needed first. A service pair is one lifecycle unit; both members
must be selected together. Declining removal retains the container. Workspace
sessions are stopped normally before the confirmed cleanup. If reinstalling
shared Guard software affects other running sessions, those sessions are listed
and require a separate stop confirmation. During a full refresh, Guard pauses new
managed launches across all workspaces while its shared installation is replaced.
User-side reservations also pause this user's ordinary launches and image builds.
A project-only refresh reserves the selected workspace.

Package installations use package removal and reinstall from a local replacement
`.deb`; supply it with `--package` or at the prompt. Standalone installations use
a verified Guard bundle, or offer to prepare one from the selected source before
removal. Refresh also verifies the already supplied local setup UI image and
its ABI before uninstalling anything. Missing prerequisites stop preparation and must
be supplied before continuing. Eligible project image recipes can be rebuilt
under temporary tags before their references are replaced. Shared images remain
outside workspace cleanup. Full refresh offers removal of reviewed images owned
exclusively by the selected workspace after reinstall verification. Images still
used by a container or carrying multiple tags are retained; removal never uses
Docker's force option.

Replacement software and selected image builds are prepared and verified first.
A final confirmation applies the reviewed removal and reinstall plan. After
verification, refresh opens project setup. For managed DEV/RUN modes, it offers
fresh network, tool, or executable evidence capture, then optional review of a
captured network revision. Capture does not approve or activate policy. Refresh
then offers to start Nosh; a workspace flush requires reviewing and explicitly
activating the policies needed by the chosen mode first.

## Workspace reset

`--project-only` confirms a reset of `.nosh/setup.json`, the private workspace host
profile, and local source bindings to current defaults. A full refresh can select
the same reset. Original raw settings are backed up before replacement, including
unsupported schema versions. The reset clears this workspace's active Guard
authority so old approvals cannot silently remain active; it preserves policy
inputs, archived approvals, audit records, and review evidence. Configure and
review the new workload before activating policy again.

Schema diagnostics report saved and supported versions and the source-owned
change notes in `config/nosh-schema-changes.json`. An unsupported version or changed
workspace identity stops setup with an explicit next step. Reading setup does
not silently reset it. Use `nosh refresh installation --project-only` when you choose to start
that workspace configuration again.

Both refresh modes preserve source files, host agent logins and configuration,
Codex history and session state, signing material, policy and audit evidence,
QEMU disks, and shared images and caches. Refresh does not run a global Docker
prune or purge other workspaces. Container writable-layer removal remains an
explicit choice.

## Recovery

Refresh records its plan, verified replacements, backups, and completed steps in
`${XDG_STATE_HOME:-~/.local/state}/nosh/refresh/runs/RUN_ID`. It stages its recovery
code outside the installation being removed. A cancelled final confirmation
leaves preparation available for a later resume.

```sh
nosh refresh installation --resume RUN_ID --dry-run
nosh refresh installation --resume RUN_ID
```

Use the exact recovery command printed by the failed run if the launcher or
package is temporarily unavailable. That command uses the staged controller.
Resume checks recorded identities and skips completed steps; it does not assume
an interrupted uninstall or reinstall completed successfully. A pending refresh
keeps the workspace reserved against new Nosh launches until recovery completes.
A full refresh also retains its Guard installation reservation after interruption,
so other managed launches remain paused until the recorded recovery releases it.
The user-side installation reservation persists too. Complete the recorded
recovery before starting another ordinary workload or image build.

`nosh setup refresh` remains a separate, informational host-status action.
For removal without reinstalling, see
[uninstall and reinstall](nosh-setup.md#uninstall-and-reinstall).

## Codex profile changes

Codex mounts the host profile read/write. Settings, credentials, indexes, and
history changes are visible directly; there is no configuration acceptance
baseline, snapshot, or separate Codex state directory. A changed mount identity
requires recreating the container or VM. Ordinary file edits and token refreshes
do not invalidate a launch.

The host BPF session monitor applies append-only flags asynchronously. Missing,
disabled, or degraded monitoring produces a launch warning and does not block
access. See [monitor setup](../bpf/nosh_sessions/README.md).
