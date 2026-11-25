# Repository settings and host management

`nosh setup` opens the localhost web workspace. Choose Development, Build, or
Runtime, then its mode. BUILD supports Unmanaged and Observe. Drafts remain
editable across navigation until Save; validation and revision checks precede
execution. Activity provides logs and an interactive terminal for running jobs.
See [Nosh setup](nosh-setup.md) for prerequisites and service lifecycle.

## Project settings

Choose **Settings** to view or edit execution environments, Guard paths,
policy tooling images, signing prerequisites, container-build
permissions and limits, and QEMU directories. Save stores the form values;
Cancel discards unsaved edits, and Reload reads the current revision. Actions
use saved settings and show their command before running. Installation uses
`nosh install`.

Host settings remain in private XDG configuration storage under
`nosh/repositories/<workspace-hash>/profile.json`. They are bound to the workspace
and Nosh installation and use revision checks to prevent concurrent overwrites.
Existing current-version host settings are retained. Old Config runtime fields
are ignored: `.nosh/setup.json` is the sole source of DEV/BUILD/RUN configuration.
An unchanged workspace retains its settings. A changed workspace identity stops
the operation with the saved and current identities and an explicit reset command.

## Explicit workspace reset

The development installation test helper, `./reset.sh`, always preserves the
entire project `.nosh` directory. The workspace refresh below is a separate,
explicit operation that replaces project settings.

Use `nosh refresh installation --project-only --workdir /path/to/project` to review and confirm
a reset. It backs up raw setup and host settings, including unsupported schema
versions, then replaces workspace setup and private host/source bindings with
current defaults. It clears this workspace's active policy authority while
retaining policy inputs, archived approvals, audit records, and review evidence.
Source files, Codex history and credentials, QEMU disks, and shared caches remain.
Container writable layers are removed only when individually selected.

Setup never resets settings or resumes an old reset journal merely because it
was opened. Schema mismatches report saved and supported versions plus change
notes from `config/nosh-schema-changes.json`; choose a matching installation or
review an explicit file update. Startup never converts or overwrites an
unsupported configuration. Refresh keeps its own private backups and resumable journal.
See [refresh and recovery](nosh-refresh.md) for preparation and recovery commands.

`nosh setup refresh` inspects saved host/workload state.
`nosh setup refresh --privileged` explicitly uses sudo to verify Guard state.
Saving a configuration or refreshing informational status does not activate policy.

### JSON format versions

Project `setup.json`, `project.json`, and raw policy backups already declare
integer `schemaVersion` fields. Format versions change when an incompatible
format is introduced; `revision` tracks edits independently. Project and
personal `aliases.json` files use the following versioned storage format:

```json
{
  "kind": "NoshAliases",
  "schemaVersion": 1,
  "aliases": { "c": "codex resume" }
}
```

The aliases editor still exposes names and commands. Unversioned alias maps are
left untouched and reported as unsupported; explicitly wrap the original map
in the `aliases` field above to update it. A missing or unsupported version
reports the saved version, supported version, file path, and format-change
notes. Neither startup nor installation reset performs that update.

## QEMU storage

**Settings** includes two independent directory fields:

- **QEMU runtime directory** (`host.qemuRuntimeDir`) selects the parent for
  temporary session, image-build, and image-preparation files. It must exist
  and be writable. Each operation creates and cleans up a private child directory.
- **QEMU persistent directory** (`host.qemuStateDir`) selects the root for VM
  disks and session state, retained logs, and audit records.
  Stop this project's persistent sessions before changing it. Existing files
  remain in their original location; changing this setting does not migrate them.

Use normalized absolute paths, or leave fields blank for the existing defaults.
Persistent storage defaults to `${XDG_STATE_HOME:-~/.local/state}/nosh/qemu`.
The explicit `nosh --qemu --state-dir` option overrides the saved project path;
`--runtime-dir` overrides the temporary directory. Session and audit commands
resolve the same persistent root using `--workdir`. Prepared builder images
retain their separate `qemuPreparedImage` destination. Temporary storage and
prepared-image publication may use different filesystems.
Base images shared by persistent sessions and test runs live in
`${XDG_CACHE_HOME:-$HOME/.cache}/nosh/qemu/<sha256>.qcow2`. Cache leases protect
running VMs; persistent disk references protect backing images between runs.
Explicit session directories are registered for subsequent workspace cleanup.

## Policy and audit controls

**Tools policy** provides history collection with
repository, directory, or all-history scope; report review; policy checking;
and application of an exact reviewed digest. **Project → NET Policy** opens NET input management for the selected environment.
Runtime Review/Activate remain in the environment editor.

**Logs → View** provides status, view, follow, full verification,
and export to a new private directory. It uses the persistent-QEMU broker when
only QEMU is selected, otherwise Guard. The commands remain available through
`nosh audit` and `nosh --qemu audit`. **Logs → Settings** displays the audit
configuration; currently fixed fields remain read-only.

## Portable settings

**Import/Export** contains four transfer dialogs. Paths may be absolute or
relative to the current project. Export creates a new file; Import validates
before replacing settings and does not run setup actions or activate policy.

- **Settings** transfers editable host and audit configuration, including QEMU
  paths. Workspace bindings, credentials, and local review selections stay local.
- **CI** transfers all DEV/BUILD/RUN workloads plus their complete pinned NET
  input dependencies. It clears agent-state and activation selections.
- **NET Policy** transfers the project's referenced input library. Import adds
  review material; select it explicitly in **Project → NET Policy**.
- **Tools Policy** transfers the selected report's rules, evidence, and review
  drafts in a self-contained tar bundle. Import selects a private project-scoped
  copy, clears the applied-policy digest, and requires a new review. Evidence
  databases can make these bundles large.

**CI and transfers** shows the workload overview and offers **Run BUILD CI**. Leave
the CI-file field empty to run the saved project, or choose an exported CI file.
The existing CLI commands for the **CI** transfer remain:

```sh
nosh setup settings export --output /path/to/new-settings.json
nosh setup settings import --profile /path/to/settings.json --workdir /path/to/project
nosh setup ci --profile /path/to/settings.json --output-dir /path/to/new-ci-output
```

CI files use `NoshSetupSettings` version 2, the canonical Setup project model,
and a complete embedded NET library. Older portable versions are not accepted.
Export refuses to overwrite an existing file. Import validates before saving,
replaces the project settings, and clears agent-state and activation selections.
Host credentials, host build permissions, and deployment authority are not imported.
Old portable Config profiles are not accepted. Review command arguments before
sharing exported project settings.

CI executes the selected file's BUILD workload through the normal Setup planner
without changing the saved project settings. It stops on failure and writes a
private `build.log` and `result.json`, including status, exit code, settings digest,
and declared artifact hashes. Image archive builds continue using the image
coordinator's artifact output and host authorization. Raw build logs may contain
sensitive output and are not sanitized sharing artifacts. Successful builds are
not policy approvals.

`nosh setup export --output FILE` remains the separate **pinned evidence export**
for review, including image/policy/artifact references; it is not a settings file.

## Available prerequisites

Setup uses the localhost web service and a separately supplied setup image.
See [Nosh setup](nosh-setup.md) for prerequisites, lifecycle, and browser workflows.
There is no Textual or pip bootstrap. Existing CLI transfer commands remain available.
