# Nosh documentation

This page is the entry point for installing Nosh, configuring a repository,
finding retained data, and reviewing its security and audit boundaries.

## Start here

1. Follow the [quick start](../README.md#quick-start) for a source checkout, or
   install the [Ubuntu Debian package](nosh-debian-package.md).
2. Use [initialize a workspace](../init.md) for project setup and the
   Guard policy lifecycle.
3. Open [`nosh setup`](nosh-repository-config.md#host-setup) to select
   Docker, persistent QEMU, images, policies, and required auditing for a
   repository.
4. Read [build, development, and run workloads](nosh-workloads.md) before
   choosing images or sharing agent homes.
5. Use the [Nosh examples](../EXAMPLES.md) for complete local, Collab, offline,
   Guard, and audit-evidence workflows.
6. Check the [audit ledger commands](nosh-repository-config.md#policy-and-audit-controls)
   to view, follow, verify, or export the current project's records.

## Logging and audit evidence

The signed project activity ledger, historical Codex tool review, network-policy
evidence, and build/CI evidence are separate records with different capture and
trust boundaries:

- [Canonical project activity ledger](nosh-guard.md#canonical-project-activity-ledger)
  defines the append-only record chain, signed checkpoints, captured conversation,
  Collab, terminal, tool, and available network events, and the exact trust limits.
- [Audit ledger commands](nosh-repository-config.md#policy-and-audit-controls) covers
  Setup's **Audit logs** actions and `nosh audit status`, `view`, `follow`,
  `verify`, and `export`. `events.jsonl` is the standard JSON Lines projection for
  Alloy, Vector, Fluent Bit, Filebeat, OpenTelemetry Collector, Loki/Grafana, and
  Graylog; retain the complete signed bundle for verification.
- [Persistent-QEMU audit ledger](nosh-qemu.md#host-witnessed-audit-ledger)
  explains the host-side broker, reset-safe storage, guest capability boundary,
  offline queries, and currently incomplete QEMU network coverage.
- [Tool activity policy](nosh-tool-policy.md) covers historical Codex tool-request
  review, MCP filtering, enforcement modes, and known limits.
- [Build evidence and CI artifacts](nosh-build-profiling.md#evidence-and-ci-artifacts)
  covers build logs, manifests, portable artifacts, and publication boundaries.
- [Project container image outputs](nosh-image-build.md) covers rootless and
  disposable-QEMU archive builds, private host policy, and explicit import.
- [Managed HTTP capture contract](nosh-http-capture-contract.md) describes request,
  response, body-hash, provenance, and completion records when HTTP capture is
  enabled.
- [Basic authentication boundary](basic-auth-boundary.md) documents access to the
  browser terminal, Collab, and audit APIs.

The mounted Codex and Collab JSONL files are writable source data. The durable
artifact is the redacted copy accepted by the host ledger. The chain detects
changes to retained records, but host root or the ledger owner can still delete
the ledger or roll it back to a valid signed prefix. Independently retain the
signing key ID and final head hash with verified exports when that threat matters.

## Host and VM data

| Data | Default host location | Lifetime and reset behavior |
| --- | --- | --- |
| Repository settings and binding | `${XDG_CONFIG_HOME:-$HOME/.config}/nosh/repositories/<workspace-key>` and `${XDG_STATE_HOME:-$HOME/.local/state}/nosh/repositories/<workspace-key>` | Private host state; see [settings and policy boundaries](nosh-repository-config.md#host-setup). |
| Guard activity ledger | `/var/lib/nosh-guard/audit` | Host-owned data outside runner containers; see the [canonical ledger](nosh-guard.md#canonical-project-activity-ledger). |
| Persistent VM files | `${XDG_STATE_HOME:-$HOME/.local/state}/nosh/qemu/<name>` | Retains the guest disk and Docker images. `nosh --qemu reset` deletes this managed session directory after the VM stops; see [persistent Codex sessions](nosh-qemu.md#persistent-codex-sessions). |
| Persistent-QEMU audit state | `${XDG_STATE_HOME:-$HOME/.local/state}/nosh/qemu/.audit` | Lives outside VM exports and the reset directory, so VM reset retains it; see the [host-witnessed ledger](nosh-qemu.md#host-witnessed-audit-ledger). |
| Codex profile and history | `${CODEX_HOME:-$HOME/.codex}` or the path selected with `--codex-home` | Remains on the host and is mounted into the managed environment. Resetting the VM does not roll it back. |

The [QEMU isolation and evidence](nosh-qemu.md#isolation-and-evidence) section
describes disposable test guests. [Persistent Codex sessions](nosh-qemu.md#persistent-codex-sessions)
documents daily-use VM lifecycle, profile locks, virtiofs exports, access modes,
logs, reset behavior, and persistence validation. Use
[refresh the pinned guest](nosh-qemu.md#refresh-the-pinned-guest) when updating its
base image.

Persistent QEMU currently records `network.capture.incomplete` until a
host-observed network sensor is configured. Its ledger must not be interpreted as
complete DNS, L3/L4, or HTTP evidence.

## Policy and enforcement

- [Nosh Guard](nosh-guard.md) is the operational reference for installation,
  host requirements, trust boundaries, sensors, runtime modes, evidence,
  lifecycle, and current limitations.
- [Semantic Policy Review](nosh-policy-review.md) covers evidence graphs,
  decisions, signatures, grants, projection, and activation eligibility.
- [Docker build profiling](nosh-build-profiling.md) covers BuildKit collection,
  private and portable artifacts, CI handoff, and reviewed-policy smoke tests.
- [Tool activity policy](nosh-tool-policy.md) defines container tool restrictions
  and the distinction between reviewing history and activating a policy.
- [Managed HTTP capture](nosh-http-capture-contract.md), the
  [external gateway](nosh-gateway.md), and the [live eBPF egress proof](nosh-egress-poc.md)
  document the separate network-observation and enforcement paths.
- [Build and restriction matrix](nosh-profile-matrix.md) lists the supported
  combinations and what each validation asserts.

## Interfaces, collaboration, and operations

- [Interface architecture](interface-architecture.md) maps terminal, MCP, HTTP,
  SSE, WebSocket, and Next.js boundaries.
- [Collab tasks and terminal controls](collab-tasks.md) explains task panes,
  terminal controls, and browser acceptance checks.
- [Ubuntu Debian package](nosh-debian-package.md) covers package contents,
  installation assumptions, and uninstall behavior.
- [One-rebuild UI validation](batch-validation-2026-09-08.md) records the dated
  browser and Collab acceptance batch; treat it as validation history rather than
  current setup instructions.
- [Offline inventory attribution](nosh-inventory-syft-notice.md) records the
  bundled inventory tool's provenance and scope.
- [Security policy](../SECURITY.md) gives the supported-version, reporting,
  scope, and safe-harbor rules.
- [Contributing](../CONTRIBUTING.md) describes repository workflow and
  container-only validation requirements.

Run the repository's Docker-backed release baseline from the host with
`./scripts/release-audit.sh`. Docker is mandatory; package-manager commands,
tests, builds, audits, and packaging do not fall back to the host.
