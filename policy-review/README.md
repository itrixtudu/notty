# Nosh setup and policy review

`nosh setup` opens this application at an exact `http://127.0.0.1:<port>`
origin. It combines the project editor, jobs and terminals, network review,
and tool review. See [web setup](../docs/nosh-setup.md).

The dedicated image is built from `docker/Dockerfile.nosh-setup` with the
repository root as its context. The launcher builds a missing
local image (`NOSH_SETUP_UI_IMAGE`, default `nosh-setup:latest`), checks its
identity and setup ABI, and reuses existing images. Builds may acquire dependencies inside Docker.
It runs the image with `--network none`; the only browser listener belongs to
the user-owned Python host helper and binds to `127.0.0.1`. The helper proxies a
private Unix socket. Docker, Guard, signing keys, and the user home are not
mounted into the UI container.

A short-lived single-use fragment token establishes the browser session.
Requests require its cookie, the exact Host/Origin, and a mutation header.
Network graphs are served through the same authenticated origin. Each review
has its own server-selected ID, frozen inputs, and private output directory;
concurrent sessions do not share process-global input/output paths.

The graph editor preserves digest-bound `NoshPolicyDecisionSet` review.
Signing, approval validation, and activation use existing host operations.
Saving choices never activates a policy.

## Network review flow

Choose Allow or Deny for each connection; draft progress saves automatically.
Wait for **Progress saved** before leaving. If saving fails, retry or download
JSON under **More options**. **Show remaining** finds unfinished choices.

Open **Review selections**, enter the reviewer, acknowledge the review, and
choose **Save reviewed policy**. Resolve any listed application prerequisites,
then return to **Network** in setup for explicit Apply, or use **Copy apply command** in a host terminal. Saving a
review does not activate it; the host verifies and signs the exact selection.
Editing a finalized review removes its apply command until it is saved again.

## Tool activity review

`/tool-review` uses the same review styling and draft autosave workflow for
the saved output of `scripts/audit-codex-tools.py`. It classifies command-form
activity as Expected, Investigate, or Unreviewed; those labels are not
executable rules. Network review and its signed decision formats remain separate.

On the host with Docker available, initialize an audit and choose **5 — Open
review UI**, or reopen a saved report:

```sh
nosh tools init
# Or reopen an existing report:
nosh tools review --review /absolute/path/to/audit-report
```

Both commands open the same setup service and register the exact saved audit.
No rescan or separate UI container is needed. `--no-browser` prints the URL.
The UI receives frozen copies of the redacted inputs and optional original
request evidence, with bounded private outputs. Saved decisions are returned
to the original report by the host helper after checking their snapshot
binding. Source history, active Codex configuration, signing keys, and Docker
sockets remain outside the container.

Use `nosh setup stop --workdir /path/to/project` to stop the service. Saved
reviews survive restart; reopen setup to resume them.

Classify activity individually or use **Select all filtered** across pages
and **Apply choice to selected**. Bulk actions display affected form/request
counts, including selections hidden by the current filter. Scanner suggestions
require explicit confirmation. Use **Show remaining** to find unfinished choices.
Notes and source references are available under each form's evidence disclosure.

Drafts autosave as `review/draft.json`. **Review selections** requires all forms,
a reviewer, acknowledgement, and a complete audit before saving
`review/proposal.json`. Both documents use tool-specific versioned formats,
bind to the exact input hashes, and declare `enforcing: false`. Changing choices
invalidates the current finalized status until saved again. **More options**
provides downloads and same-snapshot imports; imports require renewed
acknowledgement. Failed saves retain edits and offer Retry. The separate existing
escape-rule panel is informational; rule edits and capability enforcement are
outside this workflow.

Container-based validation:

```sh
cd policy-review
npm run test:run
npm run build
```

The optional `scripts/tool-review-browser-smoke.mjs` runs against a temporary
production server and synthetic audit. Run it from the repository root inside
a container with Playwright and Chromium available; `NOSH_PLAYWRIGHT_MODULE`
can point to an externally installed Playwright `index.mjs`. It checks selection,
pagination, autosave/reload, failed-save recovery, proposal export/import,
keyboard access, and mobile overflow. Screenshots default to
`/tmp/nosh-tool-review-screenshots` (`NOSH_TOOL_REVIEW_SCREENSHOTS` overrides it).

Reports are limited to 25 MiB combined; drafts, proposals, and imports to 8 MiB.
Inputs and output must be private, caller-owned regular files/directories;
symlinked inputs are rejected. Changed inputs require a new audit directory.
Missing Docker, an outdated image, or startup failure leaves terminal review
available. No active permissions are changed by this tool.

Browser acceptance after rebuilding the managed UI image:

- Check incomplete review → automatic save → refresh restores choices.
- Check keyboard navigation and requirement links, including reviewer fields.
- Check failed saves display Retry and retain edits; downloading remains available.
- Check completed review and blocked evidence show distinct statuses, and
  changing a saved decision immediately removes the old apply command.

## Authoritative use and development

Use `nosh setup` or `./scripts/profile-build-and-review.sh --cache-mode cold`
for operational review. The setup launcher verifies its exact local image,
`io.notty.setup.ui-abi=1`, and the Unix-socket service health before exposing
the loopback endpoint. Stop it with `nosh setup stop --workdir PATH`.

The image build entrypoint is `./scripts/build-nosh-setup.sh` from the repository
root. Building is an explicit operator action. It runs the application tests
and production build, then packages production dependencies, terminal assets,
and the Unix-socket server. Provide missing dependencies before building.

Inside a development container, use `npm run test:run`, `npm run build`, or
`npm run dev -- --hostname 127.0.0.1`. A development server can render the
editors and inspect example/imported graphs, but does not have the host helper's
session and action interfaces. It is not an authoritative review launcher.
Run all package-manager commands inside containers.

## Temporal review

The timeline is a non-authoritative view over the frozen semantic graph. Use
its playhead, playback rate, cumulative/window mode, and domain filters to see
when captured relationships became relevant without changing the graph or any
policy decision digest. Process events may be exact points; DNS, network, and
filesystem evidence is commonly represented as an aggregated first/last
observation window. Untimed evidence remains visible and is labeled as such.

The timeline does not claim call-by-call replay. Exact occurrence playback
requires a future bounded, digest-bound temporal evidence stream rather than
reconstructing events from aggregate counts.

## Selecting policy

Ctrl/Cmd-click graph nodes, observation edges, or proposal nodes to build a
multi-selection. Shift-click proposals in the proposal list to select a range,
or use **Select all**. A required shared rationale can then apply Accept,
Reject, or Needs review to the selected proposals.

**Allow selected telemetry** resolves selected observation edges through their
exact `observationRefs`, and selected endpoint nodes through an unambiguous
typed peer identity. It accepts only existing digest-bound proposals whose
effect is `allow`. Unlinked, ambiguous, or monitor-only telemetry is reported
and left unchanged; the browser never manufactures a broader rule or mutates
the frozen graph. Restrictive or conditional target mappings still require
their individual projection acknowledgement.

**Unsigned selected-rule iptables sketch** is a legacy, operator-readable
syntax aid for accepted, exact, static IPv4/IPv4-CIDR egress proposals in the
current selection. It renders only those selected rules followed by default
deny; it does not invent RFC1918, DNS-port, or other containment invariants.
Unsupported, FQDN, ingress, restrictive, and unaccepted proposals remain
visible instead of being silently omitted. The downloaded shell script only
prints deterministic `iptables-restore --noflush` input and never calls a
firewall, privilege, or Nosh activation command.

The embedded manifest marks the artifact as an unsigned, render-only,
activation-ineligible browser sketch. It is not a DecisionSet, PolicyIR, or
target projection. Use the complete canonical DecisionSet and server-side
gateway compiler for `gateway-iptables`, `gateway-pf`, `gateway-ipfw`, or
`gateway-ipfilter`; only explicit target context may define non-reviewable
containment invariants or managed-DNS behavior. Approval, grant, and live
verification remain separate enforcement steps.

## Load a Nosh review

The application uploads a materialized `NoshSemanticGraph`, not a raw build
profile directory. Convert a verified private profile into a review bundle,
then either upload its materialized JSON or serve the graph on loopback:

```console
nosh review bundle \
  --profile "$PROFILE" \
  --sbom-source sbom-001/source.spdx.json \
  --sbom-image sbom-001/image.spdx.json \
  --output review-001

nosh review inspect \
  --bundle review-001 \
  --json > review-001.graph.json
```

Choose **Open graph** and select `review-001.graph.json`. For visualization
only, `nosh review bundle --allow-missing-sbom` preserves explicit missing-SBOM
coverage; it does not make that degraded review eligible for approval.

The URL alternative is:

```console
nosh review serve --bundle review-001 --origin http://localhost:3001
```

Choose **Open URL** in the application and paste the unguessable loopback URL
printed by the command. Live Hubble imports remain non-authoritative and cannot
be exported as an approvable DecisionSet until Guard freezes them into a new
review bundle.

To compare a package change, create the second bundle with
`--baseline review-001`. Only activity that executes during the new capture can
appear in the graph; a build profile does not continue watching the project
after it finishes. The root README's
[package-request walkthrough](../README.md#prove-that-a-newly-added-package-request-is-observed-and-denied)
shows the complete baseline, recapture, selection, and enforcement boundary.

The canonical formats and end-to-end approval/gateway workflow are documented
in `../docs/nosh-policy-review.md`.

## Approve the tool environment

After saving a complete tool proposal, use **Enforced capabilities**
to bind its evidence to a host workspace. Read-only is the default; allowing
implementation writes and acknowledging the enforcement limits are explicit
choices. **Save environment policy** writes `review/environment-policy.json`
and prints its exact digest. The browser never activates host policy.

Use `nosh tools check` and `nosh tools apply --policy-digest …` on the host,
or **Tools** in `nosh setup`. Nosh mounts the applied revision
read-only inside Docker and constrains the filesystem around stock Codex.
Tool activity classifications remain informational. See
[the full workflow and limits](../docs/nosh-tool-policy.md).

The tool review displays the audit's history scope and exclusion counts.
`nosh tools init` selects the current checkout, directory subtree, or all available
history; every choice covers all recorded dates. Scoped audits with unattributed
requests remain incomplete and cannot finalize a proposal. Historical scope is
review evidence and does not change the workspace permissions being approved.
