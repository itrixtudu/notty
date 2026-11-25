# Nosh managed HTTP capture contract

The managed HTTP collector is an independent observational/content-assurance
stream. It does not replace cgroup-scoped eBPF network evidence and must not be
used to invent DNS or socket correlations.

## Managed runtime

Run the wrapper inside exactly this pinned image:

```text
mitmproxy/mitmproxy:12.2.3@sha256:00b77b5d8804c8ad18cb6caefbf9d5849e895e8986c5ce011f4ae30f4385962f
```

The wrapper interface is:

```text
scripts/nosh-mitmproxy-capture.sh \
  --run-id RUN_ID \
  --run-root /private \
  --evidence /private/evidence/http.ndjson \
  --cas-root /private/http-cas \
  --mode observe|offline-replay|live-buffer-verify \
  --image-digest sha256:00b77b5d8804c8ad18cb6caefbf9d5849e895e8986c5ce011f4ae30f4385962f \
  --addon-digest sha256:ADDON_FILE_DIGEST \
  --wrapper-digest sha256:WRAPPER_FILE_DIGEST \
  [--content-manifest /private/review/http-content-manifest.json] \
  [--listen-host 127.0.0.1] [--listen-port 8080] \
  [--confdir /private/mitmproxy-conf] \
  [--max-body-bytes 536870912] \
  [--max-cas-bytes 8589934592] [--max-cas-objects 10000]
```

`--content-manifest` is forbidden in `observe` and required in both enforcement
modes. Response buffering has a 512 MiB hard ceiling; a smaller per-run ceiling
may be selected with `--max-body-bytes`. The wrapper passes only these private
environment values to the addon:

- `NOSH_HTTP_RUN_ID`
- `NOSH_HTTP_RUN_ROOT`
- `NOSH_HTTP_EVIDENCE_PATH`
- `NOSH_HTTP_CAS_ROOT`
- `NOSH_HTTP_CAPTURE_MODE`
- `NOSH_HTTP_CONTENT_MANIFEST` in a reviewed enforcement mode
- `NOSH_HTTP_MAX_BODY_BYTES`
- `NOSH_HTTP_MAX_CAS_BYTES`
- `NOSH_HTTP_MAX_CAS_OBJECTS`
- `NOSH_HTTP_COLLECTOR_IMAGE_DIGEST`
- `NOSH_HTTP_COLLECTOR_ADDON_DIGEST`
- `NOSH_HTTP_COLLECTOR_WRAPPER_DIGEST`

`--run-root` is an explicit mode-0700, owner-controlled containment boundary.
The evidence file, CAS root, confdir, and reviewed manifest must be strict
children of that boundary. Filesystem root, symlinked ancestors, and broad
system directories are rejected before any mkdir or chmod.

The three collector digests are mandatory. The image digest must equal the pin
above, and the wrapper verifies the mounted addon and itself before starting
mitmdump. Terminal stats repeat all three values; managed source validation
requires the orchestrator's independently computed expected identity.
Before creating the capture network, the manager verifies that this exact image
reference already exists in the local Docker image store. The managed run uses
`--pull=never`; image acquisition is never part of a measured build.

The wrapper creates a mode-0700 mitmproxy confdir (by default
`CAS_ROOT/mitmproxy-conf`). The orchestrator must wait for the public CA at
`CONFDIR/mitmproxy-ca-cert.pem` before starting BuildKit, and may mount only
that public certificate into the workload. The CA private key remains inside
the private confdir.

The process exits nonzero on addon initialization or normalization failures.
The orchestrator must treat unexpected process exit, absent terminal stats, or
an incomplete terminal stats record as incomplete evidence.

## Output and completion

The addon creates private mode-0600 NDJSON with exclusive-create semantics,
matching
`config/nosh-guard/schemas/http-exchange-evidence.schema.json`. It writes
mode-0400 response objects below `CAS_ROOT/objects/sha256/`. In observe mode it
also atomically publishes a mode-0400 immutable full capture manifest below
`CAS_ROOT/manifests/` when at least one response is safely replayable. Query
values, credentials, cookies, exact redirect locations, and raw provider
identifiers never enter normalized NDJSON; exact request targets and exact raw
Location header values are bound by digest. A redirect's resolved/sanitized URL
is display-only.

Each managed request record includes the private downstream tuple
`clientAddress:clientPort -> proxyAddress:proxyPort`. Correlate that exact tuple,
pass, and timestamp with independently collected eBPF L4 evidence to prove that
the build used the managed proxy. This downstream tuple does not attest the
proxy-to-origin route: it is published only as `destinationRole:
workload-to-proxy`, which Review treats as a non-authoritative correlation and
never as origin authority. Until a separately scoped proxy-leg eBPF collector
attests that route, capture reports `managed HTTP origin route lacks independent
proxy-leg L4 provenance` and remains incomplete. Provider-observed
`upstreamDestination` also remains non-authoritative. Private source tuples are
omitted from portable review data.

Exactly one `http-capture-stats` record must be the final NDJSON record.
Capture is complete only when all of these hold:

- `complete` is true;
- `captureAuthority` is `managed`;
- `captureMode` is `managed-proxy`;
- `coverageGaps` is empty;
- `errors`, `incompleteBodies`, and `droppedRecords` are zero;
- the mitmdump process exits successfully.

After reading and validating the private file, the orchestrator creates the
ordinary build source descriptor with:

```js
createHttpEvidenceSourceDescriptor({
  file: 'raw/http.ndjson',
  content: privateNdjsonBuffer,
  required: true,
  expectedCollectorIdentity: {
    collectorImageDigest,
    collectorAddonDigest,
    collectorWrapperDigest,
  },
})
```

The returned descriptor retains the private `content` buffer so it can be
passed directly in `BuildProfileStore.finalizeRun({ sources })`. It is named
`http`, uses `format: 'ndjson'`, binds byte and record counts plus SHA-256, and reports either
`nosh-http-capture-complete` or `nosh-http-capture-incomplete`. When managed
HTTP capture is requested, `http` must be added to the build run's required
sources; it must remain absent when basic learn is selected.

The managed orchestration interface is:

```js
const session = await startManagedHttpCapture({
  runId, bundleDir, dockerfile, scriptsDirectory,
});
const buildInputs = managedHttpBuildOptions(session);
const { records, source, contentManifest, contentManifestPath } =
  await stopManagedHttpCapture(session);
const http = correlateManagedHttpEvidence(records, {
  networkAttempts,
  proxyIpv4: session.proxyIpv4,
  proxyPort: session.proxyPort,
  contentManifest,
});
cleanupManagedHttpCaptureNetwork(session);
```

`source` already retains its private NDJSON `content` for source
materialization. `contentManifest` is the verified full private capture index;
`contentManifestPath` names its immutable store object. Correlation adds CAS
membership only after the manifest entry, normalized response (including exact
raw Location digest), and stored object all verify. Cleanup errors retain exact
container/network identifiers on `error.managedHttpResources` for bounded
operator recovery.

Every capture attempt labels its Docker container and owned network with a
unique `io.notty.guard.http-attempt` value and records their full immutable
IDs. Cleanup targets those IDs after checking ownership. A name conflict never
authorizes removing the existing container. If Docker loses a creation reply,
the manager inspects the attempt label before deciding what it owns; an
unresolved outcome retains the container/network/CA cleanup metadata for retry.
Borrowed runtime bridges are never removed by the capture manager.

Docker commands have a 20-second timeout, with one 30-second startup deadline
covering creation and readiness. Failure reports retain collector exit state
and at most 40 redacted log lines before removal. Log collection has a separate
three-second timeout and 16-KiB read bound. Cleanup errors preserve the original
startup failure alongside the cleanup failure.

The CA directory is created exclusively and has a private ownership receipt
bound to its device/inode. Cleanup refuses a replaced directory or missing
receipt. A warm build pass receives the cold pass's `caOwner` explicitly so
both use one CA; the network-owning cold session cleans it up after the passes
finish. Shared cleanup waits until every pass collector is confirmed removed,
including a warm start whose Docker result was lost. An uncertain collector or
failed network removal retains the CA. Build failures retain the private staging
directory and a mode-0600 `http-capture-cleanup.json` receipt with every pass's
resource IDs and ownership details until cleanup is proven complete. Evidence
archives exclude the CA directory and remain available independently of cleanup.

## Content modes and imports

- `observe` never accepts or applies a policy. It records exchanges and stores
  fully observed, bounded, non-range response bytes by content digest only when
  the request is not credentialed and its request identity is unambiguous.
  HEAD, interim 1xx, partial 206, and 304 responses are not replay candidates
  because they do not bind one complete terminal representation and its length.
  A generic 1xx/upgrade is also a blocking capture gap and cannot create HTTP
  authority; it is not treated as an ordinary URL-restricted exchange.
  Per-run CAS persistence is
  capped at 8 GiB and 10,000 objects (and can be lowered); exceeding either
  quota records `cas-quota-exceeded` without failing the observational stream.
- `offline-replay` refuses upstream response bodies and returns only a verified
  object named by the reviewed manifest.
- `live-buffer-verify` buffers the complete upstream body and releases it only
  after its status, size, and digest match the reviewed manifest.

`coverageGaps` describes capture/routing loss and alone controls HTTP capture
`complete`. `contentAssuranceGaps` separately describes responses that cannot
enter CAS/native-integrity assurance (credentials, interim/partial responses, ambiguity,
oversize, or incomplete bodies). Those content gaps remain visible without
erasing an otherwise exact URL observation.

Managed NDJSON is capped at 128 MiB and 1,000,000 records. The producer keeps
64 KiB and one record in reserve for terminal stats; reaching either bound
fails the proxy closed and records `dropped-records`/`provider-loss` instead of
writing an artifact that the manager cannot safely ingest.

`normalizeBurpHarImport()` accepts a private in-memory HAR document and emits
the same normalized record types, but permanently marks every record and its
terminal stats as `review-only` / `manual-import`. Manual Burp exports can aid
review but can never satisfy managed-capture completeness. Imports are capped
at 100,000 exchanges and 64 MiB for each decoded request or response body.
This remains a library adapter, with no public HAR import command or Setup upload
flow. The optional Burp integration below uses the managed mitmproxy recorder;
it does not promote manually imported HAR records to managed evidence.

## Debug sessions and post-profile inspection

The manager additionally accepts `phase: build|dev|run` and
`purpose: evidence|debug`. `debug` is observational: it records private native
flows while preserving chunk delivery. Its archives never create policy or CAS
authority. `pass: cold|warm` selects separate output directories with one CA for
a compare build; `networkName` borrows an existing runtime bridge without owning
its removal. Runtime pins `proxyIpv4` to the allocated free gateway slot and
checks the actual assignment before admitting the runner.

The debug wrapper options are `--phase`, `--purpose debug`, `--flows`, and
`--debug-log`, with every output confined below the private run root. Debug
recording is bounded to 8 MiB per HTTP body/WebSocket history, 256 MiB per native
archive, 64 MiB of active payload buffers, 256 active recorded flows, and 10,000
saved flows. Metadata has a separate bounded writer. Truncation and interrupted
flows set the private terminal stats incomplete; bytes continue downstream.
Full credentials and payloads remain in private capture artifacts. Portable review
continues to use normalized, redacted records.

The collector is stopped, its actual Docker exit status inspected, and its
container removed before completion is accepted. Debug terminal stats must bind
the archive size. A partial stream, failed exit, or missing stats cannot become
a complete archive. The capture index records complete/partial/failed separately
from policy eligibility. Private evidence is retained for diagnosis, including
failed build captures that produced usable files.

`managedHttpRuntimeOptions(session)` supplies proxy environment and the single
public-CA mount. The guarded runner creates a combined trust bundle in its
private temporary home before releasing the application; shell exec sessions
inherit the same environment. The runtime session and cleanup identifiers are
persisted so stop, removal, and daemon recovery can contain the collector.
`capture-owner.json` binds the private run and artifact paths to its workload
owner; an editable user index cannot authorize viewing another user's archive.

`nosh capture open RUN_ID [--port PORT]` loads the indexed archive in a
loopback-only mitmweb process. DEV/RUN archives require the existing root
management boundary (`sudo nosh capture open RUN_ID`). The viewer starts no
proxy listener. Capture indexes contain paths/status only, not payloads.

The container-only `scripts/smoke/http-capture.mjs` exercises a local HTTPS
origin, trusted Node/curl clients, missing client CA rejection, SSE first-chunk
delivery, WSS echo, native-flow reopening, and authenticated mitmweb inspection
with loopback-only publishing. Supply a local Node 24+ image through
`NOSH_CAPTURE_SMOKE_IMAGE`; curl can be in that image or an explicitly supplied
`NOSH_CAPTURE_SMOKE_CURL_IMAGE`. The test driver also requires the pinned
mitmproxy image, Docker CLI access, and openssl; the test never acquires
dependencies. The viewer uses port 18081 unless
`NOSH_CAPTURE_SMOKE_VIEWER_PORT` selects another free port. Bind repository and scratch
paths identically inside the test container and on the Docker host. Its optional
`upstreamCaPath` mounts only the fixture's public origin CA and retains upstream
certificate verification.

## Optional Burp Community inspector

Burp supports ordinary DEV/RUN inspection and diagnostic profiling. Use the
runtime inspector selection for ordinary workloads and the profile-specific
HTTPS capture setting or `--http-capture burp` for a profiling job.

Traffic is routed workload → Burp Community → mitmproxy recorder → destination.
The archive contains requests forwarded by Burp, including edited requests and
Repeater traffic; requests dropped inside Burp are not present. These captures
never grant policy permissions or prove the workload's original origin traffic.

Burp's desktop is available through an authenticated localhost browser page.
An owner-managed host relay binds only to `127.0.0.1` and forwards the browser
connection to the verified Burp container on its internal Docker network. This
keeps the desktop reachable without granting Burp a direct external network.
Closing the page disconnects the display. A profiling session stays available
after its workload ends. Ordinary inspection finalizes when its workload exits. Use
`nosh capture list`, `nosh capture status ID`, `nosh capture open ID`, and
`nosh capture stop ID` to manage the session. Stopping finalizes the recording;
opening a finalized archive uses mitmweb. Community cannot reopen native Burp
project files, so recording persistence is provided by mitmproxy.

The optional image requires a supplied Community 2026.11.1 JAR, its verified
SHA-256, and an approved digest-pinned Java 21 desktop base with Xvfb, Openbox,
x11vnc, Python 3, noVNC, and websockify. Build and runtime preflight never acquire
missing dependencies. Guard also requires an explicitly installed trusted image
receipt. The image is optional and is not fetched by install or profile startup.

The desktop has no host display mount or Docker socket. Only public proxy CA
certificates enter workloads. CA keys, desktop authentication material, and raw
traffic remain private. Live acceptance requires the provided Burp image and
checks HTTPS trust, interception, Repeater, SSE, WebSockets, authenticated desktop
access, post-profile inspection, archive reopening, and ownership-safe cleanup.
Fixture success alone does not establish these live behaviors.

## Ordinary DEV and RUN inspection

In Setup, choose **Runtime HTTP inspection** for the DEV or RUN environment.
The saved field is `workloads.<phase>.runtimeHttpInspection`. Ordinary Docker
starts use this provider independently of network learning. Profiling has its
own saved provider. Policy audit and enforcement require ordinary-runtime
inspection to be disabled.

| Mode | Collector unavailable at admission | Collector fails during execution |
| --- | --- | --- |
| Disabled (default) | Use the ordinary launch path. | No collector dependency. |
| Best effort (default with a provider) | Record a gap and admit the workload without a proxy. | Record a gap, keep the workload alive, and attempt recovery at the original endpoint with the same CA. |
| Required | Record a failure and withhold startup. | Stop the workload and record the failure and partial evidence. |

Best-effort mode can lose in-flight requests. Applications retain their proxy
environment during recovery, so new requests may fail during the gap. Guard
never replays application requests. Run-bound ledger integrity remains
required for inspected starts in both modes. The collector and any required
Burp image receipt must already exist locally.

```sh
nosh setup start dev --http-inspection mitmproxy
nosh setup start run --http-inspection burp --inspection-failure-mode required
nosh setup start dev --http-inspection none
sudo nosh capture list --json
sudo nosh capture reconcile "$capture_id"
```

Guard prepares routing and trust before starting the original application.
DEV session attachments reuse the same run ID. The workload receives a
run-bound audit socket, proxy environment and public trust mounts. Guard keeps
CA keys and evidence private. Each ordinary capture has an `inspection-` ID.
Use **Activity** or `sudo nosh capture status "$capture_id"` to see its state.
Opening a running Burp capture connects to its authenticated loopback desktop.

### Scan plaintext without retaining HTTP bodies

This setting counts occurrences of `failed` in textual requests and responses.

```json
{
  "provider": "mitmproxy",
  "failureMode": "best-effort",
  "rules": [{"id": "failure", "keyword": "failed"}],
  "archive": false
}
```

After TLS interception the recorder forwards each chunk, hashes HTTP entity
bytes, and scans bounded decoded text. Its matcher carries cross-chunk state
for up to 32 case-sensitive literal UTF-8 keywords of up to 256 bytes each.
Supported content encodings include identity, gzip and deflate. The scan covers
up to 8 MiB of decoded text per direction. A scan limit can coexist with a
complete digest of the transferred entity. Metadata includes the representation,
byte counts, completeness, rule IDs and match counts. Unsupported encodings,
interrupted bodies and decode failures have explicit statuses. Scan-only mode
discards plaintext after processing and creates no CAS objects or native flows.
The signed ledger records the origin and target digest for structured HTTP tool
arguments. Terminal output and conversation transcripts retain their own audit
redaction rules and may contain content printed independently by an application.

Enabling `archive` separately retains a bounded private archive that can contain
credentials, headers and bodies. Burp can display raw traffic while running.
Guard closes its desktop at ordinary workload exit. The retention target for
private runtime artifacts is seven days and 1 GiB per owner. Guard prunes
imported, finalized artifacts at run finalization and during hourly maintenance.
Active captures and open viewers defer pruning. The signed ledger retains the
redacted report after private artifacts expire.

Recovery can produce multiple archives. List them with
`sudo nosh capture status "$capture_id" --json` and open a particular attempt
with `sudo nosh capture open "$capture_id" --attempt "$attempt_id"`.

### Read a reconciliation report

`capture reconcile` verifies the signed JSONL ledger and compares structured
tool requests with recorded exchanges. Matching uses run and workspace identity,
method, origin, exact target digest, and a 30-second timestamp window. The report
includes event and call IDs, source trust, redirects, repeated targets, and
ambiguities. An exchange without a tool event can be legitimate background
traffic. Burp observations include forwarded edits and Repeater traffic. The
recorder cannot see requests dropped inside Burp.

To compare a packet summary, run
`sudo nosh capture reconcile "$capture_id" --packet-summary-stdin < summary.json`.
The JSON object supplies `runId`, `workspaceKey`, `interface`, `leg`
(`workload-to-proxy` or `burp-to-recorder`) and a `packets` array. Each row
carries `protocol: "tcp"`, an ISO `timestamp`, `sourceAddress`, `sourcePort`,
`destinationAddress` and `destinationPort`. Inputs are capped at 512 KiB and
2,048 rows. The report attributes supplied observations to the file and identifies
signed socket evidence by ledger event ID. A workload-to-proxy observation
cannot attest the upstream connection. Direct traffic, certificate pinning,
QUIC and non-HTTP protocols limit HTTP visibility. Recovering plaintext from
a previously captured encrypted TLS stream requires matching session secrets.

### Run the acceptance checks

Run the following from the checkout on a Linux Docker host. The examples use
the locally supplied `nosh-http-smoke-driver:local` and `nosh-dev:latest`
images, the pinned mitmproxy image, and access to the Docker socket. The driver
has Node 24+, Python, Docker CLI and OpenSSL. The workload image has curl and
Node. The root test process uses an isolated Guard state directory.

```bash
inspection_scratch=$(mktemp -d /tmp/ni.XXXXXX)
inspection_driver=(docker run --rm --pull=never --user 0:0 --read-only
  --tmpfs /tmp:rw,mode=1777 --tmpfs /opt/notty:rw,exec,mode=0755
  --mount "type=bind,src=$PWD,dst=$PWD,readonly"
  --mount "type=bind,src=$inspection_scratch,dst=$inspection_scratch"
  --mount type=bind,src=/var/run/docker.sock,dst=/var/run/docker.sock
  --workdir "$PWD" -e NOSH_CAPTURE_SMOKE_IMAGE=nosh-dev:latest
  -e "NOSH_CAPTURE_SMOKE_DIRECTORY=$inspection_scratch"
  -e "NOSH_INSPECTION_SMOKE_DIRECTORY=$inspection_scratch")
"${inspection_driver[@]}" --network=none --entrypoint node nosh-http-smoke-driver:local scripts/smoke/ordinary-http-setup.mjs
"${inspection_driver[@]}" --network=none --entrypoint node nosh-http-smoke-driver:local scripts/smoke/ordinary-http-inspection.mjs
```

The first check exercises the Setup CLI, failure during admission, exit codes
and concurrent DEV reattachment. The second kills the live recorder, verifies
that best-effort DEV keeps working and required RUN stops, and checks the signed
report. For live Burp acceptance, supply the installed root-owned image receipt
and a dedicated nonroot test UID and GID with no existing Burp session. Set
`NOSH_CAPTURE_SMOKE_BURP_UID` and `NOSH_CAPTURE_SMOKE_BURP_GID` to those IDs
on the host. Host networking makes the authenticated first-use desktop reachable.

```bash
"${inspection_driver[@]}" --network=host \
  --mount type=bind,src=/etc/nosh-guard/burp-image.json,dst=/etc/nosh-guard/burp-image.json,readonly \
  -e NOSH_CAPTURE_SMOKE_BURP=1 -e NOSH_CAPTURE_SMOKE_BURP_UID -e NOSH_CAPTURE_SMOKE_BURP_GID \
  --entrypoint node nosh-http-smoke-driver:local scripts/smoke/http-capture.mjs
rmdir "$inspection_scratch"
```

Expect HTTPS traffic through Burp and the recorder, counted scan matches,
successful recorder recovery and cleanup of the ordinary desktop. For the
kernel regression, use a configured Guard host with the matching loader,
capabilities and activated egress policy for the test workspace and RUN image.
Run `nosh setup profile dev --kind net --duration 10 --http-capture none`
to collect eBPF-only evidence, then
`nosh setup start run --mode enforce --http-inspection none` with the approved
test workload. Verify the intended allowed and denied destinations. These two
checks require the host's actual kernel and policy.
