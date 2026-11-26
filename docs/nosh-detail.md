# Connection and authentication status

`nosh detail` reports the verified runtime pair's Notty/Collab services and
credential status. It never recovers or prints passwords, OTPs, verifiers, or
Collab capabilities. JSON output uses the same status-only allowlist.

```sh
nosh detail
nosh detail --workdir /path/to/project
nosh detail --name custom-container
nosh detail --json
```

The command verifies the private host pair registry against both Docker
container IDs, image IDs, labels, and isolation settings. The service helper
then checks supervisor-registered PIDs, executable paths, and process start
times. Unregistered lookalike processes are ignored; stale or ambiguous runtime
identity fails closed. Service-namespace endpoints are not host publications.

When the ordinary pair registry is absent, the command verifies the installed,
root-owned Guard launcher and asks its daemon for the matching workspace pair.
Guard revalidates both admitted containers before running the status helper as
the service UID. An invalid ordinary registry never triggers this fallback.

The host operator can issue a fresh credential through the verified service:

```sh
nosh auth basic rotate
nosh auth otp
```

Each command displays a newly generated value once. Basic rotation takes effect
without a restart; OTPs remain single-use and normally expire in one hour.
Password rotation does not revoke OAuth grants; `nosh auth reset` retains its
broader OAuth/OTP revocation behavior. Guard mTLS uses its gateway OTP flow.

The isolated service stores only Basic password verifiers and hashed OTP records.
Plaintext passwords and OTPs are absent from service environments and startup
logs. Service state is not mounted in the shared workload trust domain. Agents
within that workload still share OS authority and can access each other's scoped
credentials; their display labels do not attest to a particular model identity.
