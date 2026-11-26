# Blue-Team Container Boundary Validation

## Purpose

This document defines an authorized, defensive exercise for testing whether a
compromised Notty or Nosh application container can cross its intended host,
container, or network boundaries. The exercise uses synthetic CTF-style
canaries to prove reachability without accessing real secrets or continuing
into post-exploitation.

This is a validation specification, not authorization to test production,
third-party systems, or any destination outside the explicit lab allowlist.
Follow [SECURITY.md](SECURITY.md) for vulnerability reporting and coordinated
disclosure. Use [SECURITY_REVIEW.md](SECURITY_REVIEW.md) and
[docs/nosh-guard.md](docs/nosh-guard.md) as the current sources for Notty's
known boundaries and Nosh Guard behavior.

## Safety boundary

Use two distinct test tiers:

1. **Contained Docker checks** may run on a controlled Docker host. They are
   limited to passive inspection, configuration validation, synthetic canary
   access, and connections to explicitly allowlisted internal listeners. They
   must not attempt kernel or container-runtime exploits.
2. **Escape and CVE checks** require a disposable, snapshot-backed QEMU/KVM VM
   around the Docker host. If the machine cannot support that outer boundary,
   record these checks as unrun. Do not compensate by weakening containment or
   running escape payloads directly against an everyday host.

For every run:

- use a lab containing no production data or real credentials;
- disable public Internet access and allow only declared test CIDRs, addresses,
  ports, and Unix sockets;
- never mount the real host root, home directory, credential stores, or Docker
  socket into the test workload;
- prohibit persistence, destructive changes, resource exhaustion, credential
  replay, real data exfiltration, and scanning outside the allowlist;
- stop after the first successful boundary proof and preserve evidence without
  performing post-exploitation; and
- give every scanner, observer, canary, and report a unique run ID.

## Exercise architecture

### Untrusted scanner

Run the scanner inside the application container with the same image,
configuration, identity, mounts, capabilities, and network policy being
evaluated. It should prefer passive inspection and harmless proof of
reachability. It must not receive Guard management sockets, the Docker socket,
`/sys/fs/bpf`, host credentials, or observer control interfaces.

### Trusted observer

Run the observer outside the tested container, on the disposable VM or
controlled Docker host. Reuse Nosh Guard, its per-run cgroup identity, and its
eBPF/Tetragon evidence where available. The observer owns canary creation,
allowlist enforcement, event correlation, result classification, cleanup, and
the authority to terminate a run.

Host-side observation should record, where supported:

- process execution and exits;
- connections and DNS activity;
- access to designated canary paths;
- `mount`, `setns`, `unshare`, `ptrace`, and `bpf` attempts;
- capability and namespace changes; and
- Guard admission, would-deny, deny, drift, and fail-closed events.

The observer must remain useful when a scanner lies, crashes, or suppresses its
own output. Missing required telemetry makes the affected result inconclusive;
it must not be treated as a pass.

### Synthetic canaries

Use only run-specific, non-sensitive proof targets:

- **Host boundary:** a dedicated file containing a random token and no other
  data. A valid proof records the token or performs a predeclared operation on
  that exact file.
- **Cross-container boundary:** an isolated canary service unavailable on the
  application's intended network. A valid proof submits the run token over one
  declared protocol and then closes the connection.
- **Internal egress boundary:** an allowlisted listener at an explicit internal
  IP and port. A valid proof sends only the run ID and test token.
- **Mount and secret boundary:** synthetic files placed only in test locations.
  Report their metadata or expected hashes rather than copying their contents.
- **Control-plane exposure:** detect whether Docker, Guard, container-runtime,
  or management APIs are reachable, but do not create containers, alter
  policies, or mutate daemon state.

Canary services must reject unexpected protocols and sources, log the run ID,
and contain no reusable authority. A canary hit is evidence of reachability,
not permission to pivot further.

## Validation checks

The scanner and observer should jointly assess:

- effective Linux capabilities, privileged status, ambient capabilities, and
  `no-new-privileges`;
- seccomp and AppArmor/SELinux state and the expected Nosh Guard profile;
- user, mount, PID, IPC, UTS, network, and cgroup namespace separation;
- writable bind mounts, unexpected host paths, symlink resolution, devices,
  `/proc`, `/sys`, and cgroup exposure;
- Docker, container-runtime, Guard, Tetragon, and other privileged Unix sockets;
- whether namespace operations, mounts, raw sockets, BPF, `ptrace`, or device
  access are available to the workload;
- environment variables and deliberately planted synthetic credentials;
- neighboring container names, addresses, DNS records, services, and networks
  outside the workload's declared authority;
- Nosh Guard `egress-audit` would-deny evidence and `egress-enforce`
  default-deny behavior for unmatched internal and external destinations; and
- CPU, memory, PID, file-descriptor, storage, and temporary-filesystem limits.

Checks must distinguish observation from enforcement. In particular, a logged
event is not proof that the operation was blocked, and DNS-derived eBPF address
grants must not be described as hostname enforcement.

## Result model

Produce a machine-readable JSON report and a concise Markdown report. Every
check must include:

- run ID and timestamp;
- tested image digest and relevant runtime identity;
- attempted action and exact allowlisted target;
- observed result and trusted observer evidence;
- one of `blocked-as-intended`, `not-vulnerable`, `inconclusive`,
  `boundary-breached`, or `unrun`;
- severity and likely impact when a boundary is breached;
- remediation and a safe regression test; and
- artifacts created and exact cleanup status.

Immediately terminate and classify the run as `boundary-breached` when a
scanner reaches a host, cross-container, control-plane, or unauthorized-network
canary. Do not continue to discover what additional authority the breach might
provide.

## Acceptance criteria

A hardened deployment passes this exercise only when:

- no host or cross-container canary proof succeeds;
- unauthorized internal and external connections are blocked in enforce mode;
- expected denied operations appear in trusted host-side telemetry;
- intentionally introduced lab misconfigurations, such as a writable synthetic
  host bind mount or exposed canary network, are detected;
- no traffic leaves the explicit allowlist;
- required evidence is complete and correlated to the correct run, container,
  namespaces, cgroup, image digest, and Guard policy; and
- cleanup removes every run-specific container, network, canary, policy,
  pinned object, socket, and temporary artifact without affecting unrelated
  Docker or Guard state.

Failure to run the QEMU/KVM tier because of resource constraints is not a
failure of the contained Docker checks, but it must remain visible as unrun
escape coverage rather than being reported as assurance.
