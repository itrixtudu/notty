# Guard service pairs

Guard runs selected Notty and Collab services in a separate container from the
workload. Each container has its own PID, mount, network, and cgroup namespaces.
The service mounts private state; the workload receives only the scoped Collab
credential and the three directional Unix-socket directories.

Use `--services collab,notty-mcp --service-image nosh-service:latest` on Guard
`run` or `net learn`. The daemon inspects existing local images and records their
immutable IDs. It does not acquire images. `--collab` and `--start-app` also
select isolated services. Application arguments remain workload arguments.
For an image whose exact default command is the selected service wrapper, the
daemon removes that wrapper and runs a broker with no application arguments.

Pairs support scoped egress `learn`, `audit`, and `enforce`, plus native
full-runtime `learn` and `audit`. Full-runtime `enforce` retains the existing
rejection because Guard has no backend that enforces its compiled ingress
policy. Service selection does not bypass that restriction.

The default pair shares the previous runner budget:

| Role | Memory | CPU | Processes | Temporary storage |
|---|---:|---:|---:|---:|
| Workload | 3 GiB | 1.5 | 384 | 384 MiB |
| Service | 1 GiB | 0.5 | 128 | 128 MiB |

Scoped egress learning produces a separate candidate and target context for each role. The
primary JSON result describes the workload; its `service` member describes the
service candidate, review export, and target context. Service mirrors use the
additional `-service` suffix. Review both candidates, then sign and activate
both policies using the existing review and deployment keys. `nosh-guard ebpf
status` and `activate` take `--role workload` or `--role service` to select the
independent activation slots. Review/apply infers the required role from the
candidate and rejects a conflicting explicit role.

Native full-runtime learning produces two completed evidence manifests. Compile
them independently with the existing native compiler, then supply both
candidate directories for audit:

```sh
nosh-guard run --mode learn --name native-learn --workdir "$PWD" --persist \
  --image nosh:latest --services collab,notty-mcp --service-image nosh-service:latest
nosh-guard run --action stop --name native-learn
nosh-guard profile compile --evidence /path/to/workload/evidence-manifest.json \
  --output /path/to/workload-candidate
nosh-guard profile compile --evidence /path/to/service/evidence-manifest.json \
  --output /path/to/service-candidate
nosh-guard run --mode audit --name native-audit --workdir "$PWD" \
  --image nosh:latest --services collab,notty-mcp --service-image nosh-service:latest \
  --profile-dir /path/to/workload-candidate --service-profile-dir /path/to/service-candidate
```

Use the evidence paths returned by stop for the workload and its `pairService`
member. These illustrative paths must be replaced with those completed outputs.
Keep the same application arguments, agent mounts, image IDs, and resource
policy. Each native Docker artifact contains its exact role mount contract and
resource limits; the service artifact cannot admit workspace or agent state.
The compiler rejects mixed-role evidence and mismatched pair policies. An old
unpaired candidate cannot authorize either role. Native audit continues to use
the existing five-artifact integrity checks, Seccomp and AppArmor attachment,
network policy, adapter, and evidence evaluation requirements.

Every paired policy subject includes `roleBinding: {role, pairDigest}`. The
digest covers both pinned images, the exact workload command and directory,
selected services, workspace identity, resource split, and boundary ABI.
Changing any of these requires a new pair review. Old single-container
approvals do not authorize either paired role. Audit and enforce require both
role artifacts and reject a missing, replaced, or mismatched artifact before
application readiness.

Each role passes the existing Guard image, workspace, network, adapter, and
cgroup checks. The workload starts its broker after its own admission, but its
application waits for the service readiness marker. The daemon admits the
service independently, verifies namespace separation, initializes service
authentication, and waits for readiness. Startup failure contains every role
created by that transaction. Stop, removal, attachment, quarantine, and gateway
authorization resolve the exact peer run; unrelated runs are not contained.

Guard keeps local Basic auth disabled and mints OTPs only through the existing
authenticated gateway. Its gateway credential is written briefly to a private
service bootstrap file, consumed and deleted by the supervisor, then passed to
Notty through a one-shot pipe. It is absent from paired Docker environments and
arguments. Service startup never prints it.

For an explicit reviewed policy, `--service-pair FILE` accepts
`{policy, profiles?, deployments?}`. `policy` follows the strict normalizer in
`lib/guard/service-pair.js`; profile directories and deployment digests are keyed
by `workload` and `service`. These inputs select artifacts, never bypass their
verification. Normal launchers use service selection flags and saved role
metadata instead.

The fixture tests do not establish real Docker, kernel/eBPF, or mTLS acceptance.
Those checks require the user-provided local images, installed Guard backend,
and newly reviewed and signed artifacts for both roles.
