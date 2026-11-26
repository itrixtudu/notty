#!/usr/bin/env bash
# Host orchestration only: production lifecycle commands, container assertions.
set -euo pipefail
repo_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
smoke_image="${NOSH_SMOKE_WORKLOAD_IMAGE:-nosh-dev-collab-notty}"
smoke_service_image="${NOSH_SMOKE_SERVICE_IMAGE:-nosh-service:latest}"
# Never build, pull, or acquire dependencies from this smoke test.
for dependency in docker python3; do
  if ! command -v "$dependency" >/dev/null; then
    printf 'Missing %s; provide it before running the pair lifecycle smoke. No test resources were created.\n' "$dependency" >&2
    exit 1
  fi
done
if ! docker image inspect "$smoke_image" "$smoke_service_image" >/dev/null; then
  printf 'Provide both local smoke images and working Docker access, then rerun this script. No test resources were created.\n' >&2
  exit 1
fi
smoke_root="$(mktemp -d /tmp/nosh-pair-smoke.XXXXXXXX)"
smoke_name="$(basename -- "$smoke_root")"
mkdir -m 700 "$smoke_root/workspace" "$smoke_root/state"
export XDG_STATE_HOME="$smoke_root/state"
cleanup() {
  local result=$?
  trap - EXIT
  python3 -I -S "$repo_root/scripts/nosh-pair.py" remove --name "$smoke_name" \
    --workdir "$smoke_root/workspace" >"$smoke_root/cleanup.log" 2>&1 || true
  local remaining
  if ! remaining="$(docker container ls --all --no-trunc \
      --filter "label=io.notty.pair.workspace=$smoke_root/workspace" --format '{{.ID}}')" || [[ -n "$remaining" ]]; then
    printf 'Smoke cleanup incomplete; inspect %s/cleanup.log and preserve %s.\n' "$smoke_root" "$smoke_root" >&2
    exit 1
  fi
  if [[ "$result" == 0 ]]; then
    rm -rf -- "$smoke_root"
  else
    printf 'Smoke failed; diagnostics retained in %s.\n' "$smoke_root" >&2
  fi
  exit "$result"
}
trap cleanup EXIT
smoke_launch="$(python3 -I -S -c 'import json,sys; print(json.dumps(["docker","run","--name",sys.argv[1],"--network","none","--workdir",sys.argv[2],"--mount","type=bind,src="+sys.argv[2]+",dst="+sys.argv[2],sys.argv[3],"node","/app/scripts/nosh-services.mjs","--services","collab","--","/bin/sh","-c","trap \"exit 0\" TERM INT; while :; do sleep 3600 & wait $!; done"]))' \
  "$smoke_name" "$smoke_root/workspace" "$smoke_image")"
start_pair() {
  python3 -I -S "$repo_root/scripts/nosh-pair.py" start --name "$smoke_name" \
    --workdir "$smoke_root/workspace" --service-image "$smoke_service_image" \
    --launch-json "$smoke_launch"
}
start_pair >"$smoke_root/start.log" 2>&1
python3 -I -S "$repo_root/scripts/nosh-pair.py" inspect --name "$smoke_name" \
  --workdir "$smoke_root/workspace" --json >"$smoke_root/first.json"
docker exec "$smoke_name" /bin/sh -c 'printf "workload-layer\n" > /tmp/nosh-smoke-sentinel'
docker exec "$smoke_name-services" /bin/sh -c 'printf "service-state\n" > /var/lib/notty/nosh-smoke-sentinel'
python3 -I -S "$repo_root/scripts/nosh-pair.py" stop --name "$smoke_name" \
  --workdir "$smoke_root/workspace" >"$smoke_root/stop.log" 2>&1
start_pair >"$smoke_root/restart.log" 2>&1
python3 -I -S "$repo_root/scripts/nosh-pair.py" inspect --name "$smoke_name" \
  --workdir "$smoke_root/workspace" --json >"$smoke_root/second.json"
docker exec "$smoke_name" cat /tmp/nosh-smoke-sentinel >"$smoke_root/workload.txt"
docker exec "$smoke_name-services" cat /var/lib/notty/nosh-smoke-sentinel >"$smoke_root/service.txt"
docker run --rm --pull=never --network none --cap-drop ALL --security-opt no-new-privileges:true \
  --mount "type=bind,src=$smoke_root,dst=/fixture,readonly" --entrypoint python3 "$smoke_image" -I -S -B -c '
import json
from pathlib import Path
root = Path("/fixture")
first, second = [json.loads((root / name).read_text()) for name in ("first.json", "second.json")]
assert first["workloadId"] == second["workloadId"]
assert first["serviceId"] == second["serviceId"]
assert first["pairId"] == second["pairId"]
assert first["activationId"] != second["activationId"]
assert second["status"] == "running"
assert (root / "workload.txt").read_text() == "workload-layer\n"
assert (root / "service.txt").read_text() == "service-state\n"
print("Pair smoke passed: same containers restarted; activation renewed; workload layer and service state preserved.")
'
