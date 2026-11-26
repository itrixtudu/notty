#!/usr/bin/env bash
# Host orchestration; no Docker socket enters either container.
# Usage: headless-qa.sh APP_IMAGE HARNESS_IMAGE
set -euo pipefail
[[ $# == 2 ]] || { echo 'usage: headless-qa.sh APP_IMAGE HARNESS_IMAGE' >&2; exit 2; }
app_image=$1
harness_image=$2
prefix="nosh-ghostty-qa-$$"
display_volume="$prefix-display"
proof_volume="$prefix-proof"
harness="$prefix-display"
application="$prefix-app"
cleanup() {
  docker rm -f "$application" "$harness" >/dev/null 2>&1 || true
  docker volume rm "$display_volume" "$proof_volume" >/dev/null 2>&1 || true
}
trap cleanup EXIT
# Resolve immutable identities once, so tag movement cannot change the run.
app_image=$(docker image inspect --format '{{.Id}}' "$app_image")
harness_image=$(docker image inspect --format '{{.Id}}' "$harness_image")
docker volume create "$display_volume" >/dev/null
docker volume create "$proof_volume" >/dev/null
docker run -d --name "$harness" --network none --cap-drop ALL --security-opt no-new-privileges \
  --mount "type=volume,src=$display_volume,dst=/tmp/.X11-unix" "$harness_image" >/dev/null
for attempt in {1..60}; do
  if docker exec "$harness" xdpyinfo -display :99 >/dev/null 2>&1; then break; fi
  [[ $attempt != 60 ]] || { docker logs "$harness"; exit 1; }
  sleep 1
done
# Provision only the dedicated proof volume. No host path or home is mounted.
docker run --rm --network none --user 0 --cap-drop ALL --security-opt no-new-privileges \
  --mount "type=volume,src=$proof_volume,dst=/proof" --entrypoint /bin/chmod "$harness_image" 0777 /proof
docker run -d --name "$application" --network none --read-only --cap-drop ALL \
  --security-opt no-new-privileges --tmpfs /tmp:rw,nosuid,nodev \
  --mount "type=volume,src=$display_volume,dst=/tmp/.X11-unix,readonly" \
  --mount "type=volume,src=$proof_volume,dst=/proof" \
  -e DISPLAY=:99 -e GDK_BACKEND=x11 -e LIBGL_ALWAYS_SOFTWARE=1 -e HOME=/tmp \
  "$app_image" /usr/local/bin/ghostty --config-default-files=false \
  --shell-integration=none -e /bin/sh -c 'printf "ghostty-child-ok\n" > /proof/child; sleep 120' >/dev/null
for attempt in {1..60}; do
  if docker exec "$application" /bin/sh -c 'test "$(cat /proof/child 2>/dev/null)" = ghostty-child-ok'; then
    printf 'PASS: Ghostty created a terminal and executed the reviewed child command (%s).\n' "$app_image"
    exit 0
  fi
  [[ $(docker inspect --format '{{.State.Running}}' "$application") == true ]] || break
  sleep 1
done
docker logs "$application" >&2
exit 1
