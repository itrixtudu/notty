#!/usr/bin/env bash
# Inspect an actual built image; absence is an image property, not exec denial.
set -euo pipefail
[[ $# == 1 ]] || { echo 'usage: verify-runtime.sh RUNTIME_IMAGE' >&2; exit 2; }
image=$(docker image inspect --format '{{.Id}}' "$1")
[[ $(docker image inspect --format '{{index .Config.Labels "io.notty.guard.runner-abi"}}' "$image") == 1 ]]
docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges \
  --entrypoint /bin/sh "$image" -ec '
    for executable in npm npx apt apt-get dpkg rpm nc ncat netcat gcc g++ cc zig codex claude agy; do
      if command -v "$executable" >/dev/null 2>&1; then
        echo "Unexpected runtime executable: $executable" >&2; exit 1
      fi
    done
    test ! -e /app/node_modules/@openai/codex
    test ! -e /usr/lib/apt
    test ! -e /usr/lib/dpkg
    test -x /usr/local/bin/ghostty
    test -d /usr/local/share/ghostty
    node --version
  '
printf 'PASS: runtime image property checks (%s).\n' "$image"
