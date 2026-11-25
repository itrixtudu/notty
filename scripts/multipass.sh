#!/usr/bin/env bash
# Compatibility entrypoint for the supported multi-instance launcher.
if [[ "${DOCKER_CONTAINER:-}" != "1" ]] && [[ ! -f /.dockerenv ]]; then
  echo "multipass.sh: launch it inside Nosh" >&2
  exit 1
fi
exec node "$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)/start-multi.mjs" "$@"
