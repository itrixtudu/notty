#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(dirname -- "$(readlink -f -- "${BASH_SOURCE[0]}")")"
exec bash "$SCRIPT_DIR/build/build-nosh-guard-host-bundle-container.sh" "$@"
