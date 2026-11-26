#!/usr/bin/env bash
# Host acceptance: needs Docker and an already supplied local setup image.
set -euo pipefail
repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)
command -v docker >/dev/null || { echo 'Docker is required for setup container acceptance.' >&2; exit 2; }
exec python3 -I -S "$repo/scripts/smoke/nosh-setup-web-smoke.py"
