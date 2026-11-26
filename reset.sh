#!/usr/bin/env bash
set -euo pipefail
repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
command -v python3 >/dev/null || { printf 'reset: Python 3 is required; provide it before retrying.\n' >&2; exit 2; }
exec python3 -I -S "$repo/scripts/nosh-install-reset.py" "$@"
