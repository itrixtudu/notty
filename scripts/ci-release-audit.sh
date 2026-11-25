#!/usr/bin/env bash
set -euo pipefail

entrypoint="$(realpath -e -- "${BASH_SOURCE[0]}")"
exec bash "$(dirname "$entrypoint")/release/ci-release-audit.sh" "$@"
