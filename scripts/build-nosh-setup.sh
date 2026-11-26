#!/usr/bin/env bash
# Shared image build entrypoint for operators and automatic setup startup.
set -euo pipefail
repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
command -v docker >/dev/null || { echo 'Docker is required to build the setup image.' >&2; exit 2; }
exec docker build --file "$repo/docker/Dockerfile.nosh-setup" --tag "${NOSH_SETUP_UI_IMAGE:-nosh-setup:latest}" "$repo" "$@"
