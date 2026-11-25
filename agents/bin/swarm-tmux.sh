#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/swarm.lib.sh"

case "${1:-}" in
    --list-presets) swarm_list_presets ;;
    --list-agents) swarm_list_agents ;;
    -h|--help)
        printf '%s\n' 'Use the authenticated Notty Collab UI to launch managed sessions.' \
            'This shell swarm generator does not provision service-issued principals.' \
            'Available metadata commands: --list-presets, --list-agents'
        ;;
    *)
        printf '%s\n' 'swarm-tmux: scoped Collab provisioning is unavailable in this shell launcher. Use the authenticated Notty Collab UI.' >&2
        exit 1
        ;;
esac
