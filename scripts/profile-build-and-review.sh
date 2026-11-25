#!/usr/bin/env bash
set -euo pipefail

umask 077

# Freeze the implementation and every shared shell declaration before a
# candidate receives writable access to its checkout.
original_control_script="$(realpath -e -- "${BASH_SOURCE[0]}")"
original_control_dir="$(dirname "$original_control_script")"
control_snapshot="$(mktemp /tmp/nosh-profile-review-control.XXXXXX)"
trap 'rm -f -- "$control_snapshot"' EXIT
cat -- \
  "$original_control_dir/build/profile-common.sh" \
  "$original_control_dir/build/profile-build-and-review.sh" >"$control_snapshot"
chmod 0500 -- "$control_snapshot"
exec 9<"$control_snapshot"
rm -f -- "$control_snapshot"
trap - EXIT
exec env \
  NOSH_PROFILE_REVIEW_ORIGINAL_SCRIPT_DIR="$original_control_dir" \
  "${BASH:-/bin/bash}" /proc/self/fd/9 "$@"
