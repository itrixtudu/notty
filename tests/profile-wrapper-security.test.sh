#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -P "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd -P "$SCRIPT_DIR/.." && pwd)"
RUN_WRAPPER="$REPO_DIR/scripts/profile-build-and-run.sh"
REVIEW_WRAPPER="$REPO_DIR/scripts/profile-build-and-review.sh"
BUILD_WRAPPER="$REPO_DIR/scripts/build-nosh.sh"
COMMON_HELPER="$REPO_DIR/scripts/build/profile-common.sh"
REVIEW_IMPLEMENTATION="$REPO_DIR/scripts/build/profile-build-and-review.sh"

fail() {
  printf 'profile-wrapper-security.test: %s\n' "$*" >&2
  exit 1
}

require_literal() {
  local selected="$1"
  local literal="$2"

  grep -Fq -- "$literal" "$selected" \
    || fail "missing required hardening in ${selected#$REPO_DIR/}: $literal"
}

reject_literal() {
  local selected="$1"
  local literal="$2"

  if grep -Fq -- "$literal" "$selected"; then
    fail "unsafe construct remains in ${selected#$REPO_DIR/}: $literal"
  fi
}

for selected in "$RUN_WRAPPER" "$REVIEW_WRAPPER"; do
  bash -n "$selected"
  require_literal "$selected" '"$original_control_dir/build/profile-common.sh"'
  require_literal "$selected" '/proc/self/fd/9'
  require_literal "$selected" 'chmod 0500 -- "$control_snapshot"'
  reject_literal "$selected" 'mktemp -d "${TMPDIR:-/tmp}'
done

bash -n "$BUILD_WRAPPER"
bash -n "$COMMON_HELPER"
require_literal "$COMMON_HELPER" 'create_private_temp_directory() {'
require_literal "$COMMON_HELPER" 'for root in /tmp /var/tmp; do'
require_literal "$COMMON_HELPER" 'private_directory_identity "$selected"'
require_literal "$COMMON_HELPER" 'revalidate_private_directory'
reject_literal "$COMMON_HELPER" 'mktemp -d "${TMPDIR:-/tmp}'


# Tooling still verifies frozen evidence in isolated exact-image containers.
# Browser serving has moved to the setup Unix-socket service; there must be no
# second bridge/UI launch path that bypasses its loopback authentication.
require_literal "$REVIEW_IMPLEMENTATION" '--rm --pull never --network none'
require_literal "$REVIEW_IMPLEMENTATION" '"$POLICY_TOOLING_IMAGE_ID" "${SESSION_COMMAND[@]}"'
require_literal "$REVIEW_IMPLEMENTATION" 'persisted review bundle digest changed since materialization'
require_literal "$REVIEW_IMPLEMENTATION" 'install -m 0400 -- "$REPO_ROOT/lib/nosh/setup/web_reviews.py"'
require_literal "$REVIEW_IMPLEMENTATION" '--connection-file "$TEMP_DIR/setup-connection.json"'
reject_literal "$REVIEW_IMPLEMENTATION" 'network create'
reject_literal "$REVIEW_IMPLEMENTATION" '--detach'
reject_literal "$REVIEW_IMPLEMENTATION" '--publish'
SETUP_HOST="$REPO_DIR/lib/nosh/setup/web_host.py"
require_literal "$SETUP_HOST" "'--pull', 'never', '--network', 'none'"
require_literal "$SETUP_HOST" "SetupHTTPServer(('127.0.0.1', 0)"
require_literal "$SETUP_HOST" "'--read-only', '--cap-drop', 'ALL'"
require_literal "$SETUP_HOST" "'--cidfile', str(runtime / 'container.id')"
reject_literal "$SETUP_HOST" '/var/run/docker.sock'
reject_literal "$SETUP_HOST" "'--publish'"

printf '%s\n' 'profile-wrapper-security.test: passed'
