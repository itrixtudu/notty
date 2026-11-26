#!/usr/bin/env bash
set -euo pipefail

# Profile Nosh, materialize the frozen review graph inside a separately
# reviewed immutable policy-tooling image, keep its Docker-bridge graph server
# running, start the exact reviewed Policy Review UI, and open it via xdg-open.
# No host Node/npm process is used by this wrapper.

umask 077

if [[ -z "${NOSH_PROFILE_REVIEW_ORIGINAL_SCRIPT_DIR:-}" ]]; then
  exec "$(dirname -- "${BASH_SOURCE[0]}")/../profile-build-and-review.sh" "$@"
fi
SCRIPT_DIR="$NOSH_PROFILE_REVIEW_ORIGINAL_SCRIPT_DIR"
REPO_ROOT="$(cd -P "$SCRIPT_DIR/.." && pwd)"
PROFILE_BIN="${NOSH_PROFILE_REVIEW_PROFILE_BIN:-$REPO_ROOT/scripts/profile-build-and-run.sh}"
DOCKER_BIN="${NOSH_PROFILE_REVIEW_DOCKER_BIN:-docker}"
REVIEW_NETWORK_HELPER="${NOSH_PROFILE_REVIEW_NETWORK_HELPER:-$REPO_ROOT/scripts/nosh-review-network.py}"
XDG_OPEN_BIN="${NOSH_PROFILE_REVIEW_XDG_OPEN_BIN:-xdg-open}"
PROFILE_WORKDIR="${NOSH_PROFILE_REVIEW_WORKDIR:-$PWD}"
REVIEW_STATE_ROOT="${NOSH_PROFILE_REVIEW_STATE_ROOT:-${XDG_STATE_HOME:-$HOME/.local/state}/nosh/policy-review}"
POLICY_TOOLING_IMAGE_REQUESTED="${NOSH_POLICY_TOOLING_IMAGE:-}"
POLICY_TOOLING_IMAGE_ID=""
POLICY_REVIEW_IMAGE_CONFIG="${NOSH_PROFILE_REVIEW_IMAGE_CONFIG:-}"
REVIEW_ALLOW_MISSING_SBOM="false"
REVIEW_SBOM_SOURCE=""
REVIEW_SBOM_IMAGE=""
REVIEW_SBOM_SOURCE_DIGEST="none"
REVIEW_SBOM_IMAGE_DIGEST="none"
REVIEW_PREPARE_ONLY=false
PROFILE_ARGS=()
EXISTING_PROFILE=""
EXISTING_RUNTIME=""
TEMP_DIR=""
TEMP_DIR_IDENTITY=""
PROFILE_WORKDIR_IDENTITY=""
REVIEW_STATE_ROOT_IDENTITY=""
PROFILE_ID=""
PROFILE_EVIDENCE_DIGEST=""
GRAPH_DIGEST=""
GRAPH_CONTENT_DIGEST=""
SESSION_DIR=""
RUNTIME_DIR=""
DECISIONS_DIR=""

usage() {
  cat <<'EOF'
Usage: ./scripts/profile-build-and-review.sh [review options] [profile-build-and-run options] [-- BUILD_PROFILE_OPTIONS...]

Run the Docker-backed build/runtime profile and verify its frozen review bundle
inside the exact local policy-tooling image, then open it in nosh setup on
127.0.0.1. The UI container has no network interfaces beyond its isolated
loopback; the host helper proxies its Unix socket. No review network pool is
needed. Artifacts remain under $XDG_STATE_HOME/nosh/policy-review.

Provide NOSH_POLICY_TOOLING_IMAGE before launch.
The setup launcher builds its UI image if missing; policy tooling must be supplied.
By default a missing SBOM remains a blocking coverage finding. The explicit
--allow-missing-sbom option records a review-only coverage downgrade; it never
makes the resulting graph eligible for signed activation.

Review bundle options (before `--`):
  --build-profile PATH     Open an existing persisted build profile directly
  --runtime-candidate PATH Open an existing verified runtime candidate directly
  --sbom-source FILE       Reviewed source SPDX JSON (mounted read-only)
  --sbom-image FILE        Reviewed exact-image SPDX JSON (mounted read-only)
  --prepare-only          Prepare and check prerequisites without starting the UI
EOF
}

die() {
  printf 'profile-build-and-review: %s\n' "$*" >&2
  exit 1
}

cleanup() {
  remove_private_directory_if_owned "$TEMP_DIR" "$TEMP_DIR_IDENTITY"
}

canonical_directory() {
  local label="$1"
  local selected="$2"
  local canonical
  [[ "$selected" == /* && -d "$selected" && ! -L "$selected" ]] \
    || die "$label must be an existing absolute non-symlink directory: $selected"
  canonical="$(realpath -e -- "$selected")" \
    || die "could not resolve $label: $selected"
  [[ "$canonical" != *','* && "$canonical" != *$'\n'* && "$canonical" != *$'\r'* ]] \
    || die "$label cannot be represented as a Docker bind mount: $canonical"
  printf '%s\n' "$canonical"
}

canonical_file() {
  local label="$1"
  local selected="$2"
  local canonical

  [[ "$selected" == /* && -f "$selected" && ! -L "$selected" ]] \
    || die "$label must be an existing absolute regular non-symlink file: $selected"
  canonical="$(realpath -e -- "$selected")" \
    || die "could not resolve $label: $selected"
  [[ "$canonical" != *','* && "$canonical" != *$'\n'* && "$canonical" != *$'\r'* ]] \
    || die "$label cannot be represented as a Docker bind mount: $canonical"
  printf '%s\n' "$canonical"
}

trusted_private_file() {
  local selected="$1"
  local canonical
  local stat_uid stat_mode stat_links

  [[ "$selected" == /* && -f "$selected" && ! -L "$selected" ]] || return 1
  canonical="$(realpath -e -- "$selected" 2>/dev/null)" || return 1
  [[ "$canonical" == "$selected" ]] || return 1
  read -r stat_uid stat_mode stat_links < <(stat -c '%u %a %h' -- "$selected") \
    || return 1
  [[ "$stat_uid" == "${EUID:-$(id -u)}" && "$stat_mode" == 600 && "$stat_links" == 1 ]]
}

state_value() {
  local file="$1"
  local key="$2"
  sed -n "s/^${key}=//p" "$file"
}

review_image_error() {
  printf 'profile-build-and-review: %s\n' "$*" >&2
  cat >&2 <<'EOF'
Provide an exact local policy-tooling image with io.notty.guard.policy-tooling-abi=1
and set NOSH_POLICY_TOOLING_IMAGE to its full sha256 image ID. The setup launcher
separately verifies NOSH_SETUP_UI_IMAGE and builds it if missing.
Policy tooling must be provided separately.
EOF
  exit 1
}

reviewed_image_identity_error() {
  case "$1" in
    invalid) review_image_error "$description must be an exact local sha256 image ID" ;;
    missing) review_image_error "$description is not installed locally; this workflow never pulls reviewed images" ;;
    inspection) die "could not verify $description identity and ABI" ;;
    identity) die "$description did not resolve to its exact configured image ID" ;;
    abi) die "$description ABI mismatch: expected $abi_label=$expected_abi, got $2" ;;
  esac
}

resolve_reviewed_image() {
  local description="$4"
  resolve_local_image_identity "$1" "$2" "$3" reviewed_image_identity_error
}

load_review_image_config() {
  local config_home
  local config_path
  local metadata owner mode links line key value schema_version=""
  local line_number=0
  local -A seen=()

  if [[ -z "$POLICY_REVIEW_IMAGE_CONFIG" ]]; then
    if [[ -n "${XDG_CONFIG_HOME:-}" ]]; then
      config_home="$XDG_CONFIG_HOME"
    else
      [[ -n "${HOME:-}" ]] || return 0
      config_home="$HOME/.config"
    fi
    POLICY_REVIEW_IMAGE_CONFIG="$config_home/nosh/policy-review-images.conf"
  fi
  config_path="$POLICY_REVIEW_IMAGE_CONFIG"
  [[ "$config_path" == /* ]] || die 'Policy Review image configuration must be an absolute path'
  [[ ! -e "$config_path" && ! -L "$config_path" ]] && return 0
  [[ -f "$config_path" && ! -L "$config_path" ]] \
    || die "unsafe Policy Review image configuration: $config_path"
  metadata="$(stat -Lc '%u %a %h' -- "$config_path" 2>/dev/null)" \
    || die "cannot inspect Policy Review image configuration: $config_path"
  read -r owner mode links <<<"$metadata"
  [[ "$owner" == "${EUID:-$(id -u)}" && "$mode" == 600 && "$links" == 1 ]] \
    || die "unsafe Policy Review image configuration (must be caller-owned, mode 0600, and singly linked): $config_path"
  while IFS= read -r line || [[ -n "$line" ]]; do
    ((line_number += 1))
    [[ -n "$line" && "$line" != \#* ]] || continue
    [[ "$line" == *=* ]] \
      || die "malformed Policy Review image configuration at $config_path:$line_number"
    key="${line%%=*}"
    value="${line#*=}"
    case "$key" in
      SCHEMA_VERSION|NOSH_POLICY_TOOLING_IMAGE) ;;
      *) die "unknown Policy Review image configuration key at $config_path:$line_number: $key" ;;
    esac
    [[ ! -v "seen[$key]" ]] \
      || die "duplicate Policy Review image configuration key at $config_path:$line_number: $key"
    seen["$key"]=1
    case "$key" in
      SCHEMA_VERSION) schema_version="$value" ;;
      NOSH_POLICY_TOOLING_IMAGE)
        [[ -n "$POLICY_TOOLING_IMAGE_REQUESTED" ]] || POLICY_TOOLING_IMAGE_REQUESTED="$value"
        ;;
    esac
  done <"$config_path"
  [[ "$schema_version" == 1 \
    && -v "seen[NOSH_POLICY_TOOLING_IMAGE]" ]] \
    || die "incomplete Policy Review image configuration: $config_path"
}

trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
  usage
  exit 0
fi

while (($#)); do
  case "$1" in
    --prepare-only)
      REVIEW_PREPARE_ONLY=true
      shift
      ;;
    --runtime-candidate)
      [[ -z "$EXISTING_RUNTIME" && -n "${2:-}" ]] || die '--runtime-candidate requires one path'
      EXISTING_RUNTIME="$2"
      shift 2
      ;;
    --build-profile)
      [[ -z "$EXISTING_PROFILE" ]] || die "--build-profile may be specified only once"
      (($# >= 2)) || die "--build-profile requires a value"
      EXISTING_PROFILE="$2"
      shift 2
      ;;
    --build-profile=*)
      [[ -z "$EXISTING_PROFILE" ]] || die "--build-profile may be specified only once"
      EXISTING_PROFILE="${1#*=}"
      [[ -n "$EXISTING_PROFILE" ]] || die "--build-profile requires a value"
      shift
      ;;
    --allow-missing-sbom)
      [[ "$REVIEW_ALLOW_MISSING_SBOM" == false ]] \
        || die '--allow-missing-sbom may be specified only once'
      REVIEW_ALLOW_MISSING_SBOM="true"
      shift
      ;;
    --sbom-source|--sbom-image)
      option="$1"
      (($# >= 2)) || die "$option requires a value"
      [[ -n "$2" ]] || die "$option requires a value"
      if [[ "$option" == --sbom-source ]]; then
        [[ -z "$REVIEW_SBOM_SOURCE" ]] \
          || die '--sbom-source may be specified only once'
        REVIEW_SBOM_SOURCE="$2"
      else
        [[ -z "$REVIEW_SBOM_IMAGE" ]] \
          || die '--sbom-image may be specified only once'
        REVIEW_SBOM_IMAGE="$2"
      fi
      shift 2
      ;;
    --sbom-source=*)
      [[ -z "$REVIEW_SBOM_SOURCE" ]] \
        || die '--sbom-source may be specified only once'
      REVIEW_SBOM_SOURCE="${1#*=}"
      [[ -n "$REVIEW_SBOM_SOURCE" ]] || die '--sbom-source requires a value'
      shift
      ;;
    --sbom-image=*)
      [[ -z "$REVIEW_SBOM_IMAGE" ]] \
        || die '--sbom-image may be specified only once'
      REVIEW_SBOM_IMAGE="${1#*=}"
      [[ -n "$REVIEW_SBOM_IMAGE" ]] || die '--sbom-image requires a value'
      shift
      ;;
    --)
      PROFILE_ARGS+=("$@")
      break
      ;;
    *)
      PROFILE_ARGS+=("$1")
      shift
      ;;
  esac
done

review_argument_index=0
while ((review_argument_index < ${#PROFILE_ARGS[@]})); do
  review_argument="${PROFILE_ARGS[$review_argument_index]}"
  [[ "$review_argument" != -- ]] || break
  if [[ "$review_argument" == --cache-mode=warm ]]; then
    die 'warm-only evidence cannot generate the behavioral candidate required for review; use --cache-mode cold or compare'
  fi
  if [[ "$review_argument" == --cache-mode ]]; then
    review_value_index=$((review_argument_index + 1))
    review_value="${PROFILE_ARGS[$review_value_index]:-}"
    if [[ "$review_value" == warm ]]; then
      die 'warm-only evidence cannot generate the behavioral candidate required for review; use --cache-mode cold or compare'
    fi
    review_argument_index=$((review_argument_index + 2))
    continue
  fi
  review_argument_index=$((review_argument_index + 1))
done

if [[ -n "$EXISTING_RUNTIME" ]]; then
  [[ -z "$EXISTING_PROFILE" ]] || die '--runtime-candidate cannot be combined with --build-profile'
  [[ "$EXISTING_RUNTIME" == /* && -d "$EXISTING_RUNTIME" && ! -L "$EXISTING_RUNTIME" ]] \
    || die '--runtime-candidate must be an absolute non-symlink directory'
  EXISTING_RUNTIME="$(realpath -e -- "$EXISTING_RUNTIME")"
elif [[ -z "$EXISTING_PROFILE" ]]; then
  [[ -x "$PROFILE_BIN" ]] || die "profile runner is not executable: $PROFILE_BIN"
else
  [[ "$EXISTING_PROFILE" == /* ]] || die "--build-profile must be an absolute path"
  [[ -d "$EXISTING_PROFILE" && ! -L "$EXISTING_PROFILE" ]] || die "build profile is not an existing non-symlink directory: $EXISTING_PROFILE"
  EXISTING_PROFILE="$(realpath -e -- "$EXISTING_PROFILE")" || die "could not resolve build profile: $EXISTING_PROFILE"
  [[ "$EXISTING_PROFILE" =~ /[A-Za-z0-9_.-]{1,128}$ ]] || die "build profile directory name is not a safe run identifier"
  REVIEW_ALLOW_MISSING_SBOM="true"
fi
command -v "$DOCKER_BIN" >/dev/null 2>&1 || die "Docker is unavailable: $DOCKER_BIN"
[[ -z "${NOSH_PROFILE_REVIEW_ORIGIN:-}" && -z "${NOSH_PROFILE_REVIEW_UI_URL:-}" ]] \
  || die 'custom review origins are not accepted; use the localhost setup service'
load_review_image_config
command -v python3 >/dev/null || die 'Python 3 is required for review network allocation'
DOCKER_HOST="$(python3 -I -S "$REVIEW_NETWORK_HELPER" endpoint --docker-bin "$DOCKER_BIN")" \
  || die 'review requires inspection of the local Docker host network namespace'
[[ "$DOCKER_HOST" == unix:///* && "$DOCKER_HOST" != *$'\n'* && "$DOCKER_HOST" != *$'\r'* ]] \
  || die 'review requires a local Unix Docker endpoint'
export DOCKER_HOST
unset DOCKER_CONTEXT
POLICY_TOOLING_IMAGE_ID="$(resolve_reviewed_image \
  "$POLICY_TOOLING_IMAGE_REQUESTED" \
  io.notty.guard.policy-tooling-abi 1 NOSH_POLICY_TOOLING_IMAGE)"
PROFILE_WORKDIR="$(canonical_directory 'profile workdir' "$PROFILE_WORKDIR")"
PROFILE_WORKDIR_IDENTITY="$(directory_identity "$PROFILE_WORKDIR")" \
  || die "profile workdir is not a stable canonical directory: $PROFILE_WORKDIR"
if [[ -n "$REVIEW_SBOM_SOURCE" ]]; then
  REVIEW_SBOM_SOURCE="$(canonical_file 'source SBOM' "$REVIEW_SBOM_SOURCE")"
fi
if [[ -n "$REVIEW_SBOM_IMAGE" ]]; then
  REVIEW_SBOM_IMAGE="$(canonical_file 'image SBOM' "$REVIEW_SBOM_IMAGE")"
fi
[[ -z "$REVIEW_SBOM_SOURCE" || "$REVIEW_SBOM_SOURCE" != "$REVIEW_SBOM_IMAGE" ]] \
  || die 'source and image SBOMs must be distinct files'

install -d -m 0700 -- "$REVIEW_STATE_ROOT"
REVIEW_STATE_ROOT="$(canonical_directory 'review state root' "$REVIEW_STATE_ROOT")"
! paths_overlap "$REVIEW_STATE_ROOT" "$PROFILE_WORKDIR" \
  || die "review state root overlaps profile workdir: $REVIEW_STATE_ROOT"
REVIEW_STATE_ROOT_IDENTITY="$(private_directory_identity "$REVIEW_STATE_ROOT")" \
  || die "review state root must be caller-owned with mode 0700: $REVIEW_STATE_ROOT"

TEMP_DIR="$(create_private_temp_directory \
  'review temporary directory' nosh-profile-review.XXXXXX "$PROFILE_WORKDIR" profile)"
TEMP_DIR_IDENTITY="$(private_directory_identity "$TEMP_DIR")" \
  || die "review temporary directory is not private: $TEMP_DIR"
# The profiled workload can write its workspace. Freeze host control helpers
# outside that mount before profiling can modify the checkout.
install -d -m 0700 -- "$TEMP_DIR/control/scripts" "$TEMP_DIR/control/lib/nosh"
install -m 0400 -- "$REVIEW_NETWORK_HELPER" "$TEMP_DIR/control/scripts/nosh-review-network.py"
for network_module in __init__ network_common network_preflight review_network; do
  install -m 0400 -- "$REPO_ROOT/lib/nosh/$network_module.py" \
    "$TEMP_DIR/control/lib/nosh/$network_module.py"
done
REVIEW_NETWORK_HELPER="$TEMP_DIR/control/scripts/nosh-review-network.py"
# Start the localhost service before the workload can modify its checkout, and
# freeze the registration helper alongside the existing host controls.
install -m 0400 -- "$REPO_ROOT/lib/nosh/setup/web_reviews.py" "$TEMP_DIR/control/scripts/web-reviews.py"
if [[ "$REVIEW_PREPARE_ONLY" != true ]]; then
  python3 -I -S "$REPO_ROOT/lib/nosh/setup/web_reviews.py" connection --workdir "$PROFILE_WORKDIR" > "$TEMP_DIR/setup-connection.json" \
    || die 'the local setup service is unavailable; provide its dependencies before reviewing'
fi
if [[ -n "$REVIEW_SBOM_SOURCE" ]]; then
  install -m 0400 -- "$REVIEW_SBOM_SOURCE" "$TEMP_DIR/source.spdx.json"
  REVIEW_SBOM_SOURCE="$TEMP_DIR/source.spdx.json"
  REVIEW_SBOM_SOURCE_DIGEST="sha256:$(sha256sum -- "$REVIEW_SBOM_SOURCE" | awk '{print $1}')"
fi
if [[ -n "$REVIEW_SBOM_IMAGE" ]]; then
  install -m 0400 -- "$REVIEW_SBOM_IMAGE" "$TEMP_DIR/image.spdx.json"
  REVIEW_SBOM_IMAGE="$TEMP_DIR/image.spdx.json"
  REVIEW_SBOM_IMAGE_DIGEST="sha256:$(sha256sum -- "$REVIEW_SBOM_IMAGE" | awk '{print $1}')"
fi
if [[ -n "$EXISTING_RUNTIME" ]]; then
  PROFILE_DIR="$EXISTING_RUNTIME"
  PROFILE_ID="$(basename -- "$PROFILE_DIR")"
  PROFILE_OUTPUT=""
  PROFILE_STATUS=0
  IMAGE_DIGEST=""
  RUNTIME_CANDIDATE="$PROFILE_DIR"
  TARGET_CONTEXT="$PROFILE_DIR/guard-ebpf-target-context.json"
elif [[ -n "$EXISTING_PROFILE" ]]; then
  PROFILE_DIR="$EXISTING_PROFILE"
  PROFILE_ID="$(basename -- "$PROFILE_DIR")"
  PROFILE_OUTPUT=""
  PROFILE_STATUS=0
  IMAGE_DIGEST=""
  RUNTIME_CANDIDATE=""
  TARGET_CONTEXT=""
else
  PROFILE_OUTPUT="$TEMP_DIR/profile-output.log"
  printf '%s\n' '== Running build/runtime profile ==' >&2

  set +e
  (cd "$PROFILE_WORKDIR" && "$PROFILE_BIN" "${PROFILE_ARGS[@]}") 2>&1 | tee "$PROFILE_OUTPUT"
  PROFILE_STATUS=${PIPESTATUS[0]}
  set -e
  revalidate_directory_identity \
    'profile workdir' "$PROFILE_WORKDIR" "$PROFILE_WORKDIR_IDENTITY"
  revalidate_private_directory \
    'review state root' "$REVIEW_STATE_ROOT" \
    "$REVIEW_STATE_ROOT_IDENTITY" "$PROFILE_WORKDIR" profile
  revalidate_private_directory \
    'review temporary directory' "$TEMP_DIR" \
    "$TEMP_DIR_IDENTITY" "$PROFILE_WORKDIR" profile
  ((PROFILE_STATUS == 0)) || die "profile-build-and-run failed with status $PROFILE_STATUS"

  PROFILE_ID="$(sed -n 's/^Nosh build profile: //p' "$PROFILE_OUTPUT" | tail -n 1)"
  PROFILE_DIR="$(sed -n 's/^Private bundle: //p' "$PROFILE_OUTPUT" | tail -n 1)"
  IMAGE_DIGEST="$(sed -n 's/^Immutable local runtime image ID: //p' "$PROFILE_OUTPUT" | tail -n 1)"
  RUNTIME_CANDIDATE="$(sed -n 's/^Runtime review candidate: //p' "$PROFILE_OUTPUT" | tail -n 1)"
  TARGET_CONTEXT="$(sed -n 's/^Guard eBPF target context: //p' "$PROFILE_OUTPUT" | tail -n 1)"
fi

[[ "$PROFILE_ID" =~ ^[A-Za-z0-9_.-]{1,128}$ ]] \
  || die 'profile runner did not report a safe build profile ID'
if [[ -n "$IMAGE_DIGEST" ]]; then
  [[ "$IMAGE_DIGEST" =~ ^sha256:[a-f0-9]{64}$ ]] || die 'profile runner did not report an immutable runtime image ID'
fi
PROFILE_DIR="$(canonical_directory 'private build profile' "$PROFILE_DIR")"
PROFILE_EVIDENCE_FILE="$PROFILE_DIR/evidence-manifest.json"
[[ -z "$EXISTING_RUNTIME" ]] || PROFILE_EVIDENCE_FILE="$PROFILE_DIR/manifest.json"
trusted_private_file "$PROFILE_EVIDENCE_FILE" \
  || die "build profile evidence manifest must be a caller-owned 0600 regular file: $PROFILE_EVIDENCE_FILE"
PROFILE_EVIDENCE_DIGEST="sha256:$(sha256sum -- "$PROFILE_EVIDENCE_FILE" | awk '{print $1}')"
[[ "$PROFILE_EVIDENCE_DIGEST" =~ ^sha256:[a-f0-9]{64}$ ]] \
  || die 'could not digest the build profile evidence manifest'
if [[ -n "$RUNTIME_CANDIDATE" ]]; then
  RUNTIME_CANDIDATE="$(canonical_directory 'runtime review candidate' "$RUNTIME_CANDIDATE")"
fi
if [[ -n "$TARGET_CONTEXT" ]]; then
  [[ "$TARGET_CONTEXT" == /* && -f "$TARGET_CONTEXT" && ! -L "$TARGET_CONTEXT" ]] || die 'profile runner did not report a regular Guard eBPF target context file'
  TARGET_CONTEXT="$(realpath -e -- "$TARGET_CONTEXT")"
fi

PROFILE_STORE_ROOT="$(canonical_directory 'build profile store' "$(dirname "$(dirname "$PROFILE_DIR")")")"
RUNTIME_EXPORT_ROOT=""
if [[ -n "$RUNTIME_CANDIDATE" ]]; then
  RUNTIME_EXPORT_ROOT="$(canonical_directory 'runtime review export store' "$(dirname "$(dirname "$RUNTIME_CANDIDATE")")")"
fi
PROFILE_SLUG="${PROFILE_ID//[^A-Za-z0-9_.-]/-}"
PROFILE_SLUG="${PROFILE_SLUG:0:36}"
PROFILE_EVIDENCE_HEX="${PROFILE_EVIDENCE_DIGEST#sha256:}"
RUNTIME_COMPOSITION_ID="none"
if [[ -n "$RUNTIME_CANDIDATE" ]]; then
  RUNTIME_PROFILE_FILE="$RUNTIME_CANDIDATE/egress-profile.json"
  RUNTIME_POLICY_FILE="$RUNTIME_CANDIDATE/egress-policy.json"
  RUNTIME_MANIFEST_FILE="$RUNTIME_CANDIDATE/manifest.json"
  for runtime_file in \
    "$RUNTIME_PROFILE_FILE" "$RUNTIME_POLICY_FILE" "$RUNTIME_MANIFEST_FILE"; do
    trusted_private_file "$runtime_file" \
      || die "runtime review candidate artifact must be a caller-owned 0600 regular file: $runtime_file"
  done
  RUNTIME_COMPOSITION_ID="$(printf '%s\n' \
    "profile=sha256:$(sha256sum -- "$RUNTIME_PROFILE_FILE" | awk '{print $1}')" \
    "policy=sha256:$(sha256sum -- "$RUNTIME_POLICY_FILE" | awk '{print $1}')" \
    "manifest=sha256:$(sha256sum -- "$RUNTIME_MANIFEST_FILE" | awk '{print $1}')" \
    | sha256sum | awk '{print $1}')"
fi
REVIEW_COMPOSITION_DIGEST="sha256:$(printf '%s\n' \
  "review_workflow=network-choices-v1" \
  "allow_missing_sbom=$REVIEW_ALLOW_MISSING_SBOM" \
  "runtime_candidate=$RUNTIME_COMPOSITION_ID" \
  "source_sbom=$REVIEW_SBOM_SOURCE_DIGEST" \
  "image_sbom=$REVIEW_SBOM_IMAGE_DIGEST" | sha256sum | awk '{print $1}')"
[[ "$REVIEW_COMPOSITION_DIGEST" =~ ^sha256:[a-f0-9]{64}$ ]] \
  || die 'could not bind the review graph composition inputs'
REVIEW_COMPOSITION_HEX="${REVIEW_COMPOSITION_DIGEST#sha256:}"
BASE_SESSION_KEY="$PROFILE_SLUG-${PROFILE_EVIDENCE_HEX:0:12}-${REVIEW_COMPOSITION_HEX:0:12}"
REVIEW_SERVICE_HEX="$(printf '%s\n' 'localhost-setup-review-v1' "$POLICY_TOOLING_IMAGE_ID" | sha256sum | awk '{print $1}')"
SESSION_KEY="$BASE_SESSION_KEY-${REVIEW_SERVICE_HEX:0:12}"
SESSION_DIR="$REVIEW_STATE_ROOT/$SESSION_KEY"
RUNTIME_DIR="$SESSION_DIR/runtime"
DECISIONS_DIR="$SESSION_DIR/decisions"
REVIEW_DIR="$SESSION_DIR/bundle"
PROFILE_STATE="$SESSION_DIR/profile.state"
install -d -m 0700 -- "$SESSION_DIR" "$RUNTIME_DIR" "$DECISIONS_DIR"
if [[ -n "$REVIEW_SBOM_SOURCE" ]]; then
  install -m 0600 -- "$REVIEW_SBOM_SOURCE" "$SESSION_DIR/source.spdx.json"
fi
if [[ -n "$REVIEW_SBOM_IMAGE" ]]; then
  install -m 0600 -- "$REVIEW_SBOM_IMAGE" "$SESSION_DIR/image.spdx.json"
fi
SESSION_DIR="$(canonical_directory 'review session directory' "$SESSION_DIR")"
RUNTIME_DIR="$(canonical_directory 'review runtime directory' "$RUNTIME_DIR")"
private_directory_identity "$SESSION_DIR" >/dev/null \
  || die "review session directory must be caller-owned with mode 0700: $SESSION_DIR"
private_directory_identity "$RUNTIME_DIR" >/dev/null \
  || die "review runtime directory must be caller-owned with mode 0700: $RUNTIME_DIR"
DECISIONS_DIR="$(canonical_directory 'review DecisionSet directory' "$DECISIONS_DIR")"
private_directory_identity "$DECISIONS_DIR" >/dev/null \
  || die "review DecisionSet directory must be caller-owned with mode 0700: $DECISIONS_DIR"

# A rebuilt UI gets isolated runtime state and service names. Reuse a single
# matching frozen review snapshot, never the old live service attestation.
if [[ ! -e "$PROFILE_STATE" && ! -e "$REVIEW_DIR" && ! -L "$PROFILE_STATE" && ! -L "$REVIEW_DIR" ]]; then
  prior_sessions=()
  for prior in "$REVIEW_STATE_ROOT/$BASE_SESSION_KEY" "$REVIEW_STATE_ROOT/$BASE_SESSION_KEY-"*; do
    [[ "$prior" != "$SESSION_DIR" && -d "$prior" ]] || continue
    private_directory_identity "$prior" >/dev/null || continue
    trusted_private_file "$prior/profile.state" || continue
    [[ "$(state_value "$prior/profile.state" profile_id)" == "$PROFILE_ID" \
      && "$(state_value "$prior/profile.state" profile_evidence_digest)" == "$PROFILE_EVIDENCE_DIGEST" \
      && "$(state_value "$prior/profile.state" review_composition_digest)" == "$REVIEW_COMPOSITION_DIGEST" \
      && "$(state_value "$prior/profile.state" policy_tooling_image)" == "$POLICY_TOOLING_IMAGE_ID" ]] || continue
    private_directory_identity "$prior/bundle" >/dev/null || continue
    prior_sessions+=("$prior")
  done
  if ((${#prior_sessions[@]} == 1)); then
    prior=${prior_sessions[0]}
    printf 'Reopening saved review with updated service images; previous session retained: %s\n' "$prior" >&2
    cp -a -- "$prior/bundle" "$REVIEW_DIR"
    install -m 0600 -- "$prior/profile.state" "$PROFILE_STATE"
    if private_directory_identity "$prior/decisions" >/dev/null; then
      for saved in draft.json decisions.json; do
        if [[ -e "$prior/decisions/$saved" || -L "$prior/decisions/$saved" ]]; then
          trusted_private_file "$prior/decisions/$saved" || die 'saved review decisions are not private regular files'
          install -m 0600 -- "$prior/decisions/$saved" "$DECISIONS_DIR/$saved"
        fi
      done
    fi
  fi
fi

HOST_UID="$(id -u)"
HOST_GID="$(id -g)"
REVIEW_LOG="$TEMP_DIR/review-bundle.log"
declare -a REVIEW_MOUNTS=(
  --mount "type=bind,src=$PROFILE_WORKDIR,dst=$PROFILE_WORKDIR,readonly"
  --mount "type=bind,src=$PROFILE_STORE_ROOT,dst=$PROFILE_STORE_ROOT,readonly"
  --mount "type=bind,src=$REVIEW_STATE_ROOT,dst=$REVIEW_STATE_ROOT"
)
if [[ -n "$RUNTIME_EXPORT_ROOT" && "$RUNTIME_EXPORT_ROOT" != "$PROFILE_STORE_ROOT" ]]; then
  REVIEW_MOUNTS+=(--mount "type=bind,src=$RUNTIME_EXPORT_ROOT,dst=$RUNTIME_EXPORT_ROOT,readonly")
fi
if [[ -n "$REVIEW_SBOM_SOURCE" ]]; then
  REVIEW_MOUNTS+=(--mount "type=bind,src=$REVIEW_SBOM_SOURCE,dst=$REVIEW_SBOM_SOURCE,readonly")
fi
if [[ -n "$REVIEW_SBOM_IMAGE" ]]; then
  REVIEW_MOUNTS+=(--mount "type=bind,src=$REVIEW_SBOM_IMAGE,dst=$REVIEW_SBOM_IMAGE,readonly")
fi

REVIEW_REUSED="false"
if [[ -d "$REVIEW_DIR" && ! -L "$REVIEW_DIR" ]]; then
  REVIEW_REUSED="true"
  trusted_private_file "$PROFILE_STATE" \
    || die "persisted review profile identity is missing or insecure: $PROFILE_STATE"
  [[ "$(wc -l <"$PROFILE_STATE")" == 6 \
    && "$(state_value "$PROFILE_STATE" profile_id)" == "$PROFILE_ID" \
    && "$(state_value "$PROFILE_STATE" profile_evidence_digest)" == "$PROFILE_EVIDENCE_DIGEST" \
    && "$(state_value "$PROFILE_STATE" review_composition_digest)" == "$REVIEW_COMPOSITION_DIGEST" ]] \
    || die "persisted review profile identity does not match $PROFILE_DIR"
  GRAPH_DIGEST="$(state_value "$PROFILE_STATE" graph_digest)"
  GRAPH_CONTENT_DIGEST="$(state_value "$PROFILE_STATE" graph_content_digest)"
  [[ "$GRAPH_DIGEST" =~ ^sha256:[a-f0-9]{64}$ \
    && "$GRAPH_CONTENT_DIGEST" =~ ^sha256:[a-f0-9]{64}$ \
    && "$(state_value "$PROFILE_STATE" policy_tooling_image)" == "$POLICY_TOOLING_IMAGE_ID" ]] \
    || die 'persisted review profile identity contains invalid digests or tooling identity'
  printf '\n%s\n' '== Verifying persisted frozen review bundle ==' >&2
  REVIEW_COMMAND=(
    /app/scripts/nosh-guard.mjs review inspect
    --bundle "$REVIEW_DIR"
  )
else
  [[ ! -e "$REVIEW_DIR" && ! -L "$REVIEW_DIR" \
    && ! -e "$PROFILE_STATE" && ! -L "$PROFILE_STATE" ]] \
    || die "review session contains incomplete or foreign artifacts: $SESSION_DIR"
  printf '\n%s\n' '== Materializing frozen review bundle ==' >&2
  REVIEW_COMMAND=(
    /app/scripts/nosh-guard.mjs review bundle
    --output "$REVIEW_DIR"
  )
  [[ -n "$EXISTING_RUNTIME" ]] || REVIEW_COMMAND+=(--profile "$PROFILE_DIR")
  if [[ -n "$RUNTIME_CANDIDATE" ]]; then
    REVIEW_COMMAND+=(--runtime-candidate "$RUNTIME_CANDIDATE")
  fi
  if [[ "$REVIEW_ALLOW_MISSING_SBOM" == true ]]; then
    REVIEW_COMMAND+=(--allow-missing-sbom)
    printf '%s\n' \
      'profile-build-and-review: WARNING: explicit missing-SBOM coverage downgrade requested; signed activation remains blocked' >&2
  fi
  if [[ -n "$REVIEW_SBOM_SOURCE" ]]; then
    REVIEW_COMMAND+=(--sbom-source "$REVIEW_SBOM_SOURCE")
  fi
  if [[ -n "$REVIEW_SBOM_IMAGE" ]]; then
    REVIEW_COMMAND+=(--sbom-image "$REVIEW_SBOM_IMAGE")
  fi
fi
set +e
"$DOCKER_BIN" run --rm --pull never --network none \
  --user "$HOST_UID:$HOST_GID" \
  --read-only --cap-drop ALL --security-opt no-new-privileges:true \
  --tmpfs /tmp:rw,nosuid,nodev,noexec,size=67108864 \
  --env HOME=/tmp/nosh-review-home \
  "${REVIEW_MOUNTS[@]}" \
  --entrypoint /usr/local/bin/node \
  "$POLICY_TOOLING_IMAGE_ID" \
  "${REVIEW_COMMAND[@]}" 2>&1 | tee "$REVIEW_LOG"
REVIEW_STATUS=${PIPESTATUS[0]}
set -e
if ((REVIEW_STATUS != 0 && REVIEW_STATUS != 2)); then
  die "containerized review bundle verification/materialization failed with status $REVIEW_STATUS"
fi
[[ -d "$REVIEW_DIR" && ! -L "$REVIEW_DIR" ]] \
  || die 'review bundle command did not create its expected directory'
private_directory_identity "$REVIEW_DIR" >/dev/null \
  || die "review bundle directory must be caller-owned with mode 0700: $REVIEW_DIR"
REPORTED_GRAPH_DIGEST="$(sed -n 's/^[[:space:]]*"graphDigest": "\(sha256:[a-f0-9]\{64\}\)",\{0,1\}$/\1/p' "$REVIEW_LOG")"
REPORTED_GRAPH_CONTENT_DIGEST="$(sed -n 's/^[[:space:]]*"graphContentDigest": "\(sha256:[a-f0-9]\{64\}\)",\{0,1\}$/\1/p' "$REVIEW_LOG")"
[[ "$REPORTED_GRAPH_DIGEST" =~ ^sha256:[a-f0-9]{64}$ \
  && "$REPORTED_GRAPH_CONTENT_DIGEST" =~ ^sha256:[a-f0-9]{64}$ ]] \
  || die 'review bundle command did not report exact graph digests'
if [[ "$REVIEW_REUSED" == true ]]; then
  [[ "$REPORTED_GRAPH_DIGEST" == "$GRAPH_DIGEST" \
    && "$REPORTED_GRAPH_CONTENT_DIGEST" == "$GRAPH_CONTENT_DIGEST" ]] \
    || die 'persisted review bundle digest changed since materialization'
else
  GRAPH_DIGEST="$REPORTED_GRAPH_DIGEST"
  GRAPH_CONTENT_DIGEST="$REPORTED_GRAPH_CONTENT_DIGEST"
  PROFILE_STATE_TEMP="$SESSION_DIR/.profile.state.$$"
  (umask 077; printf '%s\n' \
    "profile_id=$PROFILE_ID" \
    "profile_evidence_digest=$PROFILE_EVIDENCE_DIGEST" \
    "review_composition_digest=$REVIEW_COMPOSITION_DIGEST" \
    "graph_digest=$GRAPH_DIGEST" \
    "graph_content_digest=$GRAPH_CONTENT_DIGEST" \
    "policy_tooling_image=$POLICY_TOOLING_IMAGE_ID" >"$PROFILE_STATE_TEMP")
  chmod 0600 -- "$PROFILE_STATE_TEMP"
  mv -- "$PROFILE_STATE_TEMP" "$PROFILE_STATE"
  trusted_private_file "$PROFILE_STATE" \
    || die 'could not persist the private review profile identity'
fi
if ((REVIEW_STATUS == 2)); then
  printf '%s\n' \
    'profile-build-and-review: the graph has blocking coverage/findings; it is reviewable but cannot yet be activated' >&2
fi

APPLY_CONFIG="${NOSH_POLICY_APPLY_CONFIG:-${XDG_CONFIG_HOME:-$HOME/.config}/nosh/policy-apply.json}"
APPLY_CONFIG_AVAILABLE=no
[[ ! -f "$APPLY_CONFIG" ]] || APPLY_CONFIG_AVAILABLE=yes
SESSION_COMMAND=(/app/scripts/nosh-policy-session.mjs prepare
  --session "$SESSION_DIR" --bundle "$REVIEW_DIR"
  --candidate "$RUNTIME_CANDIDATE" --context "$TARGET_CONTEXT"
  --workdir "$PROFILE_WORKDIR" --launcher "$REPO_ROOT/scripts/nosh.sh"
  --tooling "$POLICY_TOOLING_IMAGE_ID" --apply-config "$APPLY_CONFIG"
  --config-available "$APPLY_CONFIG_AVAILABLE")
[[ -z "$REVIEW_SBOM_SOURCE" ]] || SESSION_COMMAND+=(--sbom-source "$SESSION_DIR/source.spdx.json")
[[ -z "$REVIEW_SBOM_IMAGE" ]] || SESSION_COMMAND+=(--sbom-image "$SESSION_DIR/image.spdx.json")
"$DOCKER_BIN" run --rm --pull never --network none \
  --user "$HOST_UID:$HOST_GID" --read-only --cap-drop ALL \
  --security-opt no-new-privileges:true \
  --entrypoint /usr/local/bin/node "${REVIEW_MOUNTS[@]}" \
  "$POLICY_TOOLING_IMAGE_ID" "${SESSION_COMMAND[@]}" >"$TEMP_DIR/session.json" \
  || die 'could not prepare the managed save/apply session; rebuild the policy tooling image'

# A changed inventory creates a new graph. Only unchanged proposal choices may
# cross that boundary, as a draft requiring a fresh acknowledgement.
if [[ -n "$RUNTIME_CANDIDATE" && -n "$TARGET_CONTEXT" ]]; then
"$DOCKER_BIN" run --rm --pull never --network none \
  --user "$HOST_UID:$HOST_GID" --read-only --cap-drop ALL \
  --security-opt no-new-privileges:true --entrypoint /usr/local/bin/node \
  "${REVIEW_MOUNTS[@]}" "$POLICY_TOOLING_IMAGE_ID" \
  /app/scripts/nosh-policy-session.mjs migrate --session "$SESSION_DIR" > "$TEMP_DIR/migration.json" \
  || die 'could not safely restore prior draft selections'
if command -v python3 >/dev/null; then
  python3 - "$TEMP_DIR/migration.json" <<'PY'
import json, sys
document = json.load(open(sys.argv[1]))
if document.get('status') == 'migrated':
    print(f"Restored {document['retained']} unchanged selections as a draft. Review and acknowledge again before saving.")
PY
fi
if command -v python3 >/dev/null && [[ -t 0 ]]; then
  migration_choices=$(python3 - "$TEMP_DIR/migration.json" <<'PY'
import json, sys
document = json.load(open(sys.argv[1]))
if document.get('status') == 'choose-source':
    for index, candidate in enumerate(document.get('candidates', []), 1):
        print(f'{index}) {candidate}')
PY
  )
  if [[ -n "$migration_choices" ]]; then
    printf 'Previous reviews have reusable choices:\n%s\n' "$migration_choices" >&2
    read -r -p 'Restore choices from review number (0 to start a fresh draft): ' migration_choice
    if [[ "$migration_choice" != 0 ]]; then
      migration_source=$(python3 - "$TEMP_DIR/migration.json" "$migration_choice" <<'PY'
import json, re, sys
document = json.load(open(sys.argv[1]))
choice = sys.argv[2]
if not re.fullmatch(r'[1-9][0-9]{0,2}', choice):
    raise SystemExit('Invalid review number')
candidates = document.get('candidates', [])
if int(choice) > len(candidates):
    raise SystemExit('Invalid review number')
print(candidates[int(choice) - 1])
PY
      ) || die 'could not select a prior review'
      "$DOCKER_BIN" run --rm --pull never --network none \
        --user "$HOST_UID:$HOST_GID" --read-only --cap-drop ALL \
        --security-opt no-new-privileges:true --entrypoint /usr/local/bin/node \
        "${REVIEW_MOUNTS[@]}" "$POLICY_TOOLING_IMAGE_ID" \
        /app/scripts/nosh-policy-session.mjs migrate --session "$SESSION_DIR" --source "$migration_source" >&2 \
        || die 'could not safely restore the selected review'
    fi
  fi
fi
fi
if [[ "$REVIEW_PREPARE_ONLY" == true ]]; then
  [[ -n "$RUNTIME_CANDIDATE" && -n "$TARGET_CONTEXT" ]] || die 'prepare-only requires a runtime candidate and target context'
  "$DOCKER_BIN" run --rm --pull never --network none \
    --user "$HOST_UID:$HOST_GID" --read-only --cap-drop ALL \
    --security-opt no-new-privileges:true --entrypoint /usr/local/bin/node \
    "${REVIEW_MOUNTS[@]}" "$POLICY_TOOLING_IMAGE_ID" \
    /app/scripts/nosh-policy-session.mjs check --session "$SESSION_DIR"
  exit $?
fi

# Frozen tooling output is now served by the same authenticated localhost setup
# service. No browser-facing Docker bridge or separately published graph server.
python3 -I -S "$TEMP_DIR/control/scripts/web-reviews.py" network "$SESSION_DIR" --workdir "$PROFILE_WORKDIR" --connection-file "$TEMP_DIR/setup-connection.json"
