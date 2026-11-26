#!/usr/bin/env bash
set -euo pipefail

#docker build --no-cache  -f docker/Dockerfile.nosh  -t nosh .
SCRIPT_DIR="$(cd -P "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -P "$SCRIPT_DIR/../.." && pwd)"
if [[ -f "$REPO_ROOT/scripts/nosh-source.sh" ]]; then
  source "$REPO_ROOT/scripts/nosh-source.sh"
  nosh_select_source "$REPO_ROOT" "$@"
  if [[ "$NOSH_HOME" != "$REPO_ROOT" ]]; then exec bash "$NOSH_HOME/scripts/build-nosh.sh" "$@"; fi
fi
DEFAULT_USERNAME="${SUDO_USER:-${USER:-$(id -un)}}"
DEFAULT_USER_UID="${SUDO_UID:-$(id -u)}"
DEFAULT_USER_GID="${SUDO_GID:-$(id -g)}"

USERNAME="${USERNAME:-$DEFAULT_USERNAME}"
USER_UID="${USER_UID:-$DEFAULT_USER_UID}"
USER_GID="${USER_GID:-$DEFAULT_USER_GID}"
TARGET="${TARGET:-local}"
COMPOSE=false
CAPABILITIES=''
BUILD_FILE="$REPO_ROOT/docker/Dockerfile.nosh"
COMPOSE_DIR=''
forwarded_options=()
while (($#)); do
  case "$1" in
    --) forwarded_options+=("$@"); break ;;
    --capabilities=*) COMPOSE=true; CAPABILITIES=${1#*=}; shift ;;
    --capabilities) [[ $# -ge 2 ]] || { echo 'build-nosh: --capabilities requires a comma-separated list' >&2; exit 2; }; COMPOSE=true; CAPABILITIES=$2; shift 2 ;;
    --target=*) TARGET=${1#*=}; shift ;;
    --target) [[ $# -ge 2 ]] || exit 2; TARGET=$2; shift 2 ;;
    *) forwarded_options+=("$1"); shift ;;
  esac
done
set -- "${forwarded_options[@]}"
IMAGE_NAME_EXPLICIT=${IMAGE_NAME+x}
default_image=nosh
[[ ${NOSH_SOURCE_KIND:-installed} != development ]] || default_image=nosh-dev
[[ "$TARGET" != service ]] || default_image=nosh-service
IMAGE_NAME="${IMAGE_NAME:-$default_image}"

REVIEW_LAUNCHER="${NOSH_BUILD_REVIEW_LAUNCHER:-$REPO_ROOT/scripts/profile-build-and-review.sh}"
LEARN_OUTPUT_FILE=""

cleanup_learn_output() {
  if [[ -n "$LEARN_OUTPUT_FILE" ]]; then
    rm -f -- "$LEARN_OUTPUT_FILE"
    LEARN_OUTPUT_FILE=""
  fi
}

cleanup_build() {
  cleanup_learn_output
  if [[ -n "$COMPOSE_DIR" ]]; then
    rm -f -- "$COMPOSE_DIR/Dockerfile"
    rmdir -- "$COMPOSE_DIR"
  fi
}

prepare_review_tooling() {
  local output_image

  if [[ -z "${NOSH_POLICY_TOOLING_IMAGE:-}" ]]; then
    output_image="$(sed -n 's/^Output image config (local ID): //p' "$LEARN_OUTPUT_FILE" | tail -n 1)"
    if [[ "$output_image" =~ ^sha256:[a-f0-9]{64}$ ]]; then
      export NOSH_POLICY_TOOLING_IMAGE="$output_image"
    fi
  fi

  # The unified setup launcher verifies its already-provided local UI image.
  # Learning never acquires or rebuilds browser dependencies implicitly.
}

trap cleanup_build EXIT
if [[ "$COMPOSE" == true ]]; then
  COMPOSE_DIR=$(mktemp -d "${TMPDIR:-/tmp}/nosh-compose.XXXXXX")
  BUILD_FILE="$COMPOSE_DIR/Dockerfile"
  composed_tag=$(python3 -B "$REPO_ROOT/scripts/nosh_compose.py" --root "$REPO_ROOT" --capabilities "$CAPABILITIES" --target "$TARGET" --output "$BUILD_FILE" --print-tag)
  [[ -n "$IMAGE_NAME_EXPLICIT" ]] || IMAGE_NAME=$composed_tag
  TARGET=nosh-composed
fi

profile_build() {
  local -a command=(
    "$REPO_ROOT/scripts/nosh.sh"
    build
    profile
    --file "$BUILD_FILE"
    --tag "$IMAGE_NAME"
    --target "$TARGET"
    --build-arg "USERNAME=${USERNAME}"
    --build-arg "USER_UID=${USER_UID}"
    --build-arg "USER_GID=${USER_GID}"
    "$REPO_ROOT"
  )

  python3 -B "$REPO_ROOT/scripts/nosh-cache.py" run --file "$BUILD_FILE" --target "$TARGET" --observed -- "${command[@]}" "$@"
}

learn_build_network() {
  local -a forwarded=()
  local open_review=true
  local machine_output=false
  local guard_options=true
  local argument
  for argument in "$@"; do
    if [[ "$argument" == -- ]]; then
      guard_options=false
      forwarded+=("$argument")
      continue
    fi
    if [[ "$guard_options" != true ]]; then
      forwarded+=("$argument")
      continue
    fi
    case "$argument" in
      --no-review)
        open_review=false
        ;;
      --private-json|--json|--dry-run)
        machine_output=true
        forwarded+=("$argument")
        ;;
      -h|--help)
        machine_output=true
        forwarded+=("$argument")
        ;;
      *)
        forwarded+=("$argument")
        ;;
    esac
  done

  local -a command=(
    "$REPO_ROOT/scripts/nosh.sh"
    build
    net
    learn
    --file "$BUILD_FILE"
    --tag "$IMAGE_NAME"
    --target "$TARGET"
    --build-arg "USERNAME=${USERNAME}"
    --build-arg "USER_UID=${USER_UID}"
    --build-arg "USER_GID=${USER_GID}"
    "$REPO_ROOT"
  )
  if [[ "$open_review" == false || "$machine_output" == true ]]; then
    python3 -B "$REPO_ROOT/scripts/nosh-cache.py" run --file "$BUILD_FILE" --target "$TARGET" --observed -- "${command[@]}" "${forwarded[@]}"
    return $?
  fi

  LEARN_OUTPUT_FILE="$(mktemp "${TMPDIR:-/tmp}/nosh-build-net-learn.XXXXXX")"
  set +e
  python3 -B "$REPO_ROOT/scripts/nosh-cache.py" run --file "$BUILD_FILE" --target "$TARGET" --observed -- "${command[@]}" "${forwarded[@]}" | tee "$LEARN_OUTPUT_FILE"
  local learn_status=${PIPESTATUS[0]}
  set -e

  if [[ "$open_review" == true ]]; then
    local profile_dir
    profile_dir="$(sed -n "s/^Private bundle: //p" "$LEARN_OUTPUT_FILE" | tail -n 1)"
    if [[ "$profile_dir" == /* && -d "$profile_dir" && ! -L "$profile_dir" ]]; then
      if ! prepare_review_tooling; then
        printf "%s\n" "build-nosh: managed Policy Review images could not be prepared; the learned evidence was preserved" >&2
      elif ! "$REVIEW_LAUNCHER" \
        --build-profile "$profile_dir" \
        --allow-missing-sbom; then
        printf "%s\n" "build-nosh: review launch failed; the learned evidence was preserved" >&2
      fi
    else
      printf "%s\n" "build-nosh: no persisted private bundle was reported; review was not launched" >&2
    fi
  fi
  if [[ "$machine_output" == false ]]; then
    local runtime_image
    runtime_image="$(sed -n 's/^Output image config (local ID): //p' "$LEARN_OUTPUT_FILE" | tail -n 1)"
    printf '\n%s\n' 'Build traffic is not a runtime policy. Learn the workload before applying an endpoint selection:'
    if [[ "$runtime_image" =~ ^sha256:[a-f0-9]{64}$ ]]; then
      printf '  %q net learn --image %q\n' "$REPO_ROOT/scripts/nosh.sh" "$runtime_image"
    else
      printf '  %q net learn --image %q\n' "$REPO_ROOT/scripts/nosh.sh" "$IMAGE_NAME"
    fi
  fi
  cleanup_learn_output
  return "$learn_status"
}

case "${1:-}" in
  profile)
    shift
    profile_build "$@"
    exit $?
    ;;
  net)
    if [[ "${2:-}" != "learn" ]]; then
      printf 'build-nosh: expected `net learn`\n' >&2
      exit 1
    fi
    shift 2
    learn_build_network "$@"
    exit $?
    ;;
esac

printf 'Building %s target=%s with USERNAME=%s USER_UID=%s USER_GID=%s\n' \
  "$IMAGE_NAME" "$TARGET" "$USERNAME" "$USER_UID" "$USER_GID"

DOCKER_BUILDKIT=1 python3 -B "$REPO_ROOT/scripts/nosh-cache.py" run --file "$BUILD_FILE" --target "$TARGET" -- docker build \
  --build-arg "USERNAME=${USERNAME}" \
  --build-arg "USER_UID=${USER_UID}" \
  --build-arg "USER_GID=${USER_GID}" \
  --target "${TARGET}" \
  -f "$BUILD_FILE" \
  -t "${IMAGE_NAME}" \
  "$@" \
  "$REPO_ROOT"
