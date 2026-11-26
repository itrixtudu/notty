# Shared declarations embedded in the private control snapshot by both entrypoints.
# Do not source mutable checkout files after a profiled workload has started.

path_is_within() {
  local selected="$1"
  local parent="$2"

  if [[ "$parent" == / ]]; then
    [[ "$selected" == /* ]]
    return
  fi
  [[ "$selected" == "$parent" || "$selected" == "$parent/"* ]]
}

paths_overlap() {
  local first="$1"
  local second="$2"

  path_is_within "$first" "$second" || path_is_within "$second" "$first"
}

directory_identity() {
  local selected="$1"
  local canonical

  [[ "$selected" == /* && -d "$selected" && ! -L "$selected" ]] || return 1
  canonical="$(realpath -e -- "$selected" 2>/dev/null)" || return 1
  [[ "$canonical" == "$selected" ]] || return 1
  stat -c '%d:%i' -- "$selected" 2>/dev/null
}

private_directory_identity() {
  local selected="$1"
  local identity
  local stat_uid
  local stat_mode

  identity="$(directory_identity "$selected")" || return 1
  read -r stat_uid stat_mode < <(stat -c '%u %a' -- "$selected") || return 1
  [[ "$stat_uid" == "${EUID:-$(id -u)}" && "$stat_mode" == 700 ]] || return 1
  printf '%s\n' "$identity"
}

create_private_temp_directory() {
  local label="$1"
  local template="$2"
  local workdir="$3"
  local workdir_kind="${4:-runtime}"
  local root
  local canonical_root
  local selected
  local canonical

  # Deliberately ignore TMPDIR: the candidate receives its workspace as a
  # writable bind mount, so a caller-controlled TMPDIR may cross that boundary.
  for root in /tmp /var/tmp; do
    [[ -d "$root" && ! -L "$root" && -w "$root" ]] || continue
    canonical_root="$(realpath -e -- "$root" 2>/dev/null)" || continue
    if ! selected="$(mktemp -d "$canonical_root/$template")"; then
      continue
    fi
    canonical="$(realpath -e -- "$selected" 2>/dev/null || true)"
    if [[ "$canonical" == "$selected" ]] \
      && ! paths_overlap "$selected" "$workdir" \
      && private_directory_identity "$selected" >/dev/null; then
      printf '%s\n' "$selected"
      return
    fi
    rm -rf -- "$selected"
  done
  die "could not create a canonical private $label disjoint from $workdir_kind workdir $workdir"
}

revalidate_directory_identity() {
  local label="$1"
  local selected="$2"
  local expected_identity="$3"
  local actual_identity

  actual_identity="$(directory_identity "$selected")" \
    || die "$label is no longer the same canonical non-symlink directory: $selected"
  [[ "$actual_identity" == "$expected_identity" ]] \
    || die "$label identity changed while profiling: $selected"
}

revalidate_private_directory() {
  local label="$1"
  local selected="$2"
  local expected_identity="$3"
  local workdir="$4"
  local workdir_kind="${5:-runtime}"
  local actual_identity

  actual_identity="$(private_directory_identity "$selected")" \
    || die "$label is no longer a private canonical directory: $selected"
  [[ "$actual_identity" == "$expected_identity" ]] \
    || die "$label identity changed while profiling: $selected"
  ! paths_overlap "$selected" "$workdir" \
    || die "$label overlaps $workdir_kind workdir $workdir"
}

remove_private_directory_if_owned() {
  local selected="$1"
  local expected_identity="$2"
  local actual_identity

  [[ -n "$selected" && -n "$expected_identity" ]] || return 0
  actual_identity="$(private_directory_identity "$selected" 2>/dev/null || true)"
  [[ -n "$actual_identity" && "$actual_identity" == "$expected_identity" ]] || return 0
  rm -rf -- "$selected"
}

print_command() {
  printf '  '
  printf '%q ' "$@"
  printf '\n'
}

resolve_local_image_identity() {
  local requested="$1"
  local abi_label="$2"
  local expected_abi="$3"
  local on_error="$4"
  local inspection

  [[ "$requested" =~ ^sha256:[a-f0-9]{64}$ ]] \
    || "$on_error" invalid
  inspection="$("$DOCKER_BIN" image inspect \
    --format "{{.Id}}|{{index .Config.Labels \"$abi_label\"}}" \
    "$requested" 2>/dev/null)" \
    || "$on_error" missing
  [[ "$inspection" =~ ^(sha256:[a-f0-9]{64})\|([^\|[:space:]]+)$ ]] \
    || "$on_error" inspection
  [[ "${BASH_REMATCH[1]}" == "$requested" ]] \
    || "$on_error" identity
  [[ "${BASH_REMATCH[2]}" == "$expected_abi" ]] \
    || "$on_error" abi "${BASH_REMATCH[2]}"
  printf '%s\n' "$requested"
}
