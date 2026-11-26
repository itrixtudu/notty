#!/usr/bin/env bash
# Sourced by unprivileged launchers after resolving their own installation.
nosh_source_failure() {
  local own=$1 message=$2
  if command -v python3 >/dev/null 2>&1 && [[ -f "$own/scripts/nosh-diagnostic.py" ]]; then
    if python3 -I -S "$own/scripts/nosh-diagnostic.py" "$message"; then
      return 0
    fi
  fi
  printf 'Stopped: Nosh source selection\n  Found: %q\n' "$message" >&2
  printf '%s\n' \
    '  Why: Nosh could not select a valid installation directory.' \
    '  Next: Unset NOSH_HOME to use this launcher, or set it to an absolute installation containing scripts/nosh.sh and docker/Dockerfile.nosh, then retry.' \
    '  Expected: The selected installation is available and startup can continue.' >&2
}

nosh_select_source() {
  local own=$1 selected=${NOSH_HOME:-} installed=/usr/lib/notty/nosh development="$HOME/notty" answer arg quiet=false
  shift
  for arg in "$@"; do
    case "$arg" in --help|-h|--version|completion|completions|--json|--private-json|--dry-run) quiet=true ;; esac
  done
  if [[ -z "$selected" ]]; then
    selected=$own
    if [[ $quiet == false && -t 0 && -t 2 && -f "$installed/scripts/nosh.sh" && -f "$development/scripts/nosh.sh" && -f "$installed/docker/Dockerfile.nosh" && -f "$development/docker/Dockerfile.nosh" && ! "$installed" -ef "$development" ]]; then
      printf 'Nosh installation:\n  1) Installed — %s\n  2) Development — %s\nChoose [1/2] (Enter: current installation): ' "$installed" "$development" >&2
      read -r answer || { nosh_source_failure "$own" 'Installation selection ended without an answer; retry and select 1, 2, or Enter.'; return 1; }
      case "$answer" in 1) selected=$installed ;; 2) selected=$development ;; '') ;; *) nosh_source_failure "$own" 'Expected 1 or 2 for installation selection; retry and choose one of the displayed installations.'; return 2 ;; esac
    fi
  fi
  [[ "$selected" == /* && -f "$selected/scripts/nosh.sh" && -f "$selected/docker/Dockerfile.nosh" && "$selected" != *$'\n'* && "$selected" != *$'\r'* ]] || {
    nosh_source_failure "$own" "NOSH_HOME must be an absolute Nosh installation directory containing scripts/nosh.sh and docker/Dockerfile.nosh: $selected. Unset NOSH_HOME to use this launcher, or set it to the intended valid installation, then retry."
    return 2
  }
  selected=$(cd -P -- "$selected" && pwd) || {
    nosh_source_failure "$own" 'The selected installation directory could not be entered; inspect its permissions and existence, then retry.'
    return 2
  }
  export NOSH_HOME=$selected
  if [[ "$selected" == "$installed" ]]; then export NOSH_SOURCE_KIND=installed; else export NOSH_SOURCE_KIND=development; fi
}
