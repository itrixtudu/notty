#!/usr/bin/env bash
set -euo pipefail

umask 077

resolve_script_dir() {
  local source=${BASH_SOURCE[0]} dir
  while [[ -L $source ]]; do
    dir=$(cd -P "$(dirname "$source")" && pwd)
    source=$(readlink "$source")
    [[ $source == /* ]] || source=$dir/$source
  done
  cd -P "$(dirname "$source")" && pwd
}

SCRIPT_DIR=$(resolve_script_dir)
REPO_ROOT=$(cd -P "$SCRIPT_DIR/.." && pwd)
USER_ONLY=false
REMOVE_GUARD=false
PACKAGE_REMOVAL=false
PURGE_CONFIG=false
PURGE_STATE=false
DRY_RUN=false
YES=false
FORCE_FULL=false
SESSION_ARGS=()
PRESERVE_SOURCE_BINDINGS=false

usage() {
  cat <<'EOF'
Usage: nosh uninstall [options]

Remove the current user's Nosh setup, then optionally remove Nosh Guard.
Policy, evidence, project configuration, Docker images, and containers are
preserved unless an explicit purge option says otherwise.
Interactive Guard removal asks whether to purge configuration, evidence/state,
both, or neither (default). --yes and --dry-run use only the supplied flags.
If a standalone Guard receipt is missing, remove known incomplete-installation
files directly, using the saved prefix, NOSH_GUARD_PREFIX, or /opt/notty.
Configuration and evidence are preserved unless selected for purge.
Full host removal also removes verified system-wide completion from this source.
User-only removal and prepared reinstalls preserve the shared completion file.

Options:
  --user-only       remove managed user launchers/configuration, TUI venv, and source bindings
  --preserve-source-bindings
                    retain workspace/source identities during a prepared reinstall
  --guard           also remove the privileged Guard installation
  --purge-config    with --guard, remove Guard configuration
  --purge-state     with --guard, permanently remove Guard evidence and state
  --dry-run         print the verified removal plan without changing anything
  --clear-session-attributes / --keep-session-attributes
                    choose whether to clear append-only flags in the session tree
  --yes             confirm removal, incomplete-install cleanup, and supplied purges
  --force-full      purge all Nosh/Notty user config, data, state and caches,
                    /opt/notty, Guard config/state, and managed launchers;
                    accept all confirmations (sudo may authenticate)
  -h, --help        show this help
EOF
}

die() { printf 'nosh uninstall: %s\n' "$*" >&2; exit 1; }

while (($#)); do
  case $1 in
    --clear-session-attributes|--keep-session-attributes) SESSION_ARGS+=("$1") ;;
    --user-only) USER_ONLY=true ;;
    --preserve-source-bindings) PRESERVE_SOURCE_BINDINGS=true ;;
    --guard) REMOVE_GUARD=true ;;
    --purge-config) PURGE_CONFIG=true; REMOVE_GUARD=true ;;
    --purge-state) PURGE_STATE=true; REMOVE_GUARD=true ;;
    --dry-run) DRY_RUN=true ;;
    --yes) YES=true ;;
    --force-full) FORCE_FULL=true; YES=true; REMOVE_GUARD=true; PURGE_CONFIG=true; PURGE_STATE=true ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; die "unknown option: $1" ;;
  esac
  shift
done

[[ $USER_ONLY == false || $REMOVE_GUARD == false ]] \
  || die '--user-only conflicts with Guard and purge options'
[[ $FORCE_FULL == false || $PRESERVE_SOURCE_BINDINGS == false ]] \
  || die '--force-full conflicts with --preserve-source-bindings'
[[ -z ${SUDO_UID:-}${SUDO_GID:-}${SUDO_USER:-} ]] \
  || die 'run this command as the configured user, not through sudo'

CONFIG_HOME=${XDG_CONFIG_HOME:-${HOME:?HOME is required}/.config}
DATA_HOME=${XDG_DATA_HOME:-$HOME/.local/share}
STATE_HOME=${XDG_STATE_HOME:-$HOME/.local/state}
[[ $CONFIG_HOME == /* && $CONFIG_HOME != / && $DATA_HOME == /* && $DATA_HOME != / \
    && $STATE_HOME == /* && $STATE_HOME != / ]] \
  || die 'XDG configuration, data, and state homes must be absolute paths other than /'
CONFIG=$CONFIG_HOME/nosh/paths.conf
IMAGE_CONFIG=$CONFIG_HOME/nosh/policy-review-images.conf
SOURCE_BINDINGS=$STATE_HOME/nosh/setup/source-bindings
BIN_DIR=''
NOSH_BIN=''
GUARD_BIN=''
GUARD_PREFIX=''
PRIVILEGED_BIN=''
declare -A FIELDS=()

read_paths_config() {
  local metadata line key value
  [[ -e $CONFIG || -L $CONFIG ]] || return 0
  [[ -f $CONFIG && ! -L $CONFIG ]] || die "unsafe path configuration: $CONFIG"
  metadata=$(stat -Lc '%u %a %h' -- "$CONFIG")
  [[ $metadata == "$(id -u) 600 1" ]] || die "unsafe path configuration ownership/mode: $CONFIG"
  while IFS= read -r line || [[ -n $line ]]; do
    [[ -n $line && $line == *=* && $line != *$'\r'* ]] || die "malformed path configuration: $CONFIG"
    key=${line%%=*}; value=${line#*=}
    case $key in
      SCHEMA_VERSION|BIN_DIR|NOSH_BIN|NOSH_GUARD_BIN|NOSH_GUARD_PREFIX|NOSH_GUARD_PRIVILEGED_BIN) ;;
      *) die "unknown path configuration key: $key" ;;
    esac
    [[ ! -v FIELDS[$key] ]] || die "duplicate path configuration key: $key"
    FIELDS[$key]=$value
  done <"$CONFIG"
  [[ ${FIELDS[SCHEMA_VERSION]:-} == 1 ]] || die 'unsupported path configuration schema'
  for key in BIN_DIR NOSH_BIN NOSH_GUARD_BIN NOSH_GUARD_PREFIX NOSH_GUARD_PRIVILEGED_BIN; do
    [[ -v FIELDS[$key] && ${FIELDS[$key]} == /* ]] || die "invalid path configuration field: $key"
  done
  BIN_DIR=${FIELDS[BIN_DIR]}; NOSH_BIN=${FIELDS[NOSH_BIN]}; GUARD_BIN=${FIELDS[NOSH_GUARD_BIN]}
  GUARD_PREFIX=${FIELDS[NOSH_GUARD_PREFIX]}; PRIVILEGED_BIN=${FIELDS[NOSH_GUARD_PRIVILEGED_BIN]}
  [[ $PRIVILEGED_BIN == "$GUARD_PREFIX/bin/nosh-guard" ]] || die 'inconsistent Guard paths in configuration'
}

validate_managed_link() {
  local target=$1 expected=$2
  [[ -e $target || -L $target ]] || return 0
  [[ -L $target && $(readlink "$target") == "$expected" ]] \
    || die "refusing to remove foreign launcher: $target"
}

validate_optional_user_file() {
  local target=$1 metadata
  [[ -e $target || -L $target ]] || return 0
  [[ -f $target && ! -L $target ]] || die "refusing unsafe user configuration removal: $target"
  metadata=$(stat -Lc '%u %a %h' -- "$target")
  [[ $metadata == "$(id -u) 600 1" ]] || die "refusing user configuration with unsafe ownership/mode: $target"
}

validate_image_config() {
  local line key value count=0
  declare -A seen=()
  [[ -f $IMAGE_CONFIG && ! -L $IMAGE_CONFIG ]] || return 0
  while IFS= read -r line || [[ -n $line ]]; do
    [[ -n $line && $line == *=* && $line != *$'\r'* ]] \
      || die "malformed Policy Review image configuration: $IMAGE_CONFIG"
    key=${line%%=*}; value=${line#*=}; ((count += 1))
    case $key in
      SCHEMA_VERSION) [[ $value == 1 ]] || die 'unsupported Policy Review image configuration schema' ;;
      NOSH_POLICY_TOOLING_IMAGE)
        [[ $value =~ ^sha256:[a-f0-9]{64}$ ]] || die "invalid image digest in $IMAGE_CONFIG"
        ;;
      *) die "unknown Policy Review image configuration key: $key" ;;
    esac
    [[ ! -v seen[$key] ]] || die "duplicate Policy Review image configuration key: $key"
    seen[$key]=1
  done <"$IMAGE_CONFIG"
  [[ $count == 2 && -v seen[SCHEMA_VERSION] && -v seen[NOSH_POLICY_TOOLING_IMAGE] ]] \
    || die "incomplete Policy Review image configuration: $IMAGE_CONFIG"
}

# Full purge targets application namespaces only, never their shared parents.
FULL_USER_PATHS=()
FULL_SYSTEM_PATHS=(/opt/notty /etc/nosh-guard /var/lib/nosh-guard)
if [[ $FORCE_FULL == true ]]; then
  [[ $HOME == /* && $HOME != / ]] || die 'full purge requires an absolute HOME other than /'
  for base in "$HOME/.config" "$HOME/.local" "$HOME/.local/share" "$HOME/.local/state" \
              "$HOME/.cache" "$CONFIG_HOME" "$DATA_HOME" "$STATE_HOME" "${XDG_CACHE_HOME:-$HOME/.cache}"; do
    [[ $base == /* && $base != / ]] || die 'full purge requires absolute application parent paths other than /'
    FULL_USER_PATHS+=("$base/nosh" "$base/notty")
  done
  # Validate every target before deleting anything. Redirected paths and
  # mounted subtrees are refused, including symlinked application roots.
  python3 -I -S - "${FULL_USER_PATHS[@]}" "${FULL_SYSTEM_PATHS[@]}" <<'PY_CHECK'
import os
from pathlib import Path
import re
import sys
mounts = []
for line in Path('/proc/self/mountinfo').read_text().splitlines():
    mounts.append(Path(re.sub(r'\\([0-7]{3})', lambda match: chr(int(match[1], 8)), line.split()[4])))
for raw in sys.argv[1:]:
    path = Path(raw)
    if str(path) != os.path.normpath(raw) or '..' in path.parts or path.resolve() != path:
        raise SystemExit('nosh uninstall: refusing redirected purge path: ' + raw)
    if not path.is_symlink() and any(mount == path or path in mount.parents for mount in mounts):
        raise SystemExit('nosh uninstall: unmount application storage before full purge: ' + raw)
PY_CHECK
fi

finish_full_purge() {
  [[ $FORCE_FULL == true ]] || return 0
  # Run only after successful Guard removal. A failure remains visible/retryable.
  sudo rm -rf --one-file-system -- "${FULL_SYSTEM_PATHS[@]}"
  remove_user_setup
  for target in "${FULL_USER_PATHS[@]}"; do
    rm -rf --one-file-system -- "$target"
  done
  printf '%s\n' 'Full purge complete: Nosh/Notty user directories, /opt/notty, and Guard config/state removed.'
}

read_paths_config
if [[ $FORCE_FULL == true && -z $BIN_DIR ]]; then
  BIN_DIR=$HOME/.local/bin
  NOSH_BIN=$REPO_ROOT/scripts/nosh.sh
  GUARD_BIN=$REPO_ROOT/bin/nosh-guard
  for launcher in nosh nosh-guard; do
    target=$BIN_DIR/$launcher
    [[ -L $target ]] || continue
    link=$(readlink "$target")
    case "$link" in
      "$REPO_ROOT/scripts/nosh.sh"|"$REPO_ROOT/bin/nosh-guard"|/usr/lib/notty/nosh/scripts/nosh.sh|/usr/lib/notty/nosh/bin/nosh-guard|/opt/notty/bin/nosh-guard)
        if [[ $launcher == nosh ]]; then NOSH_BIN=$link; else GUARD_BIN=$link; fi ;;
    esac
  done
fi
if [[ -n $BIN_DIR ]]; then
  validate_managed_link "$BIN_DIR/nosh" "$NOSH_BIN"
  validate_managed_link "$BIN_DIR/nosh-guard" "$GUARD_BIN"
fi
validate_optional_user_file "$IMAGE_CONFIG"
validate_image_config
# Source bindings are disposable installation identities, not project policies
# or evidence. Refuse redirected or shared paths before removing any user setup.
for directory in "$STATE_HOME/nosh" "$STATE_HOME/nosh/setup" "$SOURCE_BINDINGS"; do
  [[ -e $directory || -L $directory ]] || continue
  [[ -d $directory && ! -L $directory ]] \
    || die "refusing unsafe source binding directory: $directory"
  [[ $(stat -Lc '%u' -- "$directory") == "$(id -u)" ]] \
    || die "source binding directory is not owned by the current user: $directory"
  mode=$(stat -Lc '%a' -- "$directory")
  (( (8#$mode & 0022) == 0 )) \
    || die "source binding directory is writable by others: $directory"
done


printf '%s\n' 'User removal plan:'
[[ -z $BIN_DIR ]] || printf '  launcher: %s\n  launcher: %s\n' "$BIN_DIR/nosh" "$BIN_DIR/nosh-guard"
printf '  config:   %s\n  config:   %s\n' "$CONFIG" "$IMAGE_CONFIG"
if [[ $PRESERVE_SOURCE_BINDINGS == true ]]; then
  printf '  preserved source bindings: %s\n' "$SOURCE_BINDINGS"
else
  printf '  source bindings: %s (reinstall will register fresh identities)\n' "$SOURCE_BINDINGS"
fi
if [[ $FORCE_FULL == true ]]; then
  printf '  full purge: %s\n' "${FULL_USER_PATHS[@]}" "${FULL_SYSTEM_PATHS[@]}"
  printf '%s\n' '  preserved: host agent profiles (including ~/.codex), Docker data, and repository .nosh files'
else
  printf '%s\n' '  preserved: policies, evidence, signing state, Docker data, and repository .nosh files'
fi

confirm() {
  local prompt=$1 answer
  [[ $YES == true ]] && return 0
  [[ -t 0 ]] || return 1
  read -r -p "$prompt [y/N]: " answer
  [[ $answer == y || $answer == Y ]]
}

remove_completion() {
  [[ $PRESERVE_SOURCE_BINDINGS == false ]] || return 0
  [[ -e /etc/bash_completion.d/nosh || -L /etc/bash_completion.d/nosh ]] || return 0
  local args=(remove --source-root "$REPO_ROOT")
  [[ $DRY_RUN == false ]] || args+=(--dry-run)
  python3 -I -S "$REPO_ROOT/scripts/nosh-bash-completion.py" "${args[@]}"
}

remove_user_setup() {
  if [[ -n $BIN_DIR ]]; then
    [[ ! -L $BIN_DIR/nosh ]] || unlink "$BIN_DIR/nosh"
    [[ ! -L $BIN_DIR/nosh-guard ]] || unlink "$BIN_DIR/nosh-guard"
  fi
  [[ ! -f $CONFIG ]] || unlink "$CONFIG"
  [[ ! -f $IMAGE_CONFIG ]] || unlink "$IMAGE_CONFIG"

  if [[ $PRESERVE_SOURCE_BINDINGS == false && -d $SOURCE_BINDINGS && ! -L $SOURCE_BINDINGS ]]; then
    rm -rf -- "$SOURCE_BINDINGS"
  fi
  printf '%s\n' 'Removed the verified user setup.'
}

if [[ $DRY_RUN == false && $FORCE_FULL == false ]]; then
  confirm 'Remove the verified user setup?' || { printf '%s\n' 'User uninstall cancelled.'; exit 0; }
  remove_user_setup
fi

[[ $USER_ONLY == false ]] || exit 0
if [[ $REMOVE_GUARD == false && $DRY_RUN == false && $YES == false && -t 0 ]]; then
  confirm 'Continue with privileged Nosh Guard removal?' && REMOVE_GUARD=true
fi
[[ $REMOVE_GUARD == true ]] || { printf '%s\n' 'Nosh Guard was preserved.'; exit 0; }

if [[ $DRY_RUN == false && $YES == false && -t 0 \
    && $PURGE_CONFIG == false && $PURGE_STATE == false ]]; then
  printf '%s\n' \
    'What should be purged with Nosh Guard?' \
    '  0) Nothing — preserve Guard configuration and evidence/state' \
    '  1) Configuration — installed adapter/version files and network contract' \
    '  2) Evidence and state — /var/lib/nosh-guard' \
    '  3) Both - clean Guard and Config' \
    'Project setup, Docker images, and containers are preserved.'
  while true; do
    read -r -p 'Purge [0]: ' purge_choice \
      || { printf '\nGuard removal cancelled.\n'; exit 0; }
    case $purge_choice in
      ''|0) break ;;
      1) PURGE_CONFIG=true; break ;;
      2) PURGE_STATE=true; break ;;
      3) PURGE_CONFIG=true; PURGE_STATE=true; break ;;
      *) printf '%s\n' 'Choose 0, 1, 2, or 3.' ;;
    esac
  done
fi

if [[ $DRY_RUN == false && ( $PURGE_CONFIG == true || $PURGE_STATE == true ) ]]; then
  [[ $PURGE_CONFIG == false ]] || printf '%s\n' 'PURGE REQUESTED: Guard configuration will be permanently deleted.' >&2
  [[ $PURGE_STATE == false ]] || printf '%s\n' 'PURGE REQUESTED: Guard evidence and state will be permanently deleted.' >&2
  if [[ $YES == false ]]; then
    read -r -p 'Type PURGE to continue: ' purge_answer \
      || { printf '\nGuard purge cancelled.\n'; exit 0; }
    [[ $purge_answer == PURGE ]] || { printf '%s\n' 'Guard purge cancelled.'; exit 0; }
  fi
fi

if command -v dpkg-query >/dev/null 2>&1; then
  package_status=''
  if package_status=$(dpkg-query -W -f='${Status}' notty-nosh 2>/dev/null); then
    read -r package_want package_error package_state package_extra <<<"$package_status"
    [[ -n $package_want && -n $package_error && -n $package_state && -z $package_extra ]] \
      || die 'cannot determine notty-nosh package ownership; repair the package database first'
    case $package_state in
      not-installed) ;;
      config-files) [[ $PURGE_CONFIG == false ]] || PACKAGE_REMOVAL=true ;;
      *) PACKAGE_REMOVAL=true ;;
    esac
  else
    package_result=$?
    [[ $package_result == 1 ]] \
      || die 'cannot determine notty-nosh package ownership; repair the package database first'
  fi
fi

if [[ $PACKAGE_REMOVAL == true ]]; then
  package_action=remove
  [[ $PURGE_CONFIG == false ]] || package_action=purge
  command=(sudo apt-get "$package_action" notty-nosh)
  [[ $YES == false ]] || command+=(--yes)
else
  receipt=/etc/nosh-guard-install-layout.conf
  if [[ ! -e $receipt && ! -L $receipt ]]; then
    cleanup_prefix=${GUARD_PREFIX:-${NOSH_GUARD_PREFIX:-/opt/notty}}
    command=(sudo bash "$REPO_ROOT/scripts/install-nosh-guard-host-bundle.sh"
             uninstall --prefix "$cleanup_prefix" --incomplete)
    [[ $PURGE_CONFIG == false ]] || command+=(--purge-config)
    [[ $PURGE_STATE == false ]] || command+=(--purge-state)
    command+=("${SESSION_ARGS[@]}")
    [[ $YES == false ]] || command+=(--yes)
    printf '%s\n' 'Guard receipt is missing. Removing known incomplete-installation files directly.'
    printf 'Incomplete Guard cleanup command:'; printf ' %q' "${command[@]}"; printf '\n'
    if [[ $DRY_RUN == true ]]; then
      remove_completion
      printf '%s\n' 'No changes made. Root ownership, paths, and service prefix will be checked before cleanup.'
      exit 0
    fi
    confirm 'Run the privileged Guard cleanup command?' \
      || { printf '%s\n' 'Guard cleanup cancelled.'; exit 0; }
    remove_completion
    "${command[@]}"
    finish_full_purge
    exit 0
  fi
  [[ -f $receipt && ! -L $receipt ]] || die 'Guard installation receipt is unavailable or unsafe; removal was not attempted'
  [[ $(stat -Lc '%u %a %h' -- "$receipt") == '0 644 1' ]] \
    || die 'Guard installation receipt has unsafe ownership or mode'
  [[ $(sed -n '/^\(SCHEMA_VERSION\|NOSH_GUARD_PREFIX\|MANIFEST_SHA256\)=/!p' "$receipt" | wc -l) == 0 ]] \
    || die 'Guard installation receipt has unknown fields'
  [[ $(sed -n '$=' "$receipt") == 3 && $(sed -n 's/^SCHEMA_VERSION=//p' "$receipt") == 1 \
      && $(sed -n 's/^MANIFEST_SHA256=//p' "$receipt") =~ ^[a-f0-9]{64}$ ]] \
    || die 'Guard installation receipt is malformed'
  receipt_prefix=$(sed -n 's/^NOSH_GUARD_PREFIX=//p' "$receipt")
  [[ $receipt_prefix =~ ^/[A-Za-z0-9][A-Za-z0-9._+-]*(/[A-Za-z0-9][A-Za-z0-9._+-]*)*$ \
      && $receipt_prefix != / ]] || die 'Guard installation receipt has an unsafe prefix'
  installer=$receipt_prefix/lib/notty/nosh-guard/current/install.sh
  [[ -x $installer && ! -L $installer ]] || die "verified Guard uninstaller is unavailable: $installer"
  installer_metadata=$(stat -Lc '%u %a %h' -- "$installer")
  installer_mode=${installer_metadata#* }; installer_mode=${installer_mode%% *}
  [[ ${installer_metadata%% *} == 0 && ${installer_metadata##* } == 1 ]] \
    && (( (8#$installer_mode & 8#22) == 0 )) \
    || die 'verified Guard uninstaller has unsafe ownership or mode'
  command=(sudo "$installer" uninstall --prefix "$receipt_prefix" "${SESSION_ARGS[@]}")
  [[ $PURGE_CONFIG == false ]] || command+=(--purge-config)
  [[ $PURGE_STATE == false ]] || command+=(--purge-state)
  [[ $YES == false ]] || command+=(--yes)
fi

printf 'Guard removal command:'; printf ' %q' "${command[@]}"; printf '\n'
if [[ $PACKAGE_REMOVAL == true && $PURGE_STATE == true ]]; then
  printf '%s\n' 'After package removal: permanently remove /var/lib/nosh-guard'
fi
if [[ $DRY_RUN == true ]]; then
  remove_completion
  exit 0
fi
confirm 'Run the privileged Guard removal command?' || { printf '%s\n' 'Nosh Guard was preserved.'; exit 0; }
# Remove before package deletion can remove the helper itself. Prepared
# reinstalls retain the shared completion and its original source tag.
remove_completion
if [[ $PACKAGE_REMOVAL == true ]]; then
  "${command[@]}"
  if [[ $PURGE_STATE == true ]]; then
    sudo rm -rf -- /var/lib/nosh-guard
    printf '%s\n' 'Permanently removed /var/lib/nosh-guard evidence and state.'
  fi
  finish_full_purge
  exit 0
fi
"${command[@]}"
finish_full_purge
