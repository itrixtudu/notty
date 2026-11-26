#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: nosh sync [--push|--pull] [options] user@host
       sync-codex-sessions.sh [--push|--pull] [options] user@host

Sync Codex conversation transcripts over SSH. SSH config controls port/key.
  --push                 Push local sessions to the remote profile
  --pull                 Pull remote sessions into the local profile (default)
  --source DIR           Local source profile (push only)
  --destination DIR      Existing local destination profile (pull only)
  --remote-dir DIR       Remote profile (default: .codex, relative to remote home)
  --remote-workdir DIR   Project directory for the printed resume command (push only)
  --dry-run              Preview transfers without creating files or directories
  -h, --help             Show help

The local profile defaults to $CODEX_HOME or ~/.codex in either direction.
Every transfer or dry-run asks for confirmation before connecting. Enter y or yes
to continue; any other answer or end of input cancels without connecting.
Newer destination files and destination-only sessions are preserved. Replacements
are backed up under the destination profile's session-sync-backups/. No credentials
or databases are copied. Append-only flags are never changed; handle them manually.
Stop sessions before handoff; this does not merge divergent chats.
EOF
}
fail() { printf 'sync-codex-sessions: %s\n' "$*" >&2; exit 1; }
# POSIX shell quoting for commands interpreted by the remote login shell.
quote() { local value=${1//\'/\'\\\'\'}; printf "'%s'" "$value"; }

local_dir=${CODEX_HOME:-$HOME/.codex}
remote_dir=.codex
remote_workdir=
remote_host=
direction=
source_selected=false
destination_selected=false
dry_run=false
while (( $# )); do
  case $1 in
    -h|--help) usage; exit 0 ;;
    --push|--pull)
      [[ -z $direction || $direction == "${1#--}" ]] || fail '--push and --pull are mutually exclusive'
      direction=${1#--}; shift ;;
    --dry-run) dry_run=true; shift ;;
    --source|--destination|--remote-dir|--remote-workdir)
      (( $# >= 2 )) || fail "missing value for $1"
      [[ -n $2 ]] || fail "empty value for $1"
      case $1 in
        --source) local_dir=$2; source_selected=true ;;
        --destination) local_dir=$2; destination_selected=true ;;
        --remote-dir) remote_dir=$2 ;;
        --remote-workdir) remote_workdir=$2 ;;
      esac
      shift 2 ;;
    -*) fail "unknown option: $1" ;;
    *) [[ -z $remote_host ]] || fail 'provide exactly one SSH host'
       remote_host=$1; shift ;;
  esac
done
direction=${direction:-pull}
if [[ $direction == pull ]]; then
  ! $source_selected || fail '--source is push-only; use --destination with --pull'
  [[ -z $remote_workdir ]] || fail '--remote-workdir is push-only'
else
  ! $destination_selected || fail '--destination is pull-only; use --source with --push'
fi
[[ -n $remote_host ]] || fail 'an SSH host is required (see --help)'
[[ $remote_host =~ ^[a-zA-Z0-9_][a-zA-Z0-9_.@-]*$ ]] || fail 'use a hostname, user@host, or SSH config alias'
for value in "$local_dir" "$remote_dir" "$remote_workdir"; do
  [[ $value != *$'\n'* && $value != *$'\r'* ]] || fail 'paths must not contain newlines'
done
[[ $remote_dir != '~'* ]] || fail 'use a home-relative or absolute remote directory, without ~'
[[ $remote_dir == /* ]] || remote_dir=./$remote_dir
[[ -d $local_dir ]] || fail "local profile directory does not exist: $local_dir"
local_dir=$(cd -- "$local_dir" && pwd -P)
if [[ $direction == push ]]; then
  [[ -d $local_dir/sessions || -d $local_dir/archived_sessions ]] || fail 'source has no sessions or archived_sessions directory'
fi
for dependency in rsync ssh; do
  command -v "$dependency" >/dev/null || fail "$dependency is required; please provide it"
done

if [[ $direction == pull ]]; then
  printf 'Pull Codex sessions\n  From: %s:%s/\n  To:   %s/\n' "$remote_host" "$remote_dir" "$local_dir" >&2
else
  printf 'Push Codex sessions\n  From: %s/\n  To:   %s:%s/\n' "$local_dir" "$remote_host" "$remote_dir" >&2
fi
printf '  Includes: sessions/ and archived_sessions/ JSONL files\n' >&2
$dry_run && printf '  Dry-run: preview only; no session files will be transferred.\n' >&2
printf 'Continue? [y/N] ' >&2
answer=
IFS= read -r answer || answer=
case "$answer" in
  [yY]|[yY][eE][sS]) ;;
  *) fail 'Sync cancelled; no connection made.' ;;
esac

remote_quoted=$(quote "$remote_dir")
# Resolve home-relative paths explicitly; do not depend on an SSH login cwd.
remote_setup='cd "$HOME" && command -v rsync >/dev/null'
if [[ $direction == pull ]]; then
  remote_setup+=" && { test -d $(quote "$remote_dir/sessions") || test -d $(quote "$remote_dir/archived_sessions"); }"
elif ! $dry_run; then
  remote_setup+=" && umask 077 && mkdir -p -- $remote_quoted"
fi
ssh "$remote_host" "$remote_setup" || fail 'remote preflight failed (SSH access and rsync are required; pull also requires remote sessions or archived_sessions)'
umask 077
backup_dir="session-sync-backups/$(date -u +%Y%m%dT%H%M%SZ)-$$-$RANDOM"
args=(-rtz -s --update --backup "--backup-dir=$backup_dir" --itemize-changes
  --chmod=Du=rwx,Dgo=,Fu=rw,Fgo=
  '--include=/sessions/' '--include=/archived_sessions/'
  '--include=/sessions/**/' '--include=/archived_sessions/**/'
  '--include=/sessions/**.jsonl' '--include=/archived_sessions/**.jsonl'
  '--exclude=*')
$dry_run && args+=(--dry-run)
# -s sends paths through the rsync protocol, without remote shell quoting.
# The server command below anchors home-relative paths at the remote HOME.
remote_path="$remote_host:$remote_dir/"
if [[ $direction == pull ]]; then
  operands=("$remote_path" "$local_dir/")
  receiving_dir=$local_dir
else
  operands=("$local_dir/" "$remote_path")
  receiving_dir=$remote_dir
fi
rsync "${args[@]}" --rsync-path='cd "$HOME" && rsync' -- \
  "${operands[@]}"
if $dry_run; then
  printf 'Preview complete; no session files transferred.\n'
else
  printf 'Sync complete. Replacement backups: %s/%s\n' "$receiving_dir" "$backup_dir"
fi
if [[ $direction == pull ]]; then
  printf 'Resume locally:\n  CODEX_HOME=%s codex resume --all\n' "$(quote "$local_dir")"
else
  resume="cd \"\$HOME\" && CODEX_HOME=$remote_quoted codex resume --all"
  [[ -z $remote_workdir ]] || resume+=" --cd $(quote "$remote_workdir")"
  printf 'Resume on the remote server:\n  ssh -t %s %s\n' "$(quote "$remote_host")" "$(quote "$resume")"
fi
