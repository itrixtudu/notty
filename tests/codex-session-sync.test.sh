#!/usr/bin/env bash
# Run inside an existing container with Bash and rsync. No real SSH server used.
set -euo pipefail
root=$(cd -- "$(dirname -- "$0")/.." && pwd)
command -v rsync >/dev/null || { echo 'Please provide rsync in the test container.' >&2; exit 1; }
fixture=$(mktemp -d)
trap 'rm -rf -- "$fixture"' EXIT
source_profile="$fixture/source space's"
remote_profile="profile space's"
mkdir -p "$fixture/bin" "$fixture/remote" "$source_profile/sessions/2026/10/30" "$source_profile/archived_sessions"
cat > "$fixture/bin/ssh" <<'EOF'
#!/usr/bin/env bash
[[ $1 == fixture ]] || exit 99
shift
if [[ ${SYNC_TEST_FAIL_TRANSFER:-} == 1 && $* == *'--server'* ]]; then
  exit 23
fi
exec bash -c "$*"
EOF
chmod +x "$fixture/bin/ssh"
export PATH="$fixture/bin:$PATH"
# HOME is overridden only for the child fixture process, never the host shell.
sync_sessions() {
  env HOME="$fixture/remote" bash "$root/scripts/sync-codex-sessions.sh" --push fixture \
    --source "$source_profile" --remote-dir "$remote_profile" "$@" <<< 'yes'
}
expect_failure() {
  if "$@" >"$fixture/failure.log" 2>&1 <<< 'yes'; then
    printf 'Expected failure: %s\n' "$*" >&2
    exit 1
  fi
}
relative=sessions/2026/10/30/rollout-fixture.jsonl
printf 'original\n' > "$source_profile/$relative"
printf 'archive\n' > "$source_profile/archived_sessions/rollout-archive.jsonl"
printf 'secret\n' > "$source_profile/auth.json"
printf 'database\n' > "$source_profile/state_5.sqlite"
ln -s "$source_profile/auth.json" "$source_profile/sessions/link.jsonl"
sync_sessions --dry-run
[[ ! -e "$fixture/remote/$remote_profile" ]]
sync_sessions
target="$fixture/remote/$remote_profile"
cmp "$source_profile/$relative" "$target/$relative"
[[ -f "$target/archived_sessions/rollout-archive.jsonl" ]]
[[ ! -e "$target/auth.json" && ! -e "$target/state_5.sqlite" && ! -e "$target/sessions/link.jsonl" ]]
printf 'remote only\n' > "$target/sessions/remote-only.jsonl"
printf 'remote continuation\n' > "$target/$relative"
touch -t 203001010000 "$target/$relative"
sync_sessions
[[ $(cat "$target/$relative") == 'remote continuation' ]]
touch -t 202001010000 "$target/$relative"
sync_sessions
cmp "$source_profile/$relative" "$target/$relative"
[[ -f "$target/sessions/remote-only.jsonl" ]]
backup=$(find "$target/session-sync-backups" -name rollout-fixture.jsonl -print -quit)
[[ $(cat "$backup") == 'remote continuation' ]]
sync_sessions --push
expect_failure env HOME="$fixture/remote" bash "$root/scripts/sync-codex-sessions.sh" --push unreachable \
  --source "$source_profile"

# Pull reverses which side receives backups and newer-file protection.
local_profile="$fixture/local space's"
mkdir -p "$local_profile"
pull_sessions() {
  env HOME="$fixture/remote" bash "$root/scripts/sync-codex-sessions.sh" --pull fixture \
    --destination "$local_profile" --remote-dir "$remote_profile" "$@" <<< 'yes'
}
printf 'remote secret\n' > "$target/auth.json"
printf 'remote database\n' > "$target/state_5.sqlite"
printf 'not a transcript\n' > "$target/sessions/notes.txt"
printf 'not a source session\n' > "$target/session-sync-backups/excluded.jsonl"
ln -s "$target/auth.json" "$target/sessions/link.jsonl"
pull_sessions --dry-run
[[ ! -e "$local_profile/sessions" && ! -e "$local_profile/archived_sessions" \
  && ! -e "$local_profile/session-sync-backups" ]]
pull_output=$(pull_sessions)
[[ $pull_output == *'codex resume --all'* && $pull_output != *'ssh -t '* ]]
[[ $pull_output == *"$local_profile/session-sync-backups/"* ]]
cmp "$target/$relative" "$local_profile/$relative"
cmp "$target/archived_sessions/rollout-archive.jsonl" "$local_profile/archived_sessions/rollout-archive.jsonl"
[[ ! -e "$local_profile/auth.json" && ! -e "$local_profile/state_5.sqlite" \
  && ! -e "$local_profile/sessions/notes.txt" && ! -L "$local_profile/sessions/link.jsonl" \
  && ! -e "$local_profile/sessions/link.jsonl" && ! -e "$local_profile/session-sync-backups/excluded.jsonl" ]]
printf 'local only\n' > "$local_profile/sessions/local-only.jsonl"
printf 'local continuation\n' > "$local_profile/$relative"
touch -t 203001010000 "$local_profile/$relative"
pull_sessions
[[ $(cat "$local_profile/$relative") == 'local continuation' ]]
touch -t 202001010000 "$local_profile/$relative"
pull_sessions
cmp "$target/$relative" "$local_profile/$relative"
[[ $(cat "$local_profile/sessions/local-only.jsonl") == 'local only' ]]
backup=$(find "$local_profile/session-sync-backups" -name rollout-fixture.jsonl -print -quit)
[[ $(cat "$backup") == 'local continuation' ]]
pull_sessions

# CODEX_HOME selects the receiving profile when --destination is omitted.
default_profile="$fixture/default-profile"
mkdir -p "$default_profile"
env HOME="$fixture/remote" CODEX_HOME="$default_profile" \
  bash "$root/scripts/sync-codex-sessions.sh" --pull fixture --remote-dir "$remote_profile" <<< 'yes'
cmp "$target/$relative" "$default_profile/$relative"

# An archive-only source is valid; missing or empty remote sources are not.
mkdir -p "$fixture/remote/archive-only/archived_sessions" "$fixture/remote/empty"
printf 'archived only\n' > "$fixture/remote/archive-only/archived_sessions/archive-only.jsonl"
env HOME="$fixture/remote" bash "$root/scripts/sync-codex-sessions.sh" --pull fixture \
  --destination "$local_profile" --remote-dir archive-only <<< 'yes'
[[ $(cat "$local_profile/archived_sessions/archive-only.jsonl") == 'archived only' ]]
for remote_source in missing empty; do
  expect_failure env HOME="$fixture/remote" bash "$root/scripts/sync-codex-sessions.sh" --pull fixture \
    --destination "$local_profile" --remote-dir "$remote_source"
done
[[ ! -e "$fixture/remote/missing" ]]
expect_failure env HOME="$fixture/remote" bash "$root/scripts/sync-codex-sessions.sh" --pull fixture \
  --destination "$fixture/absent" --remote-dir "$remote_profile"
expect_failure env HOME="$fixture/remote" bash "$root/scripts/sync-codex-sessions.sh" --pull --dry-run fixture \
  --destination "$fixture/absent" --remote-dir "$remote_profile"
[[ ! -e "$fixture/absent" ]]

# Direction-specific options must be rejected regardless of argument order.
expect_failure pull_sessions --push
expect_failure sync_sessions --push --pull
expect_failure pull_sessions --source "$source_profile"
expect_failure sync_sessions --pull
expect_failure pull_sessions --remote-workdir /remote/project
expect_failure sync_sessions --destination "$local_profile"
expect_failure pull_sessions --destination
expect_failure pull_sessions --destination ''

# Failures propagate without claiming a completed transfer.
expect_failure env HOME="$fixture/remote" bash "$root/scripts/sync-codex-sessions.sh" --pull unreachable \
  --destination "$local_profile"
expect_failure env HOME="$fixture/remote" SYNC_TEST_FAIL_TRANSFER=1 \
  bash "$root/scripts/sync-codex-sessions.sh" --pull fixture \
  --destination "$local_profile" --remote-dir "$remote_profile"
[[ $(cat "$fixture/failure.log") != *'Sync complete.'* ]]
echo 'PASS: session transfer behavior'
