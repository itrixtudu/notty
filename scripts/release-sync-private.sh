#!/usr/bin/env bash
set -euo pipefail

# Private staging helper: intentionally excluded via .git/info/exclude.
# Usage: RELEASE_USER=user ./scripts/release-sync-private.sh [--dest /absolute/path] [--dry-run]
# Requires Bash, Python 3, Git, rsync (with --chown), and sudo on the host.
# The destination must be dedicated to this mirror. Ignored destination files
# are removed; existing .git entries are protected. Stop writers for a stable copy.

usage() {
  cat <<'HELP'
Usage: release-sync-private.sh [--user USER] [--dest /absolute/path] [--dry-run]
--user defaults to the RELEASE_USER environment variable.
--dest defaults to notty inside USER's home directory from the account database.
Mirror staging, excluding Git metadata, this script, and Git-ignored paths.
Delete stale and ignored destination files; preserve destination Git metadata.
Set destination ownership to USER and their primary group; preserve file modes.
--dry-run previews copies and deletions without changing the destination.
Sudo asks for your password in the terminal; never put it in this command.
HELP
}
fail() { printf 'release-sync: %s\n' "$*" >&2; exit 1; }
releaseUser="${RELEASE_USER:-}"
destination=''
dryRun=0
while (($#)); do
  case "$1" in
    --user|--dest)
      (($# >= 2)) || fail "Missing value for $1"
      if [[ "$1" == --user ]]; then releaseUser="$2"; else destination="$2"; fi
      shift 2 ;;
    --dry-run) dryRun=1; shift ;;
    --help|-h) usage; exit 0 ;;
    *) fail "Unknown argument: $1" ;;
  esac
done
[[ -n "$releaseUser" ]] || { usage >&2; exit 1; }
for tool in python3 git rsync sudo; do
  command -v "$tool" >/dev/null || fail "Required host tool is missing: $tool"
done
if [[ -z "$destination" ]]; then
  destination="$(python3 - "$releaseUser" <<'PY'
import os, pwd, sys
try:
    account = pwd.getpwnam(sys.argv[1])
except KeyError:
    sys.exit('release-sync: Unknown release user: ' + sys.argv[1])
print(os.path.join(account.pw_dir, 'notty'))
PY
)"
fi
scriptPath="$(realpath -- "${BASH_SOURCE[0]}")"
repoRoot="$(cd -- "$(dirname -- "$scriptPath")/.." && pwd -P)"
[[ "$(git -C "$repoRoot" rev-parse --show-toplevel)" == "$repoRoot" ]] || fail 'Script must live in the staging repository scripts directory'

# Authenticate before inspecting another user's private home directory.
sudo -v

# Validate with privileges. Reject symlink components, system/home roots,
# and overlap in either direction. Use numeric identity for rsync ownership.
identity="$(sudo -- python3 - "$repoRoot" "$destination" "$releaseUser" <<'PY'
import os, pathlib, pwd, sys
source, destination, username = sys.argv[1:]
def fail(message):
    sys.exit('release-sync: ' + message)
try:
    account = pwd.getpwnam(username)
except KeyError:
    fail('Unknown release user: ' + username)
if account.pw_uid == 0:
    fail('Release user must not be root')
if not os.path.isabs(destination):
    fail('Destination must be an absolute path')
path = pathlib.Path(os.path.normpath(destination))
for part in (path, *path.parents):
    if part.is_symlink():
        fail('Destination contains a symlink: ' + str(part))
resolved = str(path.resolve())
protected = {'/', '/home', '/root', '/usr', '/etc', '/var', '/tmp', '/opt', '/srv', '/mnt', '/media'}
protected.update(os.path.realpath(p.pw_dir) for p in pwd.getpwall())
if resolved in protected:
    fail('Destination must be a dedicated release directory, not a system or home root')
if os.path.commonpath([source, resolved]) in (source, resolved):
    fail('Destination and staging must not overlap')
if path.exists() and not path.is_dir():
    fail('Destination exists and is not a directory')
print(f'{account.pw_uid}:{account.pw_gid}')
PY
)"
filterFile="$(mktemp)"
trap 'rm -f -- "$filterFile"' EXIT

# Git evaluates nested .gitignore rules and negations, including tracked paths.
# Supply NUL-delimited, escaped rsync patterns so spaces and newlines are safe.
python3 - "$repoRoot" "$scriptPath" "$filterFile" <<'PY'
import os, subprocess, sys
root, script, output = map(os.fsencode, sys.argv[1:])
paths = []
for current, directories, files in os.walk(root, followlinks=False):
    directories[:] = [name for name in directories if name != b'.git']
    for name in directories + files:
        if name != b'.git':
            paths.append(os.path.relpath(os.path.join(current, name), root))
result = subprocess.run(
    ['git', '-C', os.fsdecode(root), 'check-ignore', '--no-index', '--stdin', '-z'],
    input=b'\0'.join(paths) + (b'\0' if paths else b''), stdout=subprocess.PIPE)
if result.returncode not in (0, 1):
    sys.exit(result.returncode)
ignored = set(filter(None, result.stdout.split(b'\0')))
ignored.add(os.path.relpath(script, root))
def escape(path):
    for char in (b'\\', b'*', b'?', b'['):
        path = path.replace(char, b'\\' + char)
    return path
with open(output, 'wb') as stream:
    for path in sorted(ignored):
        stream.write(b'/' + escape(path) + b'\0')
PY

printf 'Staging: %s\nRelease: %s\nOwner: %s (%s)\n' "$repoRoot" "$destination" "$releaseUser" "$identity"
args=(-a --itemize-changes --delete --delete-excluded --chown="$identity"
  --filter='P .git' --filter='P .git/***' --exclude='.git'
  --from0 --exclude-from="$filterFile")
if ((dryRun)); then
  args+=(--dry-run)
else
  sudo -- mkdir -p -- "$destination"
fi
sudo -- rsync "${args[@]}" -- "$repoRoot/" "$destination/"
if ((dryRun)); then
  printf 'Dry run complete; destination unchanged.\n'
else
  printf 'Release sync complete.\n'
fi
