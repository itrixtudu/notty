# Sync Codex sessions over SSH

Pull remote sessions into your existing local Codex profile (`--pull` is the default):

```bash
nosh sync --dry-run user@server
nosh sync user@server
nosh sync --pull user@server
```

Push local sessions to the remote profile:

```bash
nosh sync --push user@server --remote-workdir /srv/notty --dry-run
nosh sync --push user@server --remote-workdir /srv/notty
```

The command displays the direction, source, destination, and whether this is a
dry-run, then asks `Continue? [y/N]` before making any SSH connection. Enter `y`
or `yes` to proceed (case-insensitive); any other answer or end of input cancels
with a nonzero exit status. Confirmation also applies to dry-runs because they
connect to the remote host. No transfer runs with unanswered confirmation.

From a checkout without the installed launcher, use `./scripts/nosh.sh sync`.
Direct `./scripts/sync-codex-sessions.sh` invocation has the same pull default
and confirmation behavior. This is a host command; omit Docker/QEMU backend
selectors. No Docker daemon or running Nosh container is needed.

Use `--destination /path/to/local/.codex` with pull to select another existing
directory; it may be empty. The remote source must contain `sessions/` or
`archived_sessions/`. Pull never creates remote directories. `--push` and
`--pull` are mutually exclusive; `--source` and `--remote-workdir` are push-only,
and `--destination` is pull-only.

SSH config supplies connection ports and keys; an SSH alias works as the
host argument. Provide Bash, rsync 3.0 or newer and SSH locally, and rsync 3.0 or
newer remotely. Paths are sent through the rsync protocol with `-s` to preserve
spaces and shell quoting characters ([rsync manual](https://download.samba.org/pub/rsync/rsync.1#opt--secluded-args)).
Resuming requires an authenticated, compatible Codex installation on the receiving
machine. Nothing is installed automatically.

The local profile defaults to `$CODEX_HOME`, or `~/.codex`, in either direction.
Override the push source with `--source /path/to/state`, or the pull destination
with `--destination /path/to/state`. Managed Nosh sessions may instead live under
`~/.local/state/nosh/codex/<profile-key>/state`; select the actual state directory
containing your conversations. `--remote-dir` defaults to `.codex` relative to
the remote user's home and also accepts an absolute path. Use absolute paths for
`--remote-workdir`. Pass the remote profile root, not its `sessions/` child;
`user@host:path` syntax is not supported. Keep project checkouts current separately.

Only regular JSONL files under `sessions/` and `archived_sessions/` are copied.
Archives remain archived. Credentials, configuration, global history/indexes,
SQLite databases, plugins, and project files are not transferred. Session names
from local indexes may therefore be unavailable; use the original session ID.

Stop sessions before the final transfer, then run the printed resume command
(local after pull, over SSH after push).
You can also run `codex resume SESSION_ID --cd /remote/project` in the destination
profile. The [official command reference](https://learn.chatgpt.com/docs/developer-commands?surface=cli#codex-resume)
documents resume selection and working-directory overrides.

Transfers skip files with newer destination modification times and retain
destination-only files. Replaced files are backed up beneath
`DESTINATION_PROFILE/session-sync-backups/<timestamp>-<unique-suffix>/`, retaining
relative paths. Backups are local for pull and remote for push.
There is no deletion or in-place update. Timestamp comparisons assume
reasonably synchronized clocks; they cannot merge independently continued chats.
Restore a backup only while the affected session is stopped. The script never
changes append-only flags or stops the host protection monitor. Handle those
flags manually; filesystem protection or permission failures return an error.

`--dry-run` connects to check remote rsync and preview changes but creates no
directories or session files on either side. SSH itself may perform its normal known-host
handling. A failed SSH or rsync operation returns a nonzero exit status.

## Acceptance checks

Use isolated profiles and an existing container with Bash, rsync, SSH, and Codex.
Run `bash tests/codex-session-sync.test.sh` in the container for transfer coverage;
this suite uses real rsync and a local SSH fixture, so it needs no real SSH server.
Verify initial/repeated transfers in both directions, newer destination preservation,
replacement backups, destination-only preservation, excluded credentials/databases,
paths with spaces and apostrophes, dry runs, invalid options, and failed SSH/rsync
operations. Finally verify the receiving machine's picker discovers copied
transcripts and resumes an original session ID
without copying databases. File transfer alone does not verify Codex portability.
