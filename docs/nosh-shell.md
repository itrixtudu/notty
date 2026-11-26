# Plain Docker shell

Run from the directory you want to work in:

```sh
./scripts/nosh-shell.sh
```

This opens Bash using the existing local `nosh-dev` image, independently of
the managed Nosh launcher. It works while native Codex is running and does
not prompt for installation selection or acquire a Codex profile lock.

Your current directory is writable at `/workspace`, using your host UID/GID.
Your host `${CODEX_HOME:-$HOME/.codex}` is mounted fully read/write at
`/tmp/nosh-shell-home/.codex`, with container `CODEX_HOME` pointing there.
Workspace and Codex profile edits persist, including credentials and sessions.
The container and the rest of its temporary home are removed when the command
exits. The Docker socket is not mounted.
Networking uses Docker's default bridge. This is a plain development shell,
without the managed launcher's policy services.

You can also run a command directly or select another local image:

```sh
./scripts/nosh-shell.sh bash -lc 'node --version'
NOSH_SHELL_IMAGE=nosh ./scripts/nosh-shell.sh
```

Missing images produce an error; the script never pulls or builds them.
This launcher does not change approval settings in a separate native Codex session.
