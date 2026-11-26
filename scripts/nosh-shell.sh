#!/usr/bin/env bash
# Plain Docker shell, independent of the managed Nosh/Codex launcher.
set -euo pipefail

if [[ ${1:-} == --help || ${1:-} == -h ]]; then
  cat <<'EOF'
Usage: ./scripts/nosh-shell.sh [command [args...]]

Open Bash in the local nosh-dev image with the current directory mounted
at /workspace. Set NOSH_SHELL_IMAGE to select another existing local image.
Runs as your UID/GID. Your host ${CODEX_HOME:-$HOME/.codex} is mounted fully
read/write at $HOME/.codex inside the container. Workspace and Codex edits
persist; the remaining temporary home is removed on exit.
EOF
  exit 0
fi

command -v docker >/dev/null 2>&1 || {
  printf 'nosh-shell: Docker is required; please provide it before launching.\n' >&2
  exit 1
}
shell_image=${NOSH_SHELL_IMAGE:-nosh-dev}
docker info >/dev/null || exit 1
docker image inspect -- "$shell_image" >/dev/null 2>&1 || {
  printf 'nosh-shell: please provide local image %s; no image is downloaded automatically.\n' "$shell_image" >&2
  exit 1
}

shell_codex_home=${CODEX_HOME:-$HOME/.codex}
mkdir -p -- "$shell_codex_home"
shell_codex_home=$(cd -- "$shell_codex_home" && pwd -P)

shell_args=(run --rm --init --pull=never -i)
if [[ -t 0 && -t 1 ]]; then
  shell_args+=(-t)
fi
shell_args+=(
  --user "$(id -u):$(id -g)"
  --mount "type=bind,source=$PWD,target=/workspace"
  --tmpfs "/tmp/nosh-shell-home:uid=$(id -u),gid=$(id -g),mode=0700"
  --mount "type=bind,source=$shell_codex_home,target=/tmp/nosh-shell-home/.codex"
  --workdir /workspace
  --env HOME=/tmp/nosh-shell-home
  --env CODEX_HOME=/tmp/nosh-shell-home/.codex
  --env "TERM=${TERM:-xterm-256color}"
  --entrypoint /bin/bash
)
if [[ $# -eq 0 ]]; then
  set -- /bin/bash
fi
exec docker "${shell_args[@]}" "$shell_image" -c \
  'mkdir -p "$HOME" && exec "$@"' nosh-shell "$@"
