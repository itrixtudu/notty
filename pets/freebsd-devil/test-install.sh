#!/bin/sh
set -eu
package_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
test_root=$(mktemp -d)
trap 'rm -rf "$test_root"' EXIT HUP INT TERM
export CODEX_HOME="$test_root/with spaces"
mkdir -p "$CODEX_HOME/pets/bubble-bai"
printf 'existing pet\n' > "$CODEX_HOME/pets/bubble-bai/pet.json"
sh "$package_dir/install.sh"
sh "$package_dir/install.sh"
cmp "$package_dir/pet.json" "$CODEX_HOME/pets/freebsd-devil/pet.json"
cmp "$package_dir/spritesheet.png" "$CODEX_HOME/pets/freebsd-devil/spritesheet.png"
printf 'existing pet\n' | cmp - "$CODEX_HOME/pets/bubble-bai/pet.json"
printf 'local edit\n' > "$CODEX_HOME/pets/freebsd-devil/pet.json"
if sh "$package_dir/install.sh"; then
    printf 'FAIL: differing installation was overwritten\n' >&2
    exit 1
fi
printf 'local edit\n' | cmp - "$CODEX_HOME/pets/freebsd-devil/pet.json"
if CODEX_HOME="$test_root/bad" sh "$package_dir/install.sh" --unknown; then
    printf 'FAIL: unknown option accepted\n' >&2
    exit 1
fi
[ ! -e "$test_root/bad" ]
printf 'PASS: install, idempotency, spaces, separate identity, mismatch protection, invalid option\n'
