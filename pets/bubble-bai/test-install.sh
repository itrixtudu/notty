#!/bin/sh
set -eu
package_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
test_root=$(mktemp -d)
trap 'rm -rf "$test_root"' EXIT HUP INT TERM
CODEX_HOME="$test_root/with spaces" sh "$package_dir/install.sh"
CODEX_HOME="$test_root/with spaces" sh "$package_dir/install.sh"
cmp "$package_dir/pet.json" "$test_root/with spaces/pets/bubble-bai/pet.json"
cmp "$package_dir/spritesheet-upgraded.png" "$test_root/with spaces/pets/bubble-bai/spritesheet-upgraded.png"
if CODEX_HOME="$test_root/with spaces" sh "$package_dir/install.sh" --original; then
    printf 'FAIL: differing installation was overwritten\n' >&2
    exit 1
fi
cmp "$package_dir/pet.json" "$test_root/with spaces/pets/bubble-bai/pet.json"
CODEX_HOME="$test_root/fallback" sh "$package_dir/install.sh" --original
CODEX_HOME="$test_root/fallback" sh "$package_dir/install.sh" --original
cmp "$package_dir/pet-original.json" "$test_root/fallback/pets/bubble-bai/pet.json"
cmp "$package_dir/spritesheet.png" "$test_root/fallback/pets/bubble-bai/spritesheet.png"
if CODEX_HOME="$test_root/bad" sh "$package_dir/install.sh" --unknown; then
    printf 'FAIL: unknown option accepted\n' >&2
    exit 1
fi
[ ! -e "$test_root/bad" ]
printf 'PASS: upgraded/original installs, idempotency, spaces, mismatch protection, invalid option\n'
