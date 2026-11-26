#!/bin/sh
set -eu

package_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
variant=${1:-upgraded}
case "$variant" in
    upgraded|--upgraded)
        manifest=pet.json
        sheet=spritesheet-upgraded.png
        ;;
    original|--original)
        manifest=pet-original.json
        sheet=spritesheet.png
        ;;
    *)
        printf 'Usage: sh install.sh [--upgraded|--original]\n' >&2
        exit 2
        ;;
esac
[ "$#" -le 1 ] || { printf 'Too many arguments.\n' >&2; exit 2; }
codex_root=${CODEX_HOME:-"$HOME/.codex"}
pet_root="$codex_root/pets"
destination="$pet_root/bubble-bai"

if [ ! -f "$package_dir/$manifest" ] || [ ! -f "$package_dir/$sheet" ]; then
    printf 'Missing %s or %s in the package.\n' "$manifest" "$sheet" >&2
    exit 1
fi

if [ -d "$destination" ]; then
    if cmp -s "$package_dir/$manifest" "$destination/pet.json" && \
       cmp -s "$package_dir/$sheet" "$destination/$sheet"; then
        printf 'Bubble Bai is already installed at %s\n' "$destination"
        exit 0
    fi
    printf 'Existing pet directory differs: %s\nMove it aside before installing this package.\n' "$destination" >&2
    exit 1
fi

mkdir -p "$pet_root"
staging=$(mktemp -d "$pet_root/.bubble-bai-install.XXXXXXXX")
trap 'if [ -n "${staging:-}" ] && [ -d "$staging" ]; then rm -f "$staging/pet.json" "$staging/$sheet"; rmdir "$staging" 2>/dev/null || :; fi' EXIT HUP INT TERM
cp "$package_dir/$sheet" "$staging/$sheet"
cp "$package_dir/$manifest" "$staging/pet.json"
mv "$staging" "$destination"
staging=

printf 'Installed Bubble Bai at %s\n' "$destination"
printf 'In Codex, open /pets and choose Bubble Bai. Restart Codex if it was already open.\n'
