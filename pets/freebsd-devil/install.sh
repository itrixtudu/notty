#!/bin/sh
set -eu

package_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
[ "$#" -eq 0 ] || { printf 'Usage: sh install.sh\n' >&2; exit 2; }
manifest=pet.json
sheet=spritesheet.png
codex_root=${CODEX_HOME:-"$HOME/.codex"}
pet_root="$codex_root/pets"
destination="$pet_root/freebsd-devil"

if [ ! -f "$package_dir/$manifest" ] || [ ! -f "$package_dir/$sheet" ]; then
    printf 'Missing %s or %s in the package.\n' "$manifest" "$sheet" >&2
    exit 1
fi

if [ -d "$destination" ]; then
    if cmp -s "$package_dir/$manifest" "$destination/pet.json" && \
       cmp -s "$package_dir/$sheet" "$destination/$sheet"; then
        printf 'FreeBSD Devil is already installed at %s\n' "$destination"
        exit 0
    fi
    printf 'Existing pet directory differs: %s\nMove it aside before installing this package.\n' "$destination" >&2
    exit 1
fi

mkdir -p "$pet_root"
staging=$(mktemp -d "$pet_root/.freebsd-devil-install.XXXXXXXX")
trap 'if [ -n "${staging:-}" ] && [ -d "$staging" ]; then rm -f "$staging/pet.json" "$staging/$sheet"; rmdir "$staging" 2>/dev/null || :; fi' EXIT HUP INT TERM
cp "$package_dir/$sheet" "$staging/$sheet"
cp "$package_dir/$manifest" "$staging/pet.json"
mv "$staging" "$destination"
staging=

printf 'Installed FreeBSD Devil at %s\n' "$destination"
printf 'In Codex, open /pets and choose FreeBSD Devil. Restart Codex if it was already open.\n'
