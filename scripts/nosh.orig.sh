#!/usr/bin/env bash
# Compatibility entrypoint; the maintained launcher owns all behavior.
set -euo pipefail
launcher_source="${BASH_SOURCE[0]}"
while [[ -L "$launcher_source" ]]; do
  launcher_directory="$(cd -P -- "$(dirname -- "$launcher_source")" && pwd)"
  launcher_source="$(readlink -- "$launcher_source")"
  [[ "$launcher_source" == /* ]] || launcher_source="$launcher_directory/$launcher_source"
done
exec bash "$(cd -P -- "$(dirname -- "$launcher_source")" && pwd)/nosh.sh" "$@"
