#!/usr/bin/env bash
# Execute inside the chosen BUILD image, with only the project mounted.
set -euo pipefail
expected_revision=049014df16c49d0e313f2bcb3fb62edd62fab8f2
[[ $(git rev-parse HEAD) == "$expected_revision" ]] || { echo 'Wrong Ghostty source revision' >&2; exit 2; }
git diff --quiet HEAD -- || { echo 'Tracked Ghostty sources differ from the pinned revision' >&2; exit 2; }
[[ $(zig version) == 0.16.0 ]] || { echo 'This Ghostty fixture requires Zig 0.16.0' >&2; exit 2; }
export HOME=/tmp/ghostty-build-home
mkdir -p "$HOME"
zig build -Doptimize=ReleaseFast
[[ -x zig-out/bin/ghostty ]]
[[ -d zig-out/share/ghostty ]]
# Include the whole installation tree: binary, resources, libraries and terminfo.
find zig-out -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum > ghostty-artifacts.sha256
printf 'Source: %s\n' "$expected_revision"
