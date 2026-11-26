#!/usr/bin/env bash
# Build fixture prerequisites from the Nosh checkout. No agent features selected.
set -euo pipefail
fixture_dir=$(cd -P -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
repo=$(cd -P -- "$fixture_dir/../.." && pwd)
node_image=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["nodeImage"])' "$fixture_dir/source.json")
user_uid=${USER_UID:-$(id -u)}
user_gid=${USER_GID:-$(id -g)}
recipe_dir=$(mktemp -d)
trap 'rm -rf -- "$recipe_dir"' EXIT
python3 -B "$repo/scripts/nosh_compose.py" --root "$repo" --target feature-base \
  --capabilities zig --output "$recipe_dir/Dockerfile"
for target in base feature-base; do
  docker build --build-arg "NODE_IMAGE=$node_image" --build-arg "USER_UID=$user_uid" --build-arg "USER_GID=$user_gid" --target "$target" \
    -f "$repo/docker/Dockerfile.nosh" -t "nosh-ghostty-$target" "$repo"
done
docker build --build-arg "NODE_IMAGE=$node_image" --build-arg "USER_UID=$user_uid" --build-arg "USER_GID=$user_gid" --target nosh-composed \
  -f "$recipe_dir/Dockerfile" -t nosh-ghostty-zig "$repo"
docker build --build-arg NOSH_IMAGE=nosh-ghostty-zig \
  -f "$fixture_dir/Dockerfile.dev" -t ghostty-dev "$repo"
docker build --build-arg NOSH_FEATURE_BASE=nosh-ghostty-feature-base \
  -f "$fixture_dir/Dockerfile.qa" -t ghostty-qa-display "$repo"
printf '%s\n' 'Built ghostty-dev, nosh-ghostty-base, nosh-ghostty-feature-base and ghostty-qa-display.'
