#!/usr/bin/env bash
set -euo pipefail
umask 077
repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
jar='' checksum='' base='' image=nosh-burp:2026.11.1
while (($#)); do
  case $1 in
    --jar|--sha256|--runtime-image|--tag)
      (($# >= 2)) || { echo "Missing value: $1" >&2; exit 2; }
      case $1 in --jar) jar=$2;; --sha256) checksum=$2;; --runtime-image) base=$2;; --tag) image=$2;; esac; shift 2;;
    -h|--help) echo 'Usage: build-nosh-burp.sh --jar FILE --sha256 HEX --runtime-image IMAGE@sha256:HEX [--tag TAG]'; exit 0;;
    *) echo "Unknown option: $1" >&2; exit 2;;
  esac
done
[[ -f $jar && ! -L $jar && $checksum =~ ^[a-f0-9]{64}$ && ( $base =~ @sha256:[a-f0-9]{64}$ || $base =~ ^sha256:[a-f0-9]{64}$ ) ]] || {
  echo 'Provide the official Community 2026.11.1 JAR, its SHA256, and a digest-pinned local Java 21 desktop runtime image.' >&2; exit 2;
}
command -v docker >/dev/null || { echo 'Provide Docker before building Burp.' >&2; exit 2; }
docker image inspect "$base" >/dev/null || { echo "Provide local runtime image: $base" >&2; exit 2; }
[[ $(sha256sum -- "$jar" | cut -d' ' -f1) == "$checksum" ]] || { echo 'Burp JAR checksum mismatch.' >&2; exit 2; }
staging=$(mktemp -d)
runtime_tag=''
cleanup() {
  if [[ -n $runtime_tag ]]; then docker image rm "$runtime_tag" >/dev/null; fi
  rm -rf -- "$staging"
}
trap cleanup EXIT
# BuildKit interprets raw IDs in FROM as registry names. Give the verified local
# image a unique temporary tag, then remove only that tag after building.
if [[ $base =~ ^sha256: ]]; then
  runtime_tag=nosh-burp-build-base:$(basename "$staging")
  docker tag "$base" "$runtime_tag"
  [[ $(docker image inspect --format '{{.Id}}' "$runtime_tag") == "$base" ]] || exit 2
  base=$runtime_tag
fi
cp -- "$jar" "$staging/burp.jar"
cp -- "$repo/docker/Dockerfile.nosh-burp" "$staging/Dockerfile"
cp -- "$repo/scripts/nosh-burp-supervisor.py" "$repo/scripts/nosh-burp-web.py" "$staging/"
docker build --pull=false --network=none --build-arg "BURP_RUNTIME_IMAGE=$base" \
  --label "io.notty.burp.jar-sha256=$checksum" --tag "$image" "$staging"
echo "Built local Burp image: $image"
docker image inspect --format '{{.Id}}' "$image"

identity=$(docker image inspect --format '{{.Id}}' "$image")
python3 - "$identity" "$checksum" "$image" <<'PY_RECEIPT'
import json,sys
print('Receipt for the trusted Guard installer:')
print(json.dumps({'imageId':sys.argv[1], 'jarSha256':sys.argv[2]}))
PY_RECEIPT
