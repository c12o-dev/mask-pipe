#!/usr/bin/env bash
# Builds the release archives and checksums.txt into dist/. The same commit and
# Go version give the same bytes, so anyone can check a release.
#
#   scripts/build-release.sh <version>
set -euo pipefail
cd "$(dirname "$0")/.."
version=${1:?usage: scripts/build-release.sh <version>}
commit=$(git rev-parse --short=7 HEAD)
stamp=$(git log -1 --format=%ct)
export CGO_ENABLED=0 TZ=UTC
rm -rf dist
mkdir dist
for target in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64; do
  GOOS=${target%/*} GOARCH=${target#*/}
  export GOOS GOARCH
  bin=mask-pipe
  [ "$GOOS" = windows ] && bin=mask-pipe.exe
  dir=dist/$GOOS-$GOARCH
  mkdir "$dir"
  go build -trimpath -buildvcs=false -ldflags "-s -w -X main.version=$version -X main.commit=$commit" -o "$dir/$bin" ./cmd/mask-pipe
  cp README.md LICENSE THIRD_PARTY_NOTICES.md "$dir/"
  touch -d "@$stamp" "$dir"/*
  name=mask-pipe_${GOOS}_$GOARCH
  if [ "$GOOS" = windows ]; then
    (cd "$dir" && zip -qX "../$name.zip" "$bin" LICENSE README.md THIRD_PARTY_NOTICES.md)
  else
    tar --sort=name --owner=0 --group=0 --numeric-owner --mtime="@$stamp" -C "$dir" -cf - "$bin" LICENSE README.md THIRD_PARTY_NOTICES.md |
      gzip -9n >"dist/$name.tar.gz"
  fi
  rm -r "$dir"
done
(cd dist && sha256sum ./*.tar.gz ./*.zip | sed 's# \./# #' >checksums.txt)
cat dist/checksums.txt
