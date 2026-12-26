#!/usr/bin/env bash
# Reads CHANGELOG.md.
#
#   scripts/changelog.sh version          newest released or to-be-released version
#   scripts/changelog.sh notes <version>  text of that version's section
set -euo pipefail
cd "$(dirname "$0")/.."
case ${1:-} in
version)
  grep -oE '^## \[[0-9]+\.[0-9]+\.[0-9]+\]' CHANGELOG.md | head -1 | tr -d '#[] '
  ;;
notes)
  awk -v v="${2:?version}" '
    /^## \[/ { on = index($0, "[" v "]") == 4; next }
    on' CHANGELOG.md
  ;;
*)
  echo "usage: $0 version | notes <version>" >&2
  exit 2
  ;;
esac
