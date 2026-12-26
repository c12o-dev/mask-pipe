#!/usr/bin/env bash
# Prints the Homebrew formula for a release, given its checksums.txt.
#
#   packaging/homebrew/formula.sh <version> <checksums.txt>
set -euo pipefail
version=${1:?version}
sums=${2:?checksums.txt}
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "bad version: $version" >&2; exit 1; }
sha() {
  local s
  s=$(awk -v f="mask-pipe_$1.tar.gz" '$2 == f { print $1 }' "$sums")
  [[ $s =~ ^[0-9a-f]{64}$ ]] || { echo "no checksum for $1" >&2; exit 1; }
  echo "$s"
}
arch() {
  local sum
  sum=$(sha "$2") || exit 1
  cat <<EOF
    on_$1 do
      url "https://github.com/c12o-dev/mask-pipe/releases/download/v$version/mask-pipe_$2.tar.gz"
      sha256 "$sum"
    end
EOF
}
mac_intel=$(arch intel darwin_amd64) || exit 1
mac_arm=$(arch arm darwin_arm64) || exit 1
linux_intel=$(arch intel linux_amd64) || exit 1
linux_arm=$(arch arm linux_arm64) || exit 1
cat <<EOF
class MaskPipe < Formula
  desc "Redact secrets from terminal output"
  homepage "https://github.com/c12o-dev/mask-pipe"
  version "$version"
  license "MIT"

  on_macos do
$mac_intel
$mac_arm
  end

  on_linux do
$linux_intel
$linux_arm
  end

  def install
    bin.install "mask-pipe"
  end

  test do
    output = pipe_output(bin/"mask-pipe", "id AKIAIOSFODNN7EXAMPLE")
    assert_equal "id [REDACTED:aws_access_key]", output
  end
end
EOF
