#!/usr/bin/env bash
# outage-scanner release builder — offline.
#
# Builds static linux/amd64 + linux/arm64 binaries and packs each one
# with the data/ directory into a release tarball:
#   dist/outage-scanner-<version>-linux-amd64.tar.gz (+ .sha256)
#   dist/outage-scanner-<version>-linux-arm64.tar.gz (+ .sha256)
#
# Version: $VERSION, else `git describe`, else "v6-dev".
#
# Works fully offline once a Go toolchain is present: stdlib only, no
# module downloads (GOPROXY=off, GOTOOLCHAIN=local), no network calls.
#
# Usage:
#   VERSION=v6.0.0 bash release.sh
#   bash release.sh            # version from git describe or v6-dev
set -Eeuo pipefail

cd "$(dirname "$0")"

[ -f main.go ] || { echo "ERROR: run release.sh from the project directory (main.go not found)." >&2; exit 1; }
[ -d data ] || { echo "ERROR: data/ directory not found." >&2; exit 1; }
command -v go >/dev/null 2>&1 || { echo "ERROR: go not found in PATH." >&2; exit 1; }

if [ -n "${VERSION:-}" ]; then
  VERSION="$VERSION"
elif VERSION="$(git describe --tags --always --dirty 2>/dev/null)" && [ -n "$VERSION" ]; then
  : # git describe succeeded; $VERSION already set
else
  VERSION="v6-dev"
fi

echo "Building outage-scanner $VERSION ..."

export CGO_ENABLED=0
export GOTOOLCHAIN=local
export GOPROXY=off
export GOFLAGS=-mod=mod

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

OUT_DIR="$PWD/dist"
mkdir -p "$OUT_DIR"

for arch in amd64 arm64; do
  stage="$WORK/stage-$arch"
  mkdir -p "$stage"
  echo "  linux/$arch ..."
  (
    GOOS=linux GOARCH="$arch" go build -trimpath -ldflags "-s -w" -o "$stage/outage-scanner" .
  )
  cp -a data "$stage/data"
  tarball="$OUT_DIR/outage-scanner-${VERSION}-linux-${arch}.tar.gz"
  tar --owner=0 --group=0 --numeric-owner -czf "$tarball" -C "$stage" outage-scanner data
  ( cd "$OUT_DIR" && sha256sum "$(basename "$tarball")" > "$(basename "$tarball").sha256" )
  echo "  created $tarball"
done

echo
echo "Release $VERSION ready:"
ls -l "$OUT_DIR"/outage-scanner-"${VERSION}"-linux-*.tar.gz*
echo
cat <<EOF
Next steps — copy a tarball to the server and install it offline:

  scp dist/outage-scanner-${VERSION}-linux-amd64.tar.gz user@server:/tmp/
  ssh user@server
  sudo bash install.sh --local /tmp/outage-scanner-${VERSION}-linux-amd64.tar.gz

(Use the arm64 tarball on ARM servers. Or install from a local copy of
this project directory instead:  sudo bash install.sh --local /path/to/outage-scanner)
No GitHub, go.dev or apt access is needed on the server for --local.
EOF
