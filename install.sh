#!/usr/bin/env bash
# outage-scanner one-line installer
# Usage: bash <(curl -Ls https://raw.githubusercontent.com/museovj28gjw/outage-scanner/main/install.sh)
# Installs: /usr/local/bin/outage-scanner + data files in /usr/local/share/outage-scanner/data
set -e

REPO="museovj28gjw/outage-scanner"
BRANCH="main"
BIN_DIR="/usr/local/bin"
SHARE_DIR="/usr/local/share/outage-scanner"
TMP_DIR="$(mktemp -d)"

cleanup() { rm -rf "$TMP_DIR"; }
trap cleanup EXIT

if [ "$(id -u)" -ne 0 ]; then
  echo "Please run as root (sudo bash ...)." >&2
  exit 1
fi

# 1. Go toolchain (need >= 1.23)
if command -v go >/dev/null 2>&1; then
  echo "[1/4] Go found: $(go version)"
else
  echo "[1/4] Go not found, installing via apt..."
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  apt-get install -y -qq golang-go curl ca-certificates tar
  echo "      Go installed: $(go version)"
fi

# 2. Download source tarball (no git needed)
echo "[2/4] Downloading $REPO@$BRANCH..."
if ! curl -Ls "https://github.com/$REPO/archive/refs/heads/$BRANCH.tar.gz" -o "$TMP_DIR/src.tar.gz"; then
  echo "ERROR: download failed. If the repo is private, make it public first (GitHub repo Settings -> Danger Zone -> Change visibility)." >&2
  exit 1
fi
if ! file "$TMP_DIR/src.tar.gz" | grep -qi gzip; then
  echo "ERROR: download did not return a tarball (got: $(head -c 100 "$TMP_DIR/src.tar.gz")). If the repo is private, make it public first." >&2
  exit 1
fi
tar -xzf "$TMP_DIR/src.tar.gz" -C "$TMP_DIR"
SRC_DIR="$TMP_DIR/outage-scanner-$BRANCH"

# 3. Build
echo "[3/4] Building..."
cd "$SRC_DIR"
go vet ./... 2>/dev/null || true
CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o outage-scanner .

# 4. Install binary + data
echo "[4/4] Installing to $BIN_DIR/outage-scanner ..."
install -m 0755 outage-scanner "$BIN_DIR/outage-scanner"
mkdir -p "$SHARE_DIR"
cp -r data "$SHARE_DIR/data"

echo
echo "Done! outage-scanner $(outage-scanner -h 2>&1 | head -1 || true)"
echo
echo "Quick test (from any directory):"
echo "  outage-scanner -resolvers $SHARE_DIR/data/resolvers.txt -dns example.com -data $SHARE_DIR/data -out /tmp/test -yes"
echo
echo "Or cd into the data dir once and run without -data:"
echo "  cd $SHARE_DIR && outage-scanner -resolvers data/resolvers.txt -dns example.com -out /tmp/test -yes"
