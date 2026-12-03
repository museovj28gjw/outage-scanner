#!/usr/bin/env bash
# outage-scanner installer — builds from source, installs, then opens the menu.
#
# Usage (any of these works):
#   curl -Ls https://raw.githubusercontent.com/museovj28gjw/outage-scanner/main/install.sh -o install.sh
#   sudo bash install.sh
#
#   curl -Ls https://raw.githubusercontent.com/museovj28gjw/outage-scanner/main/install.sh | sudo bash
#
# Options:  --no-menu   install only, do not open the menu afterwards
#           (with a pipe:  ... | sudo bash -s -- --no-menu)
#
# Installs: /usr/local/bin/outage-scanner
#           /usr/local/share/outage-scanner/data/
# Needs Go >= 1.23 to build; if it is missing or too old, the official
# Go tarball is downloaded to /usr/local/go.
set -Eeuo pipefail

REPO="museovj28gjw/outage-scanner"
BRANCH="main"
BIN_DIR="/usr/local/bin"
SHARE_DIR="/usr/local/share/outage-scanner"
GO_MIN_MINOR=23                      # need Go 1.23 or newer
GO_FALLBACK_VERSION="${GO_VERSION:-1.23.4}"

ORIG_DIR="$PWD"                      # the menu must start HERE, not in the temp dir
NO_MENU=0
for arg in "$@"; do
  case "$arg" in
    --no-menu) NO_MENU=1 ;;
    -h|--help) sed -n '2,15p' "$0" 2>/dev/null | sed 's/^# \{0,1\}//'; exit 0 ;;
  esac
done

# Colors only on a real terminal (and not when NO_COLOR is set).
if [ -t 1 ] && [ -z "${NO_COLOR:-}" ] && [ "${TERM:-dumb}" != "dumb" ]; then
  RED=$'\033[1;31m'; BOLD=$'\033[1m'; DIM=$'\033[2m'; GREEN=$'\033[1;32m'; OFF=$'\033[0m'
else
  RED=""; BOLD=""; DIM=""; GREEN=""; OFF=""
fi

# The GABRIEL logo, in red.
logo() {
  printf '%s' "$RED"
  cat <<'LOGO'
 ██████╗  █████╗ ██████╗ ██████╗ ██╗███████╗██╗
██╔════╝ ██╔══██╗██╔══██╗██╔══██╗██║██╔════╝██║
██║  ███╗███████║██████╔╝██████╔╝██║█████╗  ██║
██║   ██║██╔══██║██╔══██╗██╔══██╗██║██╔══╝  ██║
╚██████╔╝██║  ██║██████╔╝██║  ██║██║███████╗███████╗
 ╚═════╝ ╚═╝  ╚═╝╚═════╝ ╚═╝  ╚═╝╚═╝╚══════╝╚══════╝
LOGO
  printf '%s\n' "$OFF"
  printf '  %soutage-scanner v5%s  %s·  installer%s\n\n' "$BOLD" "$OFF" "$DIM" "$OFF"
}

say()  { printf '%s\n' "$*"; }
die()  { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

TMP_DIR="$(mktemp -d)"
cleanup() { rm -rf "$TMP_DIR"; }
trap cleanup EXIT
trap 'die "failed at line $LINENO (command: $BASH_COMMAND)"' ERR

logo

# --- root ---------------------------------------------------------------
if [ "$(id -u)" -ne 0 ]; then
  # Re-run with sudo only when this is a real file (not a pipe / <(...)).
  if command -v sudo >/dev/null 2>&1 && [ -f "$0" ]; then
    exec sudo bash "$0" "$@"
  fi
  die "run as root:  curl -Ls https://raw.githubusercontent.com/$REPO/$BRANCH/install.sh | sudo bash"
fi

# Under sudo / minimal environments HOME can be missing; go needs it.
export HOME="${HOME:-/root}"
export PATH="$PATH:/usr/local/go/bin:/usr/local/bin"

# --- helpers ------------------------------------------------------------
APT_UPDATED=0
apt_install() {
  command -v apt-get >/dev/null 2>&1 || die "missing: $*  (and apt-get is not available — install it manually)"
  export DEBIAN_FRONTEND=noninteractive
  if [ "$APT_UPDATED" -eq 0 ]; then apt-get update -qq; APT_UPDATED=1; fi
  apt-get install -y -qq "$@"
}

# go_ok: is the `go` in PATH at least 1.$GO_MIN_MINOR ?
go_ok() {
  command -v go >/dev/null 2>&1 || return 1
  local v major minor
  v="$(go version 2>/dev/null | awk '{print $3}')"; v="${v#go}"
  [[ "$v" =~ ^([0-9]+)\.([0-9]+) ]] || return 1
  major="${BASH_REMATCH[1]}"; minor="${BASH_REMATCH[2]}"
  [ "$major" -gt 1 ] || { [ "$major" -eq 1 ] && [ "$minor" -ge "$GO_MIN_MINOR" ]; }
}

install_go_tarball() {
  local arch
  case "$(uname -m)" in
    x86_64|amd64)  arch=amd64 ;;
    aarch64|arm64) arch=arm64 ;;
    armv7l|armv6l) arch=armv6l ;;
    i386|i686)     arch=386 ;;
    *) return 1 ;;
  esac
  local url="https://go.dev/dl/go${GO_FALLBACK_VERSION}.linux-${arch}.tar.gz"
  say "      downloading $url"
  curl -fsSL --retry 3 "$url" -o "$TMP_DIR/go.tar.gz" || return 1
  tar -tzf "$TMP_DIR/go.tar.gz" >/dev/null 2>&1 || return 1
  rm -rf /usr/local/go
  tar -C /usr/local -xzf "$TMP_DIR/go.tar.gz"
  export PATH="/usr/local/go/bin:$PATH"
}

# --- 0. curl + tar ------------------------------------------------------
NEED=()
command -v curl >/dev/null 2>&1 || NEED+=(curl ca-certificates)
command -v tar  >/dev/null 2>&1 || NEED+=(tar)
if [ "${#NEED[@]}" -gt 0 ]; then
  say "[0/4] Installing: ${NEED[*]}"
  apt_install "${NEED[@]}"
fi

# --- 1. Go toolchain ----------------------------------------------------
if go_ok; then
  say "[1/4] Go found: $(go version)"
else
  say "[1/4] Go >= 1.$GO_MIN_MINOR not found — installing Go ${GO_FALLBACK_VERSION}..."
  if ! install_go_tarball || ! go_ok; then
    say "      tarball install failed, trying apt (golang-go)..."
    apt_install golang-go || true
    go_ok || die "could not get Go >= 1.$GO_MIN_MINOR. Install it from https://go.dev/dl/ and run this script again."
  fi
  say "      Go ready: $(go version)"
fi

# --- 2. Download the source (no git needed) ------------------------------
say "[2/4] Downloading $REPO@$BRANCH..."
curl -fsSL --retry 3 "https://github.com/$REPO/archive/refs/heads/$BRANCH.tar.gz" -o "$TMP_DIR/src.tar.gz" \
  || die "download failed. If the repo is private, make it public first (GitHub: Settings -> Danger Zone -> Change visibility), and check the internet connection."
tar -tzf "$TMP_DIR/src.tar.gz" >/dev/null 2>&1 \
  || die "the download is not a tarball (is the repo private or the branch name wrong?)."
SRC_DIR="$TMP_DIR/src"
mkdir -p "$SRC_DIR"
tar -xzf "$TMP_DIR/src.tar.gz" -C "$SRC_DIR" --strip-components=1
[ -f "$SRC_DIR/main.go" ] || die "main.go not found in the downloaded source."

# --- 3. Build -----------------------------------------------------------
say "[3/4] Building..."
(
  cd "$SRC_DIR"
  export GOCACHE="$TMP_DIR/gocache" GOPATH="$TMP_DIR/gopath" GOTOOLCHAIN=local CGO_ENABLED=0
  go build -trimpath -ldflags "-s -w" -o outage-scanner .
)

# --- 4. Install ---------------------------------------------------------
say "[4/4] Installing to $BIN_DIR/outage-scanner ..."
mkdir -p "$BIN_DIR" "$SHARE_DIR/data"
install -m 0755 "$SRC_DIR/outage-scanner" "$BIN_DIR/outage-scanner"
# cp -a data/. keeps the layout flat on a re-install (plain `cp -r data`
# would create data/data when the folder already exists).
cp -a "$SRC_DIR/data/." "$SHARE_DIR/data/"
# data files of features that no longer exist
rm -f "$SHARE_DIR/data/sites.txt" "$SHARE_DIR/data/subdomains.txt"

say
say "${GREEN}Done!${OFF} Installed: $BIN_DIR/outage-scanner"
say "Run it any time with:  outage-scanner"

# --- the menu -----------------------------------------------------------
# Leave the temp dir first: results are written to the current folder, and
# `exec` does not run the EXIT trap, so clean up by hand.
cd "$ORIG_DIR" 2>/dev/null || cd "$HOME"
trap - EXIT ERR
cleanup

if [ "$NO_MENU" -eq 1 ]; then
  exit 0
fi

say
say "Starting the menu..."
if [ -t 0 ]; then
  exec "$BIN_DIR/outage-scanner" -menu
elif (exec </dev/tty) 2>/dev/null; then
  # `curl ... | sudo bash`: stdin is the script itself, so give the menu the keyboard.
  exec "$BIN_DIR/outage-scanner" -menu </dev/tty
else
  say "No terminal available here — open a terminal and type:  outage-scanner"
fi
