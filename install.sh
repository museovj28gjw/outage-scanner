#!/usr/bin/env bash
# outage-scanner installer — builds from source, installs, then opens the menu.
#
# Usage (any of these works):
#   curl -Ls https://raw.githubusercontent.com/museovj28gjw/outage-scanner/main/install.sh -o install.sh
#   sudo bash install.sh
#
#   curl -Ls https://raw.githubusercontent.com/museovj28gjw/outage-scanner/main/install.sh | sudo bash
#
# Offline install (no GitHub / go.dev / apt — for use during an outage):
#   sudo bash install.sh --local outage-scanner-v6.0.0-linux-amd64.tar.gz
#   sudo bash install.sh --local /path/to/outage-scanner   (project directory)
#
# Branch: the download URL above selects the branch (main, v6, ...).
# When running a downloaded copy, BRANCH can override it:
#   sudo BRANCH=v6 bash install.sh
# (With `curl | sudo bash` the URL already fixes the branch, so the
#  env var is not needed there.)
#
# Offline tarballs: if a .sha256 file sits beside the tarball it is
# verified automatically; otherwise the computed hash is printed so
# you can compare it yourself.
#
# Options:  --no-menu   install only, do not open the menu afterwards
#           (with a pipe:  ... | sudo bash -s -- --no-menu)
#           --local <tarball|dir>
#                       install offline from a local release tarball
#                       (built by release.sh) or a local project
#                       directory; no downloads, no Go download (a
#                       prebuilt tarball needs no Go at all)
#
# Installs: /usr/local/bin/outage-scanner
#           /usr/local/share/outage-scanner/data/
# Needs Go >= 1.24 to build; if it is missing or too old, the official
# Go tarball is downloaded to /usr/local/go (online mode only).
set -Eeuo pipefail

REPO="museovj28gjw/outage-scanner"
BRANCH="${BRANCH:-main}"
BIN_DIR="${BIN_DIR:-/usr/local/bin}"
SHARE_DIR="${SHARE_DIR:-/usr/local/share/outage-scanner}"
GO_MIN_MINOR=24                      # need Go 1.24 or newer (go.mod: go 1.24)
GO_FALLBACK_VERSION="${GO_VERSION:-1.24.0}"

ORIG_DIR="$PWD"                      # the menu must start HERE, not in the temp dir
NO_MENU=0
LOCAL_SRC=""                         # --local <tarball|dir>: offline install source
PREBUILT=0                           # 1 when --local holds a prebuilt binary (no build)
GO_MISSING=0                         # 1 when Go is absent in --local mode (decided later)
# Index loop (not `for arg in "$@"`): --local takes a value, which a
# plain for-loop cannot consume. "$@" itself is left untouched, so the
# sudo re-exec below still passes the original arguments.
ARGS=("$@")
i=0
while [ "$i" -lt "${#ARGS[@]}" ]; do
  arg="${ARGS[$i]}"
  case "$arg" in
    --no-menu) NO_MENU=1 ;;
    --local)
      i=$((i + 1))
      if [ "$i" -ge "${#ARGS[@]}" ]; then
        printf 'ERROR: --local needs a tarball or directory: --local <tarball|dir>\n' >&2
        exit 1
      fi
      LOCAL_SRC="${ARGS[$i]}" ;;
    --local=*) LOCAL_SRC="${arg#--local=}" ;;
    -h|--help) sed -n '2,25p' "$0" 2>/dev/null | sed 's/^# \{0,1\}//'; exit 0 ;;
  esac
  i=$((i + 1))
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
  printf '  %soutage-scanner v7.2%s  %s·  installer%s\n\n' "$BOLD" "$OFF" "$DIM" "$OFF"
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

# verify_tarball_sha256 <tarball>: if <tarball>.sha256 sits beside the
# file, check the hash against it (and print it); otherwise print the
# computed hash so the user can compare it by hand. A tarball that
# arrives over Telegram or another untrusted channel is installed and
# run as root, so a silent unverified install is not acceptable.
verify_tarball_sha256() {
  local file="$1" sumfile="${1}.sha256" got want
  if ! command -v sha256sum >/dev/null 2>&1; then
    say "      WARNING: sha256sum not found — cannot check the tarball hash."
    return 0
  fi
  got="$(sha256sum "$file" | awk '{print $1}')"
  if [ -f "$sumfile" ]; then
    want="$(awk '{print $1}' "$sumfile")"
    say "      sha256: $got"
    [ "$want" = "$got" ] || die "sha256 mismatch for $file (expected $want, got $got)"
    say "      sha256 verified."
  else
    say "      sha256: $got (no .sha256 file beside the tarball — compare it yourself)"
  fi
}

# --- 0. curl + tar ------------------------------------------------------
# Offline (--local) mode needs no downloads at all: curl is never
# needed, and tar only when the local source is a tarball file. In
# --local mode a missing tool is a hard error instead of an apt
# install — apt needs the network, which is exactly what is down.
NEED=()
if [ -z "$LOCAL_SRC" ]; then
  command -v curl >/dev/null 2>&1 || NEED+=(curl ca-certificates)
fi
if [ -z "$LOCAL_SRC" ] || [ -f "$LOCAL_SRC" ]; then
  command -v tar  >/dev/null 2>&1 || NEED+=(tar)
fi
if [ "${#NEED[@]}" -gt 0 ]; then
  if [ -n "$LOCAL_SRC" ]; then
    die "missing: ${NEED[*]}  (--local is offline and cannot install it — install it manually)"
  fi
  say "[0/4] Installing: ${NEED[*]}"
  apt_install "${NEED[@]}"
fi

# --- 1. Go toolchain ----------------------------------------------------
if go_ok; then
  say "[1/4] Go found: $(go version)"
elif [ -n "$LOCAL_SRC" ]; then
  # Offline: never download Go, never apt. A prebuilt --local tarball
  # needs no Go at all (step 3 skips the build); building from a local
  # source directory does, and step 3 dies clearly if Go is missing.
  say "[1/4] Go >= 1.$GO_MIN_MINOR not found — offline mode: continuing without Go (only a prebuilt --local tarball can install without it)."
  GO_MISSING=1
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
# --local replaces the download entirely: the source is a local
# release tarball (prebuilt binary + data/, from release.sh), a
# GitHub-style source tarball, or a local project directory. No
# GitHub, no network, in any of those cases.
LOCAL_DIR=""
SRC_DIR=""
if [ -n "$LOCAL_SRC" ]; then
  say "[2/4] Using local source: $LOCAL_SRC (offline — no download)..."
  if [ -d "$LOCAL_SRC" ]; then
    # Absolute path: later steps cd away, so do not keep a relative one.
    LOCAL_DIR="$(cd "$LOCAL_SRC" && pwd)"
    if [ -x "$LOCAL_DIR/outage-scanner" ] && [ -d "$LOCAL_DIR/data" ]; then
      PREBUILT=1
    elif [ -f "$LOCAL_DIR/main.go" ]; then
      SRC_DIR="$TMP_DIR/src"
      mkdir -p "$SRC_DIR"
      cp -a "$LOCAL_DIR/." "$SRC_DIR/"
    else
      die "--local directory must contain outage-scanner + data/ (prebuilt) or main.go + data/ (source): $LOCAL_SRC"
    fi
  elif [ -f "$LOCAL_SRC" ]; then
    tar -tzf "$LOCAL_SRC" >/dev/null 2>&1 \
      || die "--local file is not a tarball: $LOCAL_SRC"
    verify_tarball_sha256 "$LOCAL_SRC"
    EXTRACT="$TMP_DIR/local"
    mkdir -p "$EXTRACT"
    # --no-same-owner: the tarball may record uids/gids the installing
    # machine cannot chown to (e.g. a container root without CAP_CHOWN);
    # the files just need to be readable, not owned by their author.
    tar --no-same-owner -xzf "$LOCAL_SRC" -C "$EXTRACT"
    # Release tarballs have outage-scanner + data/ at the top level;
    # GitHub-style tarballs wrap everything in one top-level directory.
    # (No --strip-components=1 here: it would mangle a top-level file.)
    if [ -f "$EXTRACT/outage-scanner" ] || [ -f "$EXTRACT/main.go" ]; then
      LOCAL_DIR="$EXTRACT"
    else
      for sub in "$EXTRACT"/*/; do
        [ -d "$sub" ] || continue
        if [ -f "${sub}outage-scanner" ] || [ -f "${sub}main.go" ]; then
          LOCAL_DIR="${sub%/}"
          break
        fi
      done
      [ -n "$LOCAL_DIR" ] || die "--local tarball contains neither a prebuilt binary nor source (main.go): $LOCAL_SRC"
    fi
    if [ -x "$LOCAL_DIR/outage-scanner" ] && [ -d "$LOCAL_DIR/data" ]; then
      PREBUILT=1
    elif [ -f "$LOCAL_DIR/main.go" ]; then
      SRC_DIR="$LOCAL_DIR"
    else
      die "--local tarball must contain outage-scanner + data/ (prebuilt) or main.go + data/ (source): $LOCAL_SRC"
    fi
  else
    die "--local path not found: $LOCAL_SRC"
  fi
  [ -d "$LOCAL_DIR/data" ] || die "--local source has no data/ directory: $LOCAL_SRC"
else
say "[2/4] Downloading $REPO@$BRANCH..."
curl -fsSL --retry 3 "https://github.com/$REPO/archive/refs/heads/$BRANCH.tar.gz" -o "$TMP_DIR/src.tar.gz" \
  || die "download failed. If the repo is private, make it public first (GitHub: Settings -> Danger Zone -> Change visibility), and check the internet connection."
tar -tzf "$TMP_DIR/src.tar.gz" >/dev/null 2>&1 \
  || die "the download is not a tarball (is the repo private or the branch name wrong?)."
SRC_DIR="$TMP_DIR/src"
mkdir -p "$SRC_DIR"
tar -xzf "$TMP_DIR/src.tar.gz" -C "$SRC_DIR" --strip-components=1
[ -f "$SRC_DIR/main.go" ] || die "main.go not found in the downloaded source."
fi

# --- 3. Build -----------------------------------------------------------
if [ "$PREBUILT" -eq 1 ]; then
  say "[3/4] Prebuilt binary in --local source — skipping the build (no Go needed)."
else
  [ "$GO_MISSING" -eq 1 ] && die "Go >= 1.$GO_MIN_MINOR is required to build from a local source directory, and --local never downloads Go. Install Go from https://go.dev/dl/ and run this script again."
  say "[3/4] Building..."
  (
    cd "$SRC_DIR"
    export GOCACHE="$TMP_DIR/gocache" GOPATH="$TMP_DIR/gopath" GOTOOLCHAIN=local CGO_ENABLED=0
    go build -trimpath -ldflags "-s -w" -o outage-scanner .
  )
fi

# --- 4. Install ---------------------------------------------------------
# Prebuilt --local: binary + data come straight from the local source.
# Source (online or --local dir/tarball): binary is the one just built.
BIN_SRC="$SRC_DIR/outage-scanner"
DATA_SRC="$SRC_DIR"
if [ "$PREBUILT" -eq 1 ]; then
  BIN_SRC="$LOCAL_DIR/outage-scanner"
  DATA_SRC="$LOCAL_DIR"
fi
say "[4/4] Installing to $BIN_DIR/outage-scanner ..."
mkdir -p "$BIN_DIR" "$SHARE_DIR/data"
install -m 0755 "$BIN_SRC" "$BIN_DIR/outage-scanner"
# cp -a data/. keeps the layout flat on a re-install (plain `cp -r data`
# would create data/data when the folder already exists).
cp -a "$DATA_SRC/data/." "$SHARE_DIR/data/"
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
