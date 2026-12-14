#!/bin/sh
# sshnitch installer for Linux servers.
#
#   curl -fsSL https://raw.githubusercontent.com/tacherasasi/sshnitch/main/install.sh | sudo sh
#
# Or, after cloning:
#   sudo sh install.sh --topic <your-private-topic>
#
# Environment:
#   BIN_DIR            install directory (default /usr/local/bin)
#   SSHNITCH_VERSION   release tag, e.g. v0.1.0 (default: latest)

set -eu

REPO="tacherasasi/sshnitch"
BIN_DIR="${BIN_DIR:-/usr/local/bin}"
BINARY="sshnitch"

say() { printf '%s\n' "$*"; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }

[ "$(uname -s)" = "Linux" ] || die "sshnitch targets Linux servers"

case "$(uname -m)" in
    x86_64 | amd64) ARCH="x86_64" ;;
    aarch64 | arm64) ARCH="aarch64" ;;
    *) die "unsupported architecture: $(uname -m)" ;;
esac

[ "$(id -u)" -eq 0 ] || die "run as root, for example: sudo sh install.sh"

if command -v curl >/dev/null 2>&1; then
    DOWNLOAD() { curl -fsSL "$1" -o "$2"; }
elif command -v wget >/dev/null 2>&1; then
    DOWNLOAD() { wget -qO "$2" "$1"; }
else
    die "curl or wget is required"
fi

TAG="${SSHNITCH_VERSION:-latest}"
if [ "$TAG" = "latest" ]; then
    URL="https://github.com/$REPO/releases/latest/download/$BINARY-linux-$ARCH"
else
    URL="https://github.com/$REPO/releases/download/$TAG/$BINARY-linux-$ARCH"
fi

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT INT TERM

say "downloading $URL"
DOWNLOAD "$URL" "$TMP/$BINARY" || die "download failed (is the release published?)"

if DOWNLOAD "$URL.sha256" "$TMP/$BINARY.sha256" 2>/dev/null; then
    expected="$(awk '{print $1}' "$TMP/$BINARY.sha256")"
    if command -v sha256sum >/dev/null 2>&1; then
        actual="$(sha256sum "$TMP/$BINARY" | awk '{print $1}')"
    else
        actual="$(shasum -a 256 "$TMP/$BINARY" | awk '{print $1}')"
    fi
    [ "$expected" = "$actual" ] || die "checksum mismatch"
    say "checksum ok"
fi

chmod 0755 "$TMP/$BINARY"
mkdir -p "$BIN_DIR"
mv "$TMP/$BINARY" "$BIN_DIR/$BINARY"
say "installed $BIN_DIR/$BINARY"

if [ "$#" -gt 0 ]; then
    exec "$BIN_DIR/$BINARY" init "$@"
fi

cat <<EOF

Next steps:
  sudo $BIN_DIR/$BINARY init --topic <your-private-topic>
  sudo $BIN_DIR/$BINARY test
  $BIN_DIR/$BINARY status

Pick a long, random topic name. Anyone who knows it can read your alerts.
EOF
