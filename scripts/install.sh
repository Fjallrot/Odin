#!/usr/bin/env sh
# Odin one-line installer — host this file on Cloudflare Pages (e.g. https://yourdomain.com/odin/install.sh)
# Usage: curl -fsSL https://yourdomain.com/odin/install.sh | sh
set -eu

REPO="${ODIN_REPO:-YOUR_GITHUB_USER/odin}"
INSTALL_DIR="${ODIN_INSTALL_DIR:-$HOME/.local/bin}"

OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
ARCH="$(uname -m)"

case "$OS" in
  darwin)
    case "$ARCH" in
      arm64|aarch64) TARGET="odin-darwin-arm64" ;;
      x86_64)        TARGET="odin-darwin-x86_64" ;;
      *) echo "Unsupported macOS architecture: $ARCH" >&2; exit 1 ;;
    esac
    ;;
  linux)
    case "$ARCH" in
      x86_64)        TARGET="odin-linux-x86_64" ;;
      arm64|aarch64) TARGET="odin-linux-arm64" ;;
      *) echo "Unsupported Linux architecture: $ARCH" >&2; exit 1 ;;
    esac
    ;;
  *)
    echo "Unsupported OS: $OS (download Windows .exe from GitHub Releases)" >&2
    exit 1
    ;;
esac

URL="https://github.com/${REPO}/releases/latest/download/${TARGET}.tar.gz"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "Downloading Odin (${TARGET})..."
curl -fsSL "$URL" -o "${TMP_DIR}/odin.tar.gz"
tar -xzf "${TMP_DIR}/odin.tar.gz" -C "$TMP_DIR"

mkdir -p "$INSTALL_DIR"
mv "${TMP_DIR}/odin" "${INSTALL_DIR}/odin"
chmod +x "${INSTALL_DIR}/odin"

echo "Installed Odin to ${INSTALL_DIR}/odin"
case ":$PATH:" in
  *":${INSTALL_DIR}:"*) ;;
  *)
    echo ""
    echo "Add Odin to your PATH:"
    echo "  export PATH=\"${INSTALL_DIR}:\$PATH\""
    ;;
esac

echo ""
echo "Running Odin setup..."
"${INSTALL_DIR}/odin" install --all || true
