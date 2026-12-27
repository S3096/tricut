#!/usr/bin/env sh
# Tricut cross-platform single-binary installer with SHA-256 checksum verification.
# Usage: curl -fsSL https://raw.githubusercontent.com/S3096/tricut/main/scripts/install.sh | sh
set -eu

REPO="${TRICUT_REPO:-S3096/tricut}"
VERSION="${TRICUT_VERSION:-latest}"
if [ -n "${TRICUT_INSTALL_DIR:-}" ]; then
  INSTALL_DIR="$TRICUT_INSTALL_DIR"
elif [ -d /opt/homebrew/bin ] && [ -w /opt/homebrew/bin ]; then
  INSTALL_DIR="/opt/homebrew/bin"
elif [ -d /usr/local/bin ] && [ -w /usr/local/bin ]; then
  INSTALL_DIR="/usr/local/bin"
else
  INSTALL_DIR="$HOME/.local/bin"
fi

OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
ARCH="$(uname -m)"
case "$ARCH" in
  x86_64|amd64) ARCH="amd64" ;;
  arm64|aarch64) ARCH="arm64" ;;
  *) echo "Unsupported architecture: $ARCH" >&2; exit 1 ;;
esac
case "$OS" in
  linux|darwin) ;;
  *) echo "Unsupported OS: $OS (download zip from GitHub Releases for Windows)" >&2; exit 1 ;;
esac

if [ "$VERSION" = "latest" ]; then
  VERSION="$(curl -fsSL "https://api.github.com/repos/${REPO}/releases/latest" | sed -En 's/.*"tag_name"[[:space:]]*:[[:space:]]*"v?([^"]+)".*/\1/p' | head -n 1)"
else
  VERSION="${VERSION#v}"
  VERSION="${VERSION#V}"
fi
if [ -z "$VERSION" ]; then
  echo "Failed to resolve latest release version for ${REPO}" >&2
  exit 1
fi

ARCHIVE="tricut_${VERSION}_${OS}_${ARCH}.tar.gz"
BASE_URL="https://github.com/${REPO}/releases/download/v${VERSION}"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "Downloading tricut v${VERSION} (${OS}/${ARCH})..."
curl -fsSL "${BASE_URL}/${ARCHIVE}" -o "${TMP_DIR}/${ARCHIVE}"
curl -fsSL "${BASE_URL}/checksums.txt" -o "${TMP_DIR}/checksums.txt"

EXPECTED="$(awk -v a="$ARCHIVE" '$2 == a {print $1; exit}' "${TMP_DIR}/checksums.txt")"
if [ -z "$EXPECTED" ]; then
  echo "Checksum entry missing for ${ARCHIVE}" >&2
  exit 1
fi

if command -v sha256sum >/dev/null 2>&1; then
  ACTUAL="$(sha256sum "${TMP_DIR}/${ARCHIVE}" | awk '{print $1}')"
elif command -v shasum >/dev/null 2>&1; then
  ACTUAL="$(shasum -a 256 "${TMP_DIR}/${ARCHIVE}" | awk '{print $1}')"
elif command -v openssl >/dev/null 2>&1; then
  ACTUAL="$(openssl dgst -sha256 "${TMP_DIR}/${ARCHIVE}" | awk '{print $NF}')"
else
  echo "Missing SHA-256 tool: install sha256sum, shasum, or openssl" >&2
  exit 1
fi

if [ "$EXPECTED" != "$ACTUAL" ]; then
  echo "SHA-256 verification failed! expected=${EXPECTED} actual=${ACTUAL}" >&2
  exit 1
fi

mkdir -p "$INSTALL_DIR"
tar -xzf "${TMP_DIR}/${ARCHIVE}" -C "$TMP_DIR" tricut
install -m 0755 "${TMP_DIR}/tricut" "${INSTALL_DIR}/tricut"
echo "Installed tricut v${VERSION} (SHA-256 verified) to ${INSTALL_DIR}/tricut"
case ":${PATH}:" in
  *":${INSTALL_DIR}:"*)
    echo "Ready! Run 'tricut --help' from any directory."
    ;;
  *)
    case "$(basename "${SHELL:-}")" in
      bash) SHELL_RC="~/.bashrc" ;;
      zsh) SHELL_RC="~/.zshrc" ;;
      *) SHELL_RC="~/.profile" ;;
    esac
    echo ""
    echo "NOTE: ${INSTALL_DIR} is not currently in your PATH."
    echo "Run the following so 'tricut' works in every terminal:"
    echo "  echo 'export PATH=\"${INSTALL_DIR}:\$PATH\"' >> ${SHELL_RC} && source ${SHELL_RC}"
    ;;
esac
