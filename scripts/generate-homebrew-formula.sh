#!/usr/bin/env bash
# Generates a Homebrew Formula (`odin.rb`) from release tarballs in `dist/`.
# Usage: bash scripts/generate-homebrew-formula.sh <version-without-v> <dist-dir> <out-file>
set -euo pipefail

VERSION="${1:?version required (e.g. 0.6.0)}"
DIST_DIR="${2:-dist}"
OUT_FILE="${3:-${DIST_DIR}/odin.rb}"

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

SHA_MAC_ARM="$(sha256_of "${DIST_DIR}/odin-darwin-arm64.tar.gz")"
SHA_MAC_X64="$(sha256_of "${DIST_DIR}/odin-darwin-x86_64.tar.gz")"
SHA_LINUX_X64="$(sha256_of "${DIST_DIR}/odin-linux-x86_64.tar.gz")"

cat > "$OUT_FILE" <<EOF
class Odin < Formula
  desc "Silent AI desktop guardian with Focused Folders, Time-Based Leases, Vault, and Floating Ask-First Cards"
  homepage "https://odin.fjallrot.com"
  version "${VERSION}"
  license "AGPL-3.0-only"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/Fjallrot/Odin/releases/download/v${VERSION}/odin-darwin-arm64.tar.gz"
      sha256 "${SHA_MAC_ARM}"
    else
      url "https://github.com/Fjallrot/Odin/releases/download/v${VERSION}/odin-darwin-x86_64.tar.gz"
      sha256 "${SHA_MAC_X64}"
    end
  end

  on_linux do
    if Hardware::CPU.intel?
      url "https://github.com/Fjallrot/Odin/releases/download/v${VERSION}/odin-linux-x86_64.tar.gz"
      sha256 "${SHA_LINUX_X64}"
    end
  end

  def install
    bin.install "odin"
  end

  def caveats
    <<~EOS
      Run once to configure your AI apps and start Odin silently in the background:
        odin install --all

      Guide: https://odin.fjallrot.com/guide.html
    EOS
  end

  test do
    assert_match "odin", shell_output("#{bin}/odin --version")
  end
end
EOF

echo "Generated Homebrew formula: ${OUT_FILE}"
