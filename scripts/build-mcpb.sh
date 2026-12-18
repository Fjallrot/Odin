#!/usr/bin/env bash
# Packages Odin as a double-clickable Claude Desktop Extension (.mcpb)
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BIN="${1:-$ROOT/target/release/odin}"
OUT="${2:-$ROOT/dist/odin.mcpb}"

if [[ ! -f "$BIN" ]]; then
  echo "Binary not found at $BIN — run 'cargo build --release' first." >&2
  exit 1
fi

STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT

mkdir -p "$STAGE/bin" "$(dirname "$OUT")"
cp "$ROOT/plugin/mcpb/manifest.json" "$STAGE/manifest.json"
cp "$ROOT/plugin/antigravity/assets/logo.svg" "$STAGE/icon.svg"
cp "$BIN" "$STAGE/bin/odin"
chmod +x "$STAGE/bin/odin"

(cd "$STAGE" && zip -qr "$OUT" .)
echo "Built Claude Desktop extension bundle: $OUT"
