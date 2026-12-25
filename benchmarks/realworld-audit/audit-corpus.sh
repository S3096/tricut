#!/usr/bin/env bash
# ==============================================================================
# Tricut Reproducible Real-World MCP & AI Agent Corpus Audit Runner
# Usage: ./benchmarks/realworld-audit/audit-corpus.sh <dir-containing-cloned-repos> [out-dir]
# Strictly static & read-only — NEVER executes untrusted MCP commands or hooks.
# ==============================================================================
set -euo pipefail

CORPUS_DIR="${1:-./benchmarks}"
OUT_DIR="${2:-./audit-output}"
TRICUT_BIN="${TRICUT_BIN:-./bin/tricut}"

if [ ! -x "$TRICUT_BIN" ]; then
  echo "Building tricut binary first..."
  make build
fi

mkdir -p "$OUT_DIR"

REPOS=()
for d in "$CORPUS_DIR"/*; do
  if [ -d "$d" ]; then
    REPOS+=("$d")
  fi
done

if [ "${#REPOS[@]}" -eq 0 ]; then
  echo "No subdirectories found in $CORPUS_DIR" >&2
  exit 1
fi

echo "Auditing ${#REPOS[@]} repository targets with Tricut (strictly read-only)..."
"$TRICUT_BIN" batch "${REPOS[@]}" --html "$OUT_DIR/leaderboard.html" > "$OUT_DIR/leaderboard.md"
"$TRICUT_BIN" batch "${REPOS[@]}" --json > "$OUT_DIR/leaderboard.json"

for repo in "${REPOS[@]}"; do
  name="$(basename "$repo")"
  "$TRICUT_BIN" compliance --repo "$repo" --markdown "$OUT_DIR/compliance-${name}.md" >/dev/null
  "$TRICUT_BIN" bom --repo "$repo" -o "$OUT_DIR/ai-bom-${name}.cdx.json" >/dev/null
done

echo "Done! Artifacts written to $OUT_DIR:"
ls -lh "$OUT_DIR"
