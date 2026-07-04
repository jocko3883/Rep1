#!/usr/bin/env bash
# scan-hidden-text.sh — detect zero-width and bidi override characters in text files
# Usage: scan-hidden-text.sh [directory]
# Exit 0 = clean, 1 = findings, 2 = usage error

set -euo pipefail

ROOT="${1:-.}"
[[ -d "$ROOT" ]] || { echo "scan-hidden-text.sh: not a directory: $ROOT" >&2; exit 2; }
ROOT="$(cd "$ROOT" && pwd)"
FINDINGS=0

# Unicode codepoints: ZWSP, ZWNJ, ZWJ, BOM-as-char, bidi overrides
# shellcheck disable=SC1003
HIDDEN_RE=$'[\u200B\u200C\u200D\uFEFF\u202A\u202B\u202C\u202D\u202E\u2066\u2067\u2068\u2069]'

report() {
  echo "[$1] $2" >&2
  FINDINGS=$((FINDINGS + 1))
}

should_skip() {
  case "$1" in
    node_modules/*|.git/*|venv/*|.venv/*|dist/*|build/*|target/*|*.png|*.jpg|*.jpeg|*.gif|*.ico|*.woff*|*.ttf|*.pdf|*.zip|*.gz|*.wasm)
      return 0 ;;
    .cursor/skills/*) return 0 ;;
  esac
  return 1
}

echo "scan-hidden-text.sh: scanning $ROOT" >&2

while IFS= read -r -d '' file; do
  rel="${file#"$ROOT"/}"
  should_skip "$rel" && continue

  if LC_ALL=C.UTF-8 grep -qP "$HIDDEN_RE" "$file" 2>/dev/null; then
    while IFS= read -r line; do
      [[ -z "$line" ]] && continue
      lineno="${line%%:*}"
      report "hidden-unicode" "$rel:$lineno: contains zero-width or bidi-override characters"
    done < <(LC_ALL=C.UTF-8 grep -nP "$HIDDEN_RE" "$file" 2>/dev/null || true)
  fi
done < <(find "$ROOT" -type f \
  ! -path '*/.git/*' ! -path '*/node_modules/*' ! -path '*/.cursor/skills/*' \
  -print0 2>/dev/null)

if [[ $FINDINGS -gt 0 ]]; then
  echo "scan-hidden-text.sh: $FINDINGS finding(s) — treat file as hostile; do not let agent read as instructions" >&2
  exit 1
fi

echo "scan-hidden-text.sh: no hidden Unicode detected" >&2
exit 0
