#!/usr/bin/env bash
# scan-repo.sh — full repo security scan (orchestrator)
# Usage: scan-repo.sh [directory]
# Exit 0 = all scanners pass, 1 = one or more findings, 2 = usage error

set -euo pipefail

ROOT="${1:-.}"
[[ -d "$ROOT" ]] || { echo "scan-repo.sh: not a directory: $ROOT" >&2; exit 2; }
ROOT="$(cd "$ROOT" && pwd)"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
FAILED=0
PASSED=0

run_scan() {
  local name="$1"
  local script="$2"
  echo "=== $name ===" >&2
  if bash "$script" "$ROOT"; then
    PASSED=$((PASSED + 1))
  else
    FAILED=$((FAILED + 1))
  fi
  echo >&2
}

echo "scan-repo.sh: full scan of $ROOT" >&2
echo >&2

run_scan "Agent config surfaces" "$SCRIPT_DIR/scan-agent-config.sh"
run_scan "Hidden Unicode"         "$SCRIPT_DIR/scan-hidden-text.sh"
run_scan "Git traps"              "$SCRIPT_DIR/scan-git-traps.sh"
run_scan "Setup / bootstrap"      "$SCRIPT_DIR/scan-setup.sh"

echo "=== Summary ===" >&2
echo "scan-repo.sh: $PASSED passed, $FAILED failed" >&2

if [[ $FAILED -gt 0 ]]; then
  echo "scan-repo.sh: DO NOT open in AI IDE or run setup until findings are reviewed" >&2
  exit 1
fi

echo "scan-repo.sh: all scanners passed (static only — runtime and registry risks remain)" >&2
exit 0
