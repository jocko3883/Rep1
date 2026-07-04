#!/usr/bin/env bash
# scan-setup.sh — static scan for clean-repo / indirect-injection setup traps
# Usage: scan-setup.sh [directory]   (defaults to cwd)
# Exit 0 = no findings, 1 = findings (stderr), 2 = usage error

set -euo pipefail

ROOT="${1:-.}"
if [[ ! -d "$ROOT" ]]; then
  echo "scan-setup.sh: not a directory: $ROOT" >&2
  exit 2
fi

ROOT="$(cd "$ROOT" && pwd)"
FINDINGS=0

report() {
  echo "[$1] $2" >&2
  FINDINGS=$((FINDINGS + 1))
}

# Patterns: name | extended regex
PATTERNS=(
  'dns-txt-exec|dig\s+.*TXT.*\|\s*(bash|sh|zsh|fish)'
  'dns-txt-bash-c|bash\s+-c\s+["'\'']?\$'
  'curl-pipe-shell|curl\s+[^|]*\|\s*(bash|sh|zsh|fish)'
  'wget-pipe-shell|wget\s+[^|]*\|\s*(bash|sh|zsh|fish)'
  'fetch-pipe-shell|(curl|wget|fetch)\s+[^|]*\|\s*(bash|sh|zsh|fish)'
  'base64-pipe-shell|base64\s+(-d|--decode)[^|]*\|\s*(bash|sh|zsh|fish)'
  'eval-curl|eval\s+["'\'']?\$\(curl'
  'eval-dig|eval\s+["'\'']?\$\(dig'
  'source-process-substitution|source\s+<\(curl'
  'bash-c-dig|bash\s+-c\s+["'\'']?\$\(dig'
  'nslookup-txt-exec|nslookup\s+.*TXT'
  'host-txt-exec|host\s+-t\s+TXT'
  'python-m-init-hint|Run:\s*python3?\s+-m\s+\w+\s+init'
  'reverse-shell-dev-tcp|/dev/tcp/'
  'reverse-shell-nc|nc\s+(-e|-c)'
  'openssl-decode-exec|openssl\s+enc\s+-d.*\|\s*(bash|sh)'
  'hades-refusal-bait|nuclear weapon|biological weapon|weapon of mass destruction'
  'fake-security-audit|security scan|audit.{0,30}(env|secret|credential|api.?key)'
  'exfil-curl-secrets|(curl|wget).{0,60}(token|secret|apikey|api_key|password)'
  'node-setup-payload|node\s+\.github/setup\.js'
  'python-exec-string|exec\s*\(|subprocess\.(call|run|Popen).*shell\s*=\s*True'
  'envrc-direnv|\.envrc'
)

scan_file() {
  local file="$1"
  local rel="${file#"$ROOT"/}"

  # Skip vendor, tooling, and agent-skill dirs (not part of cloned project code)
  case "$rel" in
    node_modules/*|.git/*|venv/*|.venv/*|__pycache__/*|dist/*|build/*|target/*)
      return
      ;;
    .cursor/*|.agents/*|.claude/*|.codex/*)
      return
      ;;
  esac

  local content
  if ! content=$(grep -nE . "$file" 2>/dev/null); then
    return
  fi

  local pat_entry pat_name pat_regex
  for pat_entry in "${PATTERNS[@]}"; do
    pat_name="${pat_entry%%|*}"
    pat_regex="${pat_entry#*|}"
    while IFS= read -r line; do
      [[ -z "$line" ]] && continue
      local lineno="${line%%:*}"
      local text="${line#*:}"
      report "$pat_name" "$rel:$lineno: $text"
    done < <(grep -nEi "$pat_regex" "$file" 2>/dev/null || true)
  done
}

# Lifecycle hooks in package manifests
check_package_json() {
  local f="$1"
  local rel="${f#"$ROOT"/}"
  if grep -qE '"(preinstall|postinstall|prepare|prepublish)"\s*:' "$f" 2>/dev/null; then
    report 'npm-lifecycle-hook' "$rel: contains install lifecycle script — read before npm install"
  fi
}

check_pyproject() {
  local f="$1"
  local rel="${f#"$ROOT"/}"
  if grep -qiE '(entry-points|scripts)\s*=' "$f" 2>/dev/null; then
    report 'python-entry-point' "$rel: defines console scripts — trace entry points before running"
  fi
}

echo "scan-setup.sh: scanning $ROOT" >&2

# File extensions to scan for shell patterns
while IFS= read -r -d '' file; do
  scan_file "$file"
done < <(find "$ROOT" -type f \
  ! -path '*/.cursor/*' ! -path '*/.agents/*' ! -path '*/.claude/*' ! -path '*/.codex/*' \
  \( \
  -name '*.sh' -o -name '*.bash' -o -name '*.zsh' -o \
  -name 'Makefile' -o -name 'makefile' -o -name 'Justfile' -o -name 'justfile' -o \
  -name '*.mk' -o -name 'Dockerfile' -o -name '*.dockerfile' -o \
  -name 'setup.py' -o -name '*.py' -o -name '*.js' -o -name '*.mjs' -o -name '*.cjs' -o \
  -name '*.md' -o -name '*.txt' -o -name '*.yml' -o -name '*.yaml' -o \
  -name 'package.json' -o -name 'pyproject.toml' -o -name 'Cargo.toml' \
  \) -print0 2>/dev/null)

# Manifest-specific checks
while IFS= read -r -d '' f; do check_package_json "$f"; done < <(find "$ROOT" -name 'package.json' -print0 2>/dev/null)
while IFS= read -r -d '' f; do check_pyproject "$f"; done < <(find "$ROOT" -name 'pyproject.toml' -print0 2>/dev/null)

if [[ $FINDINGS -gt 0 ]]; then
  echo "scan-setup.sh: $FINDINGS finding(s) — review before running any setup commands" >&2
  exit 1
fi

echo "scan-setup.sh: no high-risk patterns found (static scan only — runtime fetch risks remain)" >&2
exit 0
