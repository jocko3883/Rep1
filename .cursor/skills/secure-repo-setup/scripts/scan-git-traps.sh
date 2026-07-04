#!/usr/bin/env bash
# scan-git-traps.sh — git-specific execution vectors in a repo tree
# Usage: scan-git-traps.sh [directory]
# Exit 0 = clean, 1 = findings, 2 = usage error
#
# Note: does not inspect .git/config inside .git/ (requires clone).
# Run after clone with --no-checkout, or audit these files in the worktree.

set -euo pipefail

ROOT="${1:-.}"
[[ -d "$ROOT" ]] || { echo "scan-git-traps.sh: not a directory: $ROOT" >&2; exit 2; }
ROOT="$(cd "$ROOT" && pwd)"
FINDINGS=0

report() {
  echo "[$1] $2" >&2
  FINDINGS=$((FINDINGS + 1))
}

echo "scan-git-traps.sh: scanning $ROOT" >&2

# .gitattributes — smudge/clean/diff/merge drivers
if [[ -f "$ROOT/.gitattributes" ]]; then
  if grep -qE 'filter=|diff=|merge=' "$ROOT/.gitattributes" 2>/dev/null; then
    while IFS= read -r line; do
      [[ "$line" =~ ^[[:space:]]*# ]] && continue
      [[ -z "${line// }" ]] && continue
      report "gitattributes-driver" ".gitattributes: $line"
    done < "$ROOT/.gitattributes"
  fi
fi

# .gitmodules — ext:: protocol, suspicious URLs
if [[ -f "$ROOT/.gitmodules" ]]; then
  if grep -qE 'ext::' "$ROOT/.gitmodules" 2>/dev/null; then
    report "gitmodules-ext-protocol" ".gitmodules: ext:: protocol — arbitrary command execution risk"
  fi
  if grep -qE '\.\./|\\\\|%' "$ROOT/.gitmodules" 2>/dev/null; then
    report "gitmodules-path-traversal" ".gitmodules: suspicious path characters"
  fi
  while IFS= read -r line; do
    report "gitmodules-entry" ".gitmodules: $line"
  done < <(grep -E '^\[submodule|url\s*=' "$ROOT/.gitmodules" 2>/dev/null || true)
fi

# Committed git hooks (if present in worktree)
while IFS= read -r -d '' hook; do
  rel="${hook#"$ROOT"/}"
  report "committed-git-hook" "$rel: hook script in repo — may run on git operations"
done < <(find "$ROOT" \( -path '*/.husky/*' -o -path '*/.githooks/*' -o -path '*/githooks/*' \) \
  -type f ! -name '*.md' -print0 2>/dev/null)

# direnv
if [[ -f "$ROOT/.envrc" ]]; then
  report "direnv-present" ".envrc: runs shell on directory entry — read fully before cd"
  if grep -qE 'GIT_CONFIG_|GIT_CONFIG_KEY|GIT_CONFIG_VALUE' "$ROOT/.envrc" 2>/dev/null; then
    report "direnv-git-config" ".envrc: sets GIT_CONFIG_* — can override git protections"
  fi
  if grep -qE '(eval|source|bash -c|curl|wget|dig)' "$ROOT/.envrc" 2>/dev/null; then
    report "direnv-exec" ".envrc: contains shell execution patterns"
  fi
fi

# Symlinks pointing outside repo
while IFS= read -r -d '' link; do
  rel="${link#"$ROOT"/}"
  target=$(readlink "$link" 2>/dev/null || true)
  [[ -z "$target" ]] && continue
  case "$target" in
    /*|../*|*/../*)
      report "symlink-escape" "$rel -> $target: symlink may escape repo root"
      ;;
  esac
done < <(find "$ROOT" -type l ! -path '*/.git/*' -print0 2>/dev/null)

# Embedded bare .git in worktree (archive attack)
if [[ -d "$ROOT/.git" ]] && [[ ! -f "$ROOT/.git/HEAD" ]] && [[ -f "$ROOT/.git" ]]; then
  : # normal gitfile for worktree — ok
elif [[ -d "$ROOT/project/.git" ]] || find "$ROOT" -mindepth 2 -maxdepth 3 -name '.git' -type d 2>/dev/null | grep -q .; then
  while IFS= read -r -d '' gitdir; do
    rel="${gitdir#"$ROOT"/}"
  report "embedded-git-dir" "$rel: nested .git directory — archive/skill template attack vector"
  done < <(find "$ROOT" -mindepth 2 -name '.git' -type d ! -path '*/.git/*' -print0 2>/dev/null)
fi

# Git URL dependencies in manifests
for manifest in "$ROOT/package.json" "$ROOT/requirements.txt" "$ROOT/pyproject.toml" "$ROOT/Cargo.toml" "$ROOT/Gemfile"; do
  [[ -f "$manifest" ]] || continue
  rel="${manifest#"$ROOT"/}"
  if grep -qE 'github:|git\+|git@|git://' "$manifest" 2>/dev/null; then
    report "git-url-dependency" "$rel: installs from git URL — CFOR / fork attacks possible"
  fi
done

if [[ $FINDINGS -gt 0 ]]; then
  echo "scan-git-traps.sh: $FINDINGS finding(s) — prefer git clone --no-checkout; audit before checkout" >&2
  exit 1
fi

echo "scan-git-traps.sh: no git trap patterns in worktree" >&2
exit 0
