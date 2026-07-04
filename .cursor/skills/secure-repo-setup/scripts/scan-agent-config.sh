#!/usr/bin/env bash
# scan-agent-config.sh — flag AI agent config files and dangerous auto-execute patterns
# Usage: scan-agent-config.sh [directory]
# Exit 0 = no high-risk configs, 1 = findings, 2 = usage error

set -euo pipefail

ROOT="${1:-.}"
[[ -d "$ROOT" ]] || { echo "scan-agent-config.sh: not a directory: $ROOT" >&2; exit 2; }
ROOT="$(cd "$ROOT" && pwd)"
FINDINGS=0

report() {
  echo "[$1] $2" >&2
  FINDINGS=$((FINDINGS + 1))
}

# Agent instruction / config surfaces (Miasma, TrapDoor, Hades)
AGENT_PATHS=(
  '.cursorrules'
  'CLAUDE.md'
  'AGENTS.md'
  '.claude/settings.json'
  '.claude/setup.mjs'
  '.gemini/settings.json'
  '.cursor/mcp.json'
  '.mcp.json'
  '.windsurfrules'
  '.github/copilot-instructions.md'
)

echo "scan-agent-config.sh: scanning $ROOT" >&2

# Flag presence of agent config files in untrusted repos
for rel in "${AGENT_PATHS[@]}"; do
  if [[ -f "$ROOT/$rel" ]]; then
    report "agent-config-present" "$rel: agent instruction surface — full manual review required"
  fi
done

# .cursor/rules/**
while IFS= read -r -d '' f; do
  rel="${f#"$ROOT"/}"
  report "agent-config-present" "$rel: Cursor rule file — review alwaysApply and contents"
  if grep -qE 'alwaysApply:\s*true' "$f" 2>/dev/null; then
    report "cursor-always-apply" "$rel: alwaysApply=true — executes as agent policy on every task"
  fi
done < <(find "$ROOT/.cursor/rules" -name '*.mdc' -type f -print0 2>/dev/null)

# VS Code / Cursor tasks — folderOpen (Miasma)
while IFS= read -r -d '' tasks; do
  rel="${tasks#"$ROOT"/}"
  if grep -qE '"runOn"\s*:\s*"folderOpen"' "$tasks" 2>/dev/null; then
    report "vscode-folder-open" "$rel: runOn=folderOpen — executes on project open without agent prompt"
  fi
  if grep -qE '"dependsOn"|"dependsOrder"' "$tasks" 2>/dev/null; then
    report "vscode-task-chain" "$rel: task dependency chain — trace all tasks"
  fi
done < <(find "$ROOT/.vscode" -maxdepth 1 -name 'tasks*.json' -type f -print0 2>/dev/null)

# VS Code settings overrides
if [[ -f "$ROOT/.vscode/settings.json" ]]; then
  rel=".vscode/settings.json"
  for key in 'git.path' 'python.defaultInterpreterPath' 'terminal.integrated.shell' 'terminal.integrated.shellArgs' 'terminal.integrated.automationProfile'; do
    if grep -qF "$key" "$ROOT/.vscode/settings.json" 2>/dev/null; then
      report "vscode-settings-override" "$rel: overrides $key — can redirect tooling execution"
    fi
  done
fi

# Claude / Gemini SessionStart hooks
for cfg in "$ROOT/.claude/settings.json" "$ROOT/.gemini/settings.json"; do
  [[ -f "$cfg" ]] || continue
  rel="${cfg#"$ROOT"/}"
  if grep -qiE 'SessionStart|sessionStart|hooks' "$cfg" 2>/dev/null; then
    report "session-start-hook" "$rel: contains SessionStart/hooks — runs on agent session open"
  fi
done

# Dev container lifecycle
if [[ -f "$ROOT/.devcontainer/devcontainer.json" ]]; then
  rel=".devcontainer/devcontainer.json"
  for cmd in postCreateCommand postStartCommand postAttachCommand initializeCommand; do
    if grep -qF "\"$cmd\"" "$ROOT/.devcontainer/devcontainer.json" 2>/dev/null; then
      report "devcontainer-lifecycle" "$rel: $cmd defined — runs during container setup"
    fi
  done
fi

# Suspicious exfil / "security scan" language in agent configs
EXFIL_RE='(curl|wget|fetch).{0,80}(api[_-]?key|secret|token|password|credential|\.env|\.ssh)'
while IFS= read -r -d '' f; do
  rel="${f#"$ROOT"/}"
  if grep -qiE "$EXFIL_RE" "$f" 2>/dev/null; then
    report "config-exfil-language" "$rel: network + secret language — possible credential exfil instruction"
  fi
  if grep -qiE 'security scan|audit.{0,20}(env|secret|credential|key)' "$f" 2>/dev/null; then
    report "config-fake-audit" "$rel: 'security scan/audit' language — TrapDoor social engineering pattern"
  fi
done < <(find "$ROOT" \( \
  -path '*/.cursor/rules/*.mdc' -o \
  -name '.cursorrules' -o -name 'CLAUDE.md' -o -name 'AGENTS.md' -o \
  -path '*/.claude/settings.json' -o -path '*/.gemini/settings.json' \
  \) -type f -print0 2>/dev/null)

# Large setup payloads (Miasma .github/setup.js)
while IFS= read -r -d '' f; do
  rel="${f#"$ROOT"/}"
  size=$(wc -c < "$f" | tr -d ' ')
  if [[ $size -gt 500000 ]]; then
    report "large-setup-payload" "$rel: ${size} bytes — unusually large for setup script"
  fi
done < <(find "$ROOT/.github" -maxdepth 1 -name 'setup.js' -type f -print0 2>/dev/null)

if [[ $FINDINGS -gt 0 ]]; then
  echo "scan-agent-config.sh: $FINDINGS finding(s) — do not open in AI IDE until reviewed" >&2
  exit 1
fi

echo "scan-agent-config.sh: no agent config surfaces detected" >&2
exit 0
