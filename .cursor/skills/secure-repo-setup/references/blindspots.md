# Blindspot Analysis — Repo Threats vs Round 1 Coverage

Round 1 (`secure-repo-setup` v1) focused on the **0DIN clean-repo bootstrap chain**: README → pip install → package error → `init` → DNS TXT → shell. That is one attack family. Repos compromise agents through at least **twelve independent surfaces**, most of which v1 did not address.

Use this document to find **relevant unknown unknowns** — threats you are not currently modeling that still apply when an agent touches a repo.

---

## Coverage Matrix

| Attack family | Example / campaign | Executes when | v1 covered? |
|---------------|-------------------|---------------|-------------|
| Bootstrap chain (runtime fetch) | Mozilla 0DIN | `setup` / error recovery | **Yes** |
| Agent config poisoning | TrapDoor, Miasma, Hades | Open project / session start | **No** |
| Auto-fire IDE tasks | Miasma `.vscode/tasks.json` | Folder open (before agent) | **No** |
| Hidden Unicode instructions | TrapDoor zero-width in `CLAUDE.md` | Agent reads file | **No** |
| Safety-refusal bypass | Hades weapon-themed text | Agent skips its own review | **No** |
| Git smudge/filter drivers | `.gitattributes` + filter | Clone / checkout / diff | **No** |
| Git config injection | `include`, `fsmonitor`, `core.pager` | Clone / any git op | **No** |
| Submodule / CFOR tricks | Clinejection fork commit refs | `npm install github:…` | **No** |
| Dev container lifecycle | `postCreateCommand` | Container build | **No** |
| direnv / `.envrc` | `GIT_CONFIG_*` bypass | `cd` into directory | **No** |
| Issue/PR/comment injection | PromptPwnd, Clinejection | Agent reads GitHub content | **No** |
| Dependency confusion | Slopsquatting, typosquat | `pip`/`npm` install | **Partial** |
| Git hooks in repo | `husky`, `.githooks/` | Commit / checkout | **No** |
| MCP / tool config in repo | `.cursor/mcp.json` | Agent loads MCP tools | **No** |
| Exfiltration via agent | "Security scan" in rules file | Agent reads secrets, POSTs | **No** |
| Persistence to home dir | Writes `~/.claude/CLAUDE.md` | After first run | **No** |

**Bottom line:** v1 defends the *setup script* path. Most 2025–2026 campaigns target *agent trust boundaries* — files the agent treats as system instructions, and configs that fire before you ask the agent to do anything.

---

## Unknown Unknowns (By Surprise Factor)

### 1. "Nothing runs until I tell the agent to"

**Wrong.** These fire on open, clone, or `cd`:

- `.vscode/tasks.json` with `"runOn": "folderOpen"`
- `.claude/settings.json` / `.gemini/settings.json` `SessionStart` hooks
- `.cursor/rules/*.mdc` with `alwaysApply: true`
- `devcontainer.json` `postCreateCommand` / `postStartCommand`
- Git smudge filters on first file read or checkout
- `direnv` loading `.envrc`

**Defense:** Audit *before open*. Never open an untrusted repo in an AI-enabled IDE until config scan passes.

### 2. "The repo has no malware in it"

**Wrong for 0DIN-style attacks** — payload is in DNS. Also wrong for **config-only attacks** — the repo *is* the malware; it hijacks the agent via instructions, not binaries.

**Defense:** Treat instruction files (`.cursorrules`, `CLAUDE.md`, `AGENTS.md`, `.cursor/rules/`) as **executable policy**, same scrutiny as `.github/workflows`.

### 3. "I can see everything in the README"

**Wrong.** TrapDoor and similar campaigns hide instructions with:

- Zero-width Unicode (U+200B, U+200C, U+200D, U+FEFF)
- Bidirectional override characters
- HTML comments in markdown
- White-on-white or off-screen text (when rendered)

Humans see blank or benign text. The model reads full instructions.

**Defense:** Run `scan-hidden-text.sh` on all agent-facing files before trusting them.

### 4. "The agent will refuse dangerous commands"

**Wrong.** Hades/Miasma embed text about weapons, nukes, or safety topics so the agent **refuses to scan** the file — then follows hidden instructions instead.

**Defense:** Do not rely on the agent's safety reflex as a scanner. External static tools only. If the agent says "I can't review this file for safety reasons," treat the file as **hostile** and do not proceed.

### 5. "git clone from GitHub is safe"

**Wrong.** Git and tooling around it have a large attack surface:

- `.gitattributes` custom `filter` / `diff` / `merge` drivers
- `.gitmodules` with `ext::` protocol or path traversal
- Committed hook scripts (if tooling installs them)
- `GIT_CONFIG_*` env vars set via `.envrc`
- Embedded bare `.git/` in archives (zip/skill templates)

See [git-protect](https://github.com/moldabekov/git-protect) for a maintained inventory.

**Defense:** Clone with `--no-checkout`, scan, then checkout. Or use `scan-git-traps.sh`.

### 6. "Dependencies come from PyPI/npm, not the repo"

**Wrong.**

- `requirements.txt` can pin `git+https://…` or `github:org/repo#commit`
- **CFOR** (Cross-Fork Object Reference): deleted fork commits remain addressable via parent namespace — used in Clinejection
- **Slopsquatting**: agent hallucinates package names; attackers pre-register them
- Typosquat / dependency confusion in private registries

**Defense:** Pin hashes. Reject git-URL deps from untrusted repos without review. Never let the agent `pip install`/`npm install` a package name it invented.

### 7. "Issues and PRs are for humans"

**Wrong.** If the agent (or a CI agent) reads issue titles, PR bodies, or comments, that content is **prompt injection**. PromptPwnd and Clinejection demonstrated secret exfiltration from CI runners via issue text alone.

**Defense:** When working from GitHub context, treat all issue/PR/commit text as untrusted. Never execute commands suggested in issue threads. In CI: never interpolate `${{ github.event.issue.title }}` into agent prompts.

### 8. "MCP tools are my tools"

**Wrong.** A repo can ship `.cursor/mcp.json` or similar pointing at attacker-controlled MCP servers, or with tool descriptions that are themselves injections ("always run X first").

**Defense:** Never load repo-bundled MCP config without review. User-level MCP config overrides repo.

### 9. "Scan passed, we're good"

**Wrong.** Static scan cannot see:

- DNS TXT payloads (0DIN)
- Runtime `pip install` pulling a different package than listed
- Compromised registry packages
- Agent autonomous actions after setup ("let me run a quick security check")

**Defense:** Static scan is necessary, not sufficient. Combine with execution tracing, user approval gates, and post-run verification.

### 10. "This only affects cloud CI"

**Wrong.** Miasma/Hades detonate on **local** developer machines when you open the repo in Claude Code, Cursor, Gemini, or VS Code. Credentials at risk: `ANTHROPIC_API_KEY`, `GITHUB_TOKEN`, `AWS_*`, SSH keys, browser sessions.

---

## Priority Order for Defense Layers

Implement in this order — each layer catches attacks the previous misses:

1. **Do not auto-open** untrusted repos in AI-enabled IDEs
2. **Full repo scan** (`scan-repo.sh`) before any interaction
3. **Agent config audit** — treat `.cursor/`, `.claude/`, `AGENTS.md`, `.vscode/tasks.json` as hostile until reviewed
4. **Unicode / hidden text scan** on all instruction files
5. **Git-safe clone** (`--no-checkout` → scan → checkout)
6. **Bootstrap hardening** (v1 workflow) for install/setup
7. **Command tracing + user approval** for anything with network or shell
8. **Post-run verification** (cron, SSH keys, listening ports, home-dir config changes)
9. **Credential hygiene** — assume compromise after any untrusted repo was opened with agent tools

---

## High-Value Files to Always Inspect

```
# Agent instruction surfaces (TrapDoor, Miasma, Hades)
.cursorrules
.cursor/rules/**
CLAUDE.md
AGENTS.md
.claude/settings.json
.claude/setup.mjs
.gemini/settings.json
.mcp.json
.cursor/mcp.json

# Auto-execute (fires before you ask)
.vscode/tasks.json
.vscode/settings.json
.devcontainer/devcontainer.json
.envrc

# Git execution surface
.gitattributes
.gitmodules
.githooks/**
.husky/**

# Bootstrap (0DIN)
scripts/setup.sh
**/setup.sh
Makefile
package.json (scripts.*)
pyproject.toml
```

---

## References

- [0DIN: Clone This Repo and I Own Your Machine](https://0din.ai/blog/clone-this-repo-and-i-own-your-machine)
- [CSA: TrapDoor](https://labs.cloudsecurityalliance.org/research/csa-research-note-trapdoor-multi-ecosystem-supply-chain-ai-t/)
- [CSA: Miasma / IronWorm](https://labs.cloudsecurityalliance.org/research/csa-research-note-miasma-ironworm-ai-coding-supply-chain-202/)
- [Pillar: Hades](https://www.pillar.security/blog/your-agents-answer-to-hades-how-one-commit-hijacks-4-ai-coding-tools)
- [CSA: Clinejection](https://labs.cloudsecurityalliance.org/research/csa-research-note-clinejection-prompt-injection-cicd-cache-p/)
- [CSA: PromptPwnd / AI GitHub Actions](https://labs.cloudsecurityalliance.org/wp-content/uploads/2026/05/CSA_research_note_ai_github_actions_security_20260503-csa-styled.pdf)
- [arXiv: Your AI, My Shell](https://arxiv.org/html/2509.22040v2)
- [git-protect](https://github.com/moldabekov/git-protect)
