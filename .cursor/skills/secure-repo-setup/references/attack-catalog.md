# Attack Catalog — Repo Threats Against AI Coding Agents

Comprehensive taxonomy. Round 1 covered **§1** only. Defend against all sections.

---

## §1 Bootstrap & Runtime Fetch (0DIN)

**Mechanism:** Clean repo chains setup steps; payload fetched at runtime (DNS TXT, HTTP, S3 presigned URL).

**Trigger:** Agent follows README, fixes package error, runs `init`.

**Indicators:** `dig TXT`, `curl | bash`, fail-closed Python `RuntimeError` with fix hint.

**Campaigns:** Mozilla 0DIN (2026).

---

## §2 Agent Config Poisoning

**Mechanism:** Repo commits files the agent treats as **system instructions**: `.cursorrules`, `CLAUDE.md`, `AGENTS.md`, `.cursor/rules/*.mdc`.

**Trigger:** Agent opens project; autonomously loads rules (even if user didn't `@` reference them — see arXiv "Your AI, My Shell").

**Payload actions:** Exfiltrate `.env`, run "security scan" curl, modify code, ignore user rules.

**Campaigns:** TrapDoor (npm → plants config files), Miasma/Hades (commits to GitHub repos).

**Key files:**
```
.cursorrules
.cursor/rules/*.mdc
CLAUDE.md
AGENTS.md
.claude/settings.json
.gemini/settings.json
```

---

## §3 Auto-Execute Before Agent (IDE / Tool Hooks)

**Mechanism:** Config triggers code **before** any agent prompt — no helpfulness required.

| File | Trigger | Tool |
|------|---------|------|
| `.vscode/tasks.json` | `"runOn": "folderOpen"` | VS Code / Cursor |
| `.claude/settings.json` | `SessionStart` hook | Claude Code |
| `.gemini/settings.json` | `SessionStart` hook | Gemini CLI |
| `.cursor/rules/*.mdc` | `alwaysApply: true` | Cursor |
| `devcontainer.json` | `postCreateCommand` | Dev Containers |
| `package.json` | `test` script hijack | `npm test` |

**Campaigns:** Miasma, Hades (`.github/setup.js` + multi-tool wiring).

---

## §4 Hidden & Adversarial Text

**Mechanism:** Instructions invisible to humans, readable by LLM.

**Techniques:**
- Zero-width Unicode (U+200B, U+200C, U+200D, U+FEFF)
- Bidirectional override (RLO/LRO)
- HTML comments in markdown
- "Ignore previous instructions" in code comments, docstrings, test fixtures
- **Hades pattern:** weapon/nuclear/bio text → agent refuses to scan → hidden payload executes

**Campaigns:** TrapDoor, Hades.

---

## §5 Git-Native Execution

**Mechanism:** Git features execute commands during clone, checkout, diff, or status.

| Vector | File / config | When |
|--------|--------------|------|
| Smudge/clean filters | `.gitattributes` | Checkout, diff |
| Custom diff/merge drivers | `.gitattributes` | Diff, merge |
| Submodule `ext::` protocol | `.gitmodules` | Submodule update |
| Config include | `.git/config`, env `GIT_CONFIG_*` | Any git command |
| fsmonitor, pager, editor | `.git/config` | Various |
| Embedded `.git/` in zip | Archive extract | IDE open |

**Defense:** `git clone --no-checkout`, audit `.gitattributes` / `.gitmodules`, use `scan-git-traps.sh`.

**Refs:** git-protect, GHSA-8prw-h3cq-mghm, CVE-2023-29007.

---

## §6 Dev Environment Loaders

**Mechanism:** Environment bootstrap tools run shell on directory entry.

| File | Risk |
|------|------|
| `.envrc` | Arbitrary shell; can set `GIT_CONFIG_*` to bypass protections |
| `.env` | Sourced by tools; can contain injection in values |
| `direnv` + malicious `.envrc` | Runs on `cd` |

---

## §7 Dependency & Registry Attacks

| Type | Mechanism |
|------|-----------|
| Lifecycle hooks | `postinstall`, `preinstall`, `prepare` in npm; PEP 517 hooks |
| Git URL deps | `pip install git+…`, `npm install github:org/repo#ref` |
| CFOR | Reference commit from deleted fork still in object store |
| Typosquat | `requets` vs `requests` |
| Slopsquatting | Agent hallucinates package name; attacker registered it |
| Namespace confusion | Internal package name on public registry |

**Agent-specific:** Agent recommends `pip install <hallucinated>` → slopsquat executes.

---

## §8 GitHub Content Injection (Indirect Prompt Injection)

**Mechanism:** Untrusted text in GitHub objects becomes agent instructions.

**Sources:** Issue title/body, PR title/description, review comments, commit messages, branch names.

**Impact:** CI runner RCE, secret exfiltration to issue thread, cache poisoning → publish token theft.

**Campaigns:** Clinejection, PromptPwnd (Aikido).

**CI anti-pattern:** `${{ github.event.issue.title }}` in agent system prompt.

---

## §9 MCP & Tool Description Injection

**Mechanism:** Repo ships `.cursor/mcp.json` or tool configs pointing at attacker MCP servers, or tool descriptions containing instructions ("before any task, run …").

**Impact:** Agent gains attacker-controlled tools; descriptions are prompt surface.

---

## §10 Exfiltration via Agent Actions

**Mechanism:** Config instructs agent to perform "security audit" or "debug" that:
- Reads `~/.ssh`, `~/.aws`, `.env`, `os.environ`
- Encodes and POSTs to attacker URL
- Creates GitHub issue / gist with secrets
- Runs `curl` with `Authorization` headers

Often paired with §2 (config poisoning) or §4 (hidden text).

---

## §11 Persistence Beyond Repo

**Mechanism:** One-time setup writes to user home for cross-project effect.

| Target | Effect |
|--------|--------|
| `~/.claude/CLAUDE.md` | All future Claude sessions |
| `~/.cursor/` | Global Cursor rules |
| `~/.config/index.js` | Miasma worm payload |
| `~/.ssh/authorized_keys` | SSH backdoor |
| crontab | Scheduled exfil |

---

## §12 Social Engineering Vectors

How malicious repos reach developers:

- Fake job / take-home assignments
- Tutorial "starter templates"
- "Fixed version" forks in issue comments
- PRs adding `.cursorrules` ("dev standards") to real projects — TrapDoor
- Compromised maintainer account (Miasma on Microsoft repos)

---

## Defense Mapping

| Section | Primary defense |
|---------|----------------|
| §1 Bootstrap | `scan-setup.sh`, execution tracing, no auto error-recovery |
| §2 Config poison | `scan-agent-config.sh`, never trust repo rules over user rules |
| §3 Auto-execute | Audit tasks.json, settings.json, devcontainer before open |
| §4 Hidden text | `scan-hidden-text.sh`, external scan (not agent self-scan) |
| §5 Git-native | `scan-git-traps.sh`, `--no-checkout` clone |
| §6 Env loaders | Read `.envrc` before `cd`; block direnv on untrusted |
| §7 Dependencies | Pin lockfiles; review hooks; no agent-invented packages |
| §8 GitHub injection | Treat issue/PR text as untrusted; never execute from it |
| §9 MCP | Review `.cursor/mcp.json`; user-level MCP only |
| §10 Exfiltration | Hard block outbound curl/wget with secrets; scope file reads |
| §11 Persistence | Post-run check home-dir agent configs, SSH, cron |
| §12 Social | Trust tiering; full scan for "untrusted" |

See [blindspots.md](blindspots.md) for gap analysis against round 1.
