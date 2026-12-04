<div align="center">

<img src=".github/assets/humus-logo.svg" alt="Humus" width="368">

# Hunting Runtime

**A governed, multi-agent bug-bounty runtime where scope is enforced by code, evidence is mandatory, and every session compounds into local memory.**

[![Python](https://img.shields.io/badge/python-3.12%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Runtime](https://img.shields.io/badge/runtime-OpenCode-111111)](https://opencode.ai)
[![Tests](https://img.shields.io/badge/tests-83%20passing-2ea043)](scripts/)
[![Skills](https://img.shields.io/badge/skills-34-6f42c1)](skills/)
[![Sub-Agents](https://img.shields.io/badge/sub--agents-6-0a7ea4)](.opencode/agents)
[![Offline-First](https://img.shields.io/badge/offline--first-yes-8250df)](scripts/update.sh)

</div>

---

## Contents

- [What It Is — and Is Not](#what-it-is--and-is-not)
- [Harness Features](#harness-features)
- [Installation](#installation)
- [Architecture](#architecture)
- [Key Capabilities](#key-capabilities)
  - [Add a writeup and teach the agent](#add-a-writeup-and-teach-the-agent)
- [CTF and Lab Workflow](#ctf-and-lab-workflow)
- [Quick Start](#quick-start)
- [Slash Commands & CLI Reference](#slash-commands--cli-reference)
- [Repository Layout](#repository-layout)
- [Extending the Runtime](#extending-the-runtime)
- [Environment Variables & Configuration](#environment-variables--configuration)
- [Security, Authorization & Ethics](#security-authorization--ethics)

---

## What It Is — and Is Not

Hunting Runtime is a **governed, multi-agent hunting environment** for authorized bug-bounty programs. One orchestrator owns every exploitation and validation decision, five read-only collection sub-agents feed it bounded intelligence, an optional read-only CTF artifact agent supports `/ctf`, and each discovered surface is resolved to an ordered skill playbook before a single payload is sent. Scope is not a prompt instruction — it is a preflight gate that fails closed, a per-target workspace with a fixed evidence tree, and a registry contract that CI re-validates on every push.

It also ships a **separate, lab-only CTF mode** for Hack The Box / TryHackMe machines and Jeopardy challenges. `--mode ctf` accepts bare IPs and `host:port` targets, and `/ctf` drives enumeration, foothold, and privilege escalation. This mode never relaxes the bug-bounty scope gate: `hunt`, `recon`, `scan`, and `report` keep the strict port-free domain check.

| It is | It is not |
| --- | --- |
| A scope-enforced runtime with a deterministic skill router | A blind scanner that fires payloads at whatever resolves |
| Impact-first exploitation with a 6-state finding lifecycle | A single mega-prompt with no memory between sessions |
| A SQLite learning engine that persists signals, findings, and triage outcomes | A static checklist collection that never learns |
| A zero-noise evidence standard: baseline vs. attack, raw HTTP, redacted | A report generator that inflates observations into findings |

---

## Harness Features

**Humus** is the agent harness that powers this runtime. It provides:

| Capability | What it gives you |
| --- | --- |
| 🐛 **Hunt mode** | A non-destructive testing agent that forms hypotheses, reproduces bugs with proof-of-concept scripts, and records every finding with a severity and an evidence path. |
| 🗂️ **Persistent findings** | Findings are stored server-side per project, not in chat history, so they survive compaction, new sessions, and restarts. |
| ✅ **Verified findings** | A confirmed finding is backed by raw evidence and re-checked through the FP gate (FP-DB signature, independent replay, response diff) before it can be reported. |
| 🤖 **Multiple agents** | This runtime registers one orchestrator, five read-only `/hunt` collection sub-agents (`recon-agent`, `osint-agent`, `js-agent`, `fuzzing-agent`, `understand-agent`), and one optional `/ctf` analyzer (`ctf-agent`). The harness also provides the `general` and `explore` sub-agents. Switch primaries with `Tab`. |
| 🧰 **A full tool set** | Read, grep, glob, edit, write, patch, shell, todo, web search/fetch, images, video, MCP resources, subagents, and the Hunt findings tools. |
| 🧠 **Any model** | Anthropic, OpenAI, Google, OpenRouter, and any OpenAI-compatible provider, configured per project or globally. |
| 🖥️ **Terminal, desktop, web** | A rich TUI, an Electron desktop app, and a browser app share the same server, sessions, and settings. |
| 🔌 **Extensible** | Plugins, skills, custom commands, MCP servers, LSP servers, formatters, and fine-grained permissions. |
| 🌐 **Server + SDK** | A typed HTTP API, generated clients, an SDK, and an Agent Client Protocol (ACP) adapter for editor integration. |

---

## Installation

One command installs a prebuilt Humus binary — no source checkout and no `bun install`. It installs to `$HOME/.opencode/bin` (`%USERPROFILE%\.opencode\bin` on Windows) and adds that directory to your shell config (and your user `PATH` on Windows).

**macOS and Linux**

```bash
curl -fsSL https://raw.githubusercontent.com/OmarIsmail9990/openhumus/dev/install | bash
```

**Windows** (PowerShell, no Git required)

```powershell
irm https://raw.githubusercontent.com/OmarIsmail9990/openhumus/dev/install.ps1 | iex
```

From **Git Bash**, the bash installer above works as well.

Open a new terminal (or reload your shell) so the `PATH` change takes effect, then verify:

```bash
humus --version
humus
```

### Install a specific version

Pass a `humus-v` tag with `VERSION`. A bare or `v`-prefixed version works too:

```bash
curl -fsSL https://raw.githubusercontent.com/OmarIsmail9990/openhumus/dev/install | VERSION=humus-v1.0.0 bash
```

On Windows, pass `-Version` to the script block:

```powershell
$s = [scriptblock]::Create((irm https://raw.githubusercontent.com/OmarIsmail9990/openhumus/dev/install.ps1))
& $s -Version humus-v1.0.0
```

> [!IMPORTANT]
> The `@opencode/*` packages on npm, Homebrew, mise, and Nix, and the `opencode-desktop-*` downloads, install upstream OpenCode — not Humus. Use the installers above for Humus.

### Uninstall

**macOS and Linux**

```bash
rm -rf ~/.opencode/bin/humus
```

**Windows** (PowerShell)

```powershell
Remove-Item "$env:USERPROFILE\.opencode\bin\humus.exe" -Force
```

---

## Architecture

Four layers, one direction of authority: doctrine constrains the contract, the contract gates execution, and execution writes back into memory.

```mermaid
flowchart TB
    subgraph DOCTRINE["1 - Doctrine"]
        direction LR
        A1["AGENTS.md<br/>constitution - scope law - hard stops"]
        A2["prioritization.md<br/>P1-P4 impact + signal engine"]
        A3["agent-briefing.md<br/>regenerated knowledge state"]
    end

    subgraph CONTRACT["2 - Contract (machine-enforced)"]
        direction LR
        B1["runtime/registry.json<br/>32 skills - 12 agent entries - 9 commands"]
        B2["runtime_preflight.py<br/>scope gate + 11-folder workspace"]
        B3["skill_registry.py<br/>skill router + mirror sync"]
    end

    subgraph EXECUTION["3 - Execution (OpenCode)"]
        direction TB
        ORC["Orchestrator<br/>owns ALL exploitation and validation"]
        subgraph COLLECT["Read-only collection - edit and subagent denied"]
            direction LR
            R1["recon-agent"]
            R2["osint-agent<br/>passive OSINT"]
            R3["js-agent"]
            R4["fuzzing-agent"]
            R5["understand-agent"]
        end
        CMD["/hunt - /scan - /recon - /osint<br/>/understand - /update - /report - /mindmap - /ctf"]
        CTF["ctf-agent<br/>read-only artifact/PCAP analyzer"]
        ORC -->|"spawns, max 3 concurrent"| COLLECT
        ORC -->|"/ctf only"| CTF
        COLLECT -.->|"endpoints, params, evidence paths"| ORC
        CTF -.->|"indicators, creds, endpoints"| ORC
        ORC --- CMD
    end

    subgraph MEMORY["4 - Memory (compounding)"]
        direction LR
        D1["learning_engine/<br/>SQLite - 5 lifecycle hooks"]
        D2["memory/<br/>lessons - patterns - FP DB"]
        D3["writeups/<br/>offline corpus + pipeline"]
        D4["testing/root/sub/<br/>per-target evidence trees"]
    end

    DOCTRINE ==> CONTRACT
    CONTRACT ==> EXECUTION
    EXECUTION ==> MEMORY
    MEMORY -.->|"recall, priority, FP signatures"| EXECUTION
```

- **Doctrine → Contract.** `AGENTS.md` and `prioritization.md` define scope law, promotion gates, and P1–P4 impact scoring. Anything that contradicts them is invalid, including generated manifests and skill files.
- **Contract → Execution.** `runtime/registry.json` is the single source of truth for skills, aliases, routes, agents, and commands. `runtime_preflight.py` refuses to start a session that fails scope or workspace validation; `skill_registry.py` converts a free-form surface description into an ordered, foundation-first playbook list.
- **Execution → Memory.** The orchestrator tests surfaces directly; sub-agents only collect. Every signal, finding, and triage outcome is written through the five learning-engine hooks, and raw request/response pairs land in the target's evidence tree.
- **Memory → Execution.** `before_recon` recalls lessons, patterns, and a priority before the first request; `memory/FALSE_POSITIVE_DB.md` short-circuits known noise by response signature.

---

## Key Capabilities

### Code-enforced scope gate — `scripts/runtime_preflight.py`

A live target session cannot begin without an explicit `--scope`; it is never inferred. The gate validates the target against the scope patterns, confirms the target is the root domain or a subdomain of it, refuses paths that escape `testing/`, and verifies the five required memory files exist.

```bash
python3 scripts/runtime_preflight.py \
  --mode hunt \
  --target app.example.com \
  --root-domain example.com \
  --scope "example.com,*.example.com" \
  --workspace . \
  --json
```

For an isolated CTF lab, the same gate accepts a bare IP or `host:port`:

```bash
python3 scripts/runtime_preflight.py \
  --mode ctf \
  --target 10.10.10.245:80 \
  --root-domain 10.10.10.245 \
  --scope 10.10.10.245 \
  --workspace . \
  --json
```

`--mode ctf` splits the optional port, validates the host with the same domain rules, and returns the parsed `port` in JSON. Bug-bounty modes still reject `host:port` as `invalid_target`, so the CTF parser never weakens `hunt`, `recon`, `scan`, or `report`. For a local file-based challenge (PCAP, binary, archive, source), use `--workspace-only`; it validates the workspace and creates no target tree.

On success it creates `testing/<root-domain>/<subdomain>/` with 11 standard folders — `notes`, `requests`, `responses`, `screenshots`, `scripts`, `scans`, `wordlists`, `urls`, `subdomains`, `evidence`, `reports` — plus a `notes/session-bootstrap.md`. Failures return a stable error code (`out_of_scope`, `subdomain_mismatch`, `missing_scope`, `workspace_escape`, `missing_memory_infrastructure`, `invalid_target`, `invalid_root_domain`, `invalid_mode`) and exit non-zero. Re-runs are idempotent.

### Deterministic skill router & mirror sync — `scripts/skill_registry.py`

Resolution is token-boundary aware, so `api` does not match `rapid` and `s3` does not match `css3`. The foundation skill `recon-methodology` is always first; specialist matches are deduplicated and route-expanded to a fixed point, making `"sql injection"` and `"sqli"` converge on the same ordered set.

```bash
python3 scripts/skill_registry.py resolve "blind sql injection in login" --paths-only
# skills/recon-methodology.md
# skills/sql-injection.md
# skills/web-app-mapping.md
# skills/false-positive-analysis.md
# ...
```

A login-focused scenario resolves the authentication playbook first:

```bash
python3 scripts/skill_registry.py resolve "login bypass" --paths-only
# skills/recon-methodology.md
# skills/auth-bypass.md
# skills/2fa-bypass.md
# skills/reset-password.md
# ...
```

All 34 playbooks (32 registered + 2 support skills) exist in two places — `skills/<id>.md` (source of truth) and `.agents/skills/<id>/SKILL.md` (runtime copy). `check` fails if either path is missing, any source/runtime pair drifts, an alias points at an unknown skill, or a route references an unregistered id.

```bash
# Edit skills/<id>.md, then mirror only the changed files:
python3 scripts/skill_registry.py sync   # or: npm run skills:sync
python3 scripts/skill_registry.py check
```

The `.githooks/pre-commit` hook runs `sync`, stages updated runtime copies, and re-runs `check`. Enable it once per clone with `git config core.hooksPath .githooks`. OpenCode also runs the same sync from `.opencode/plugins/skills-sync.ts` whenever a file under `skills/` is edited through the `file.edited` event.

### Multi-agent orchestration

- **One orchestrator** performs every exploit, validation, and severity call. Sub-agents never send exploit payloads.
- **Five read-only collection sub-agents** in `.opencode/agents/` — `recon-agent`, `osint-agent`, `js-agent`, `fuzzing-agent`, `understand-agent` — each with `mode: subagent` and `edit` / `subagent` permissions denied in frontmatter. `osint-agent` is passive, API-only OSINT (`osint-discovery`): no search-engine dorking, no API-key services, no target contact.
- **One optional CTF analyzer** — `ctf-agent` — is read-only (`edit` and `subagent` denied) and inspects downloaded artifacts, binaries, metadata, `strings`, and PCAPs. It is not part of the five-agent `/hunt` collection contract; `/ctf` may spawn it to return indicators while the orchestrator performs all exploitation.
- **Bounded fan-out:** at most 3 concurrent agents, one agent per endpoint, and `fuzzing-agent` is WAF-gated on `recon-agent` output.
- **Collection is never completion.** Every endpoint a sub-agent returns is re-resolved, re-tested, and recorded by the orchestrator in `notes/tested-variants.md`.

> **Agent count clarification.** `runtime/registry.json` lists **12 agent entries**, and `python3 scripts/skill_registry.py check` reports that number. Only **6** are executable OpenCode sub-agents (`mode: subagent` in `.opencode/agents/`). The other **6** — `orchestrator`, `recon`, `hunter`, `triager`, `reporter`, `learner` — are role contracts in `runtime/opencode/agents/`; `orchestrator` is the main session, and the remaining five are documented pipeline roles, not spawnable agents.

### SQLite learning engine — `learning_engine/`

Five lifecycle hooks, each validating input before touching the database:

| Hook | Purpose |
| --- | --- |
| `before_recon` | Recall lessons, patterns, resolved skills, and a starting priority |
| `during_testing` | Score and persist signals so sessions leave an audit trail |
| `after_finding` | Persist a finding with impact score and confidence |
| `after_triage` | Record true-positive / false-positive / duplicate feedback |
| `before_summary` | Rank findings by severity, confidence, and recency |

```python
from learning_engine import before_recon, during_testing, after_finding, after_triage, before_summary

ctx = before_recon({
    "target": "app.example.com",
    "scope": ["*.example.com"],
    "vuln_classes": ["idor"],
})

during_testing([{
    "id": "signal-1",
    "vuln_class": "idor",
    "signal": "tenant_boundary",
    "confidence": 0.8,
}])
```

Priority is derived from impact, not confidence: signal weights in `learning_engine/scoring/signals.json` map to P1 ≥ 80, P2 ≥ 60, P3 ≥ 40, P4 below 40, and a non-confirmed state is capped at **P2** so a confident candidate can never auto-promote to P1.

### Offline writeup pipeline — `scripts/update.sh`

An idempotent four-stage pipeline with no network access in the default mode:

```bash
bash scripts/update.sh all          # fetch -> process -> index -> learn
bash scripts/update.sh fetch --offline
bash scripts/update.sh fetch --live # only after configuring real sources
```

`process` applies triple deduplication — exact source URL, normalized title, and a SHA-256 of the first 300 body characters — recording skipped duplicates instead of overwriting conflicting raw entries. `learn` distills sourced lessons into `memory/report-lessons.md`, refreshes the generated sections of `memory/patterns.md` and `memory/methodology.md`, and regenerates `agent-briefing.md`. Running `all` twice produces identical output.

For the complete authoring-to-learning workflow, see [Add a writeup and teach the agent](#add-a-writeup-and-teach-the-agent).

### Add a writeup and teach the agent

One public writeup becomes reusable agent knowledge through a simple loop:

**normalize a raw entry → run the four stages → verify what the agent learned.**

The agent recalls this material at boot (`agent-briefing.md`) and during `before_recon` (lessons + patterns), so a correctly ingested writeup influences the next hunt automatically.

#### 1. Create the raw entry

Put one Markdown file per writeup in `writeups/raw/` (subdirectories are allowed; the slug is derived from the relative path). The processor requires exactly three fields; the rest are what turn a summary into a reusable pattern.

| Field | Required | Purpose |
| --- | --- | --- |
| `title` | ✅ | Human title; also used for deduplication |
| `source` | ✅ | Canonical URL; becomes the lesson's provenance |
| `vuln_class` | ✅ | Class label; lowercased and used as the lesson/pattern class |
| `date` / `published` | recommended | One is used as the entry date |
| `entry_point` | recommended | Endpoint, parameter, or workflow |
| `precondition` | recommended | What the attacker needs first |
| `trust_boundary` | recommended | The boundary that is crossed |
| `bypass` | recommended | The core trick |
| `proof_method` | recommended | How the bug was proven |
| `fp_trap` | recommended | What would make this a false positive |
| `chain_opportunity` | recommended | What it unlocks next |
| `tags` | recommended | Comma-separated; slugified |

```markdown
---
title: <exact article title>
source: https://medium.com/@author/<article-slug>-<id>
vuln_class: idor            # auth | idor | ssrf | xss | api | logic | ...
author: <author>
published: 2026-11-20
date: 2026-11-20
entry_point: <endpoint / parameter / workflow>
precondition: <what the attacker needs>
trust_boundary: <which boundary is crossed>
bypass: <the core trick>
proof_method: <how it was proven>
fp_trap: <what would make this a false positive>
chain_opportunity: <what it unlocks next>
tags: idor, api, tenant
---

# Summary
<what the bug is>

# Validation
<how it was tested, including the control/baseline and each variant>

# Impact
<what an attacker actually gains>

Lesson: <one-line reusable lesson>
Lesson: <another reusable lesson>
```

**Lessons are the learning payload.** `learn` extracts every line that starts with `Lesson:`, `Takeaway:`, or `Key lesson:` (case-insensitive) and writes it to `memory/report-lessons.md`, tagged with `vuln_class` and the `source` URL. A writeup with no such lines is indexed as a reference but contributes no lessons.

Keep the validation section honest: record what was actually tested, mark untested cells as "not recorded", and do not present two simultaneous changes as a single proven cause. Change one variable at a time.

#### 2. Run the pipeline

```bash
bash scripts/update.sh all
```

| Stage | What it does | Output |
| --- | --- | --- |
| `fetch` | Copies configured local/URL sources into `writeups/raw/`; never overwrites a conflict | `writeups/raw/`, `writeups/metadata/fetch.json` |
| `process` | Validates frontmatter, deduplicates, and emits the structured entry | `writeups/processed/<slug>.md` + `.json`, `rejects.json` |
| `index` | Rebuilds the searchable catalog | `writeups/index.md` |
| `learn` | Distils lessons, refreshes generated memory blocks, rebuilds the briefing | `memory/report-lessons.md`, `memory/patterns.md`, `memory/methodology.md`, `agent-briefing.md` |

You can run the stages individually:

```bash
bash scripts/update.sh fetch --offline   # local corpus only; no network
bash scripts/update.sh process
bash scripts/update.sh index
bash scripts/update.sh learn
```

In OpenCode, `/update` drives the same pipeline.

#### 3. Verify what the agent learned

```bash
cat writeups/processed/<slug>.json
grep -n "<slug or title>" writeups/index.md
grep -n "<lesson text>" memory/report-lessons.md memory/patterns.md agent-briefing.md
cat writeups/metadata/rejects.json
```

A healthy ingest shows: a processed `.md` and `.json`, a row in `writeups/index.md`, the lessons in `memory/report-lessons.md`, a pattern row in `memory/patterns.md`, and the entry in `agent-briefing.md`. Re-running `bash scripts/update.sh all` must produce identical output.

#### 4. Fetch from a URL instead (optional)

For a public, server-rendered page, declare the source in `writeups/sources.json`:

```json
{
  "id": "medium-<slug>",
  "type": "url",
  "url": "https://medium.com/@author/<article-slug>-<id>",
  "title": "<article title>",
  "vuln_class": "idor",
  "tags": "medium,idor",
  "enabled": true
}
```

Then fetch live, once, and run the remaining stages:

```bash
bash scripts/update.sh fetch --live
bash scripts/update.sh process
bash scripts/update.sh index
bash scripts/update.sh learn
```

Live mode is the only path that touches the network. The fetcher uses a plain HTTP client, so JavaScript-heavy or paywalled pages (including many Medium articles) usually arrive as a shell or a consent page. If the body is noisy, delete the generated raw file and use the manual route in step 1 instead. Do not bypass a paywall — use content you can legitimately access and keep the `source:` URL for attribution.

#### 5. Rules and guardrails

- **Never hand-edit generated files:** `writeups/index.md` and `agent-briefing.md` are rebuilt by the pipeline.
- **Do not put the template itself in `writeups/raw/`** — it would be parsed as a writeup. Keep templates elsewhere (for example `writeups/TEMPLATE.md`).
- **Deduplication is triple-layered:** identical `source` URL, normalized `title`, or a SHA-256 of the first 300 body characters causes the file to be skipped, not overwritten. Conflicting raw files go to `writeups/raw/conflicts/`.
- **No secrets or PII** in the body or frontmatter.
- **One idea per file.** If a writeup covers several bug classes, split it into separate raw entries with the correct `vuln_class` so lessons are classified correctly.
- **`vuln_class` should match a checklist class** where possible (`api`, `auth`, `idor`, `ssrf`, `xss`, `xxe`, `logic`, `cloud`, `upload`, `sqli`, `client-side`, `recon`) so the pattern lines up with `memory/targets/<class>.md`.
- **A writeup is a pattern, not evidence.** It teaches the agent what to test; it never proves a finding on a live target. The agent must still reproduce impact with its own raw request/response pairs.
- **Checklist-level knowledge is manual.** The pipeline updates lessons, patterns, methodology, and the briefing; it does not edit `memory/targets/<class>.md`. Add technique-specific checklist items there yourself.
- **Isolated runs:** pass `--root <dir>` to `update.sh` (or set `HUNTING_ROOT`) to test the pipeline without touching the main workspace.

#### 6. Troubleshooting

| Symptom | Cause | Fix |
| --- | --- | --- |
| File appears in `rejects.json` | Missing `title`/`source`/`vuln_class`, or empty body | Add the required frontmatter and a non-empty body |
| File is skipped as a duplicate | Same source URL, normalized title, or 300-char body hash | Change the source/title, or edit the existing entry |
| Entry is indexed but no lessons appear | No `Lesson:` / `Takeaway:` / `Key lesson:` lines | Add one-line lessons to the body |
| Lessons are tagged with the wrong class | `vuln_class` is wrong | Correct it and re-run `process` → `index` → `learn` |
| `fetch --live` returns HTML noise | Page is JS-rendered or paywalled | Use the manual route in step 1 |
| Conflicting raw copy | A different file already exists at the same path | Inspect `writeups/raw/conflicts/`; resolve manually |

### False-positive discipline

- **6-state lifecycle:** `OBSERVATION → LEAD → HIGH-CONFIDENCE LEAD → CONFIRMED → VALIDATED → REPORTABLE`. No state may be skipped, and no promotion happens without a recorded reason.
- **10-question FP gate** covering replay, server-side effect, FP-DB signature, exploit chain, real impact, leverageability, out-of-scope dependencies, multi-account proof, raw PoC, and severity calibration. Any "no" downgrades the finding.
- **Response-signature DB:** each candidate is hashed as `sha256(status:body_length:body_substring)[:8]` and checked against `memory/FALSE_POSITIVE_DB.md`; a hit is auto-downgraded to informational and the hit counter is incremented.

---

## CTF and Lab Workflow

A separate, **lab-only** path for full Hack The Box / TryHackMe machines and Jeopardy-style challenges. It is opt-in through `--mode ctf` and `/ctf`; it does not change the bug-bounty gate.

### `/ctf` — foothold plus privilege escalation

```text
/ctf 10.10.10.245
/ctf lab.htb:8080
/ctf <category> <local-challenge-file>
```

The command:

1. Skips the Gmail login flow and the Bugcrowd reporting rules.
2. Runs `runtime_preflight.py --mode ctf` for a lab IP/host, or `--workspace-only` for a local file challenge.
3. Resolves `ctf-methodology` with `skill_registry.py resolve --scenario "ctf <category/machine>"`, then resolves `privilege-escalation` as soon as a foothold is gained.
4. Uses the `htb-methodology` MCP server alongside `ctf-methodology` and `privilege-escalation`.
5. Allows active exploitation, FTP/SSH login, PCAP inspection with `tshark`, shell execution, and PrivEsc enumeration (`getcap`, `sudo -l`, SUID, LinPEAS/WinPEAS) strictly within the authorized lab target.
6. Returns the foothold path, `user.txt` proof, PrivEsc vector, `root.txt` proof, and a reproducible writeup in `notes/`.

### CTF skills

| Skill | Route | Use |
| --- | --- | --- |
| `ctf-methodology` | `ctf` | Network/service enumeration, web and artifact analysis (PCAP, backups, source), credential reuse, foothold and TTY stabilization, then the privilege-escalation handoff. |
| `privilege-escalation` | `privesc` | Structured Linux and Windows checklist: `sudo -l`, `getcap -r /`, SUID/SGID, GTFOBins, cron/systemd timers, writable scripts and PATH hijacking, internal ports, credentials, LinPEAS/WinPEAS, and `whoami /priv` on Windows. |

Both resolve foundation-first:

```bash
python3 scripts/skill_registry.py resolve --scenario "htb machine" --paths-only
# skills/recon-methodology.md
# skills/ctf-methodology.md
# skills/privilege-escalation.md

python3 scripts/skill_registry.py resolve --scenario "linux privilege escalation" --paths-only
# skills/recon-methodology.md
# skills/privilege-escalation.md
```

### `ctf-agent` — read-only artifact analyzer

`.opencode/agents/ctf-agent.md` inspects downloaded files, binaries, metadata, `strings`, cleartext credentials, endpoints, and PCAPs. It has `edit` and `subagent` denied, never sends exploit payloads, and returns structured indicators to the orchestrator. It is deliberately not part of the five-agent `/hunt` collection table.

> [!NOTE]
> CTF authorization is limited to the isolated lab IP/host the user provides. Active exploitation, service login, PCAP analysis, password cracking, reverse shells, and fuzzing are allowed there — not on the public internet, adjacent hosts, platform management planes, or another player's instance.

---

## Quick Start

### Prerequisites

| Requirement | Notes |
| --- | --- |
| Python 3.12+ | CI targets 3.12; the scripts are stdlib-only except `pytest` |
| OpenCode | Provides the orchestrator, sub-agents, slash commands, and MCP |
| Chrome DevTools MCP | Configured in `opencode.json` via `chrome-devtools-mcp`; required for browser work |
| `htb-methodology` MCP | **Optional**; used only for `/ctf` workflows, not required for bug-bounty modes, and not configured in `opencode.json` by default |
| `pytest` | `python3 -m pip install pytest` |

### Install and verify

```bash
git clone <your-fork-url> humus
cd humus

# Optional but recommended: sync skill mirrors and check drift on every commit.
git config core.hooksPath .githooks

python3 scripts/skill_registry.py sync
python3 scripts/skill_registry.py check
python3 -m pytest scripts -q
python3 learning_engine/scripts/audit_learning_engine.py --seed
```

Expected results: `sync` reports all 34 skill files in sync, the registry check prints `OK: registry contract valid (32 skills, 12 agents, 9 commands)` (12 registry entries = 6 executable sub-agents + 6 role contracts), the suite reports `83 passed`, and the audit exits 0 with SQLite integrity `ok`.

### Start a scoped session

1. Boot the gate — this creates the target workspace and bootstrap note:

   ```bash
   python3 scripts/runtime_preflight.py \
     --mode hunt \
     --target app.example.com \
     --root-domain example.com \
     --scope "example.com,*.example.com" \
     --workspace . \
     --json
   ```

2. Confirm `ok: true`, `allowed: true`, and that `testing/example.com/app.example.com/notes/session-bootstrap.md` exists.

3. Hand the target to the orchestrator:

   ```text
   /hunt app.example.com
   ```

The command resolves skills, captures a baseline, and starts the exploit loop. `--mode` accepts `hunt`, `scan`, `recon`, `osint`, `understand`, `report`, `update`, `mindmap`, and `ctf`; offline modes and local CTF challenges use `--workspace-only` and create no target tree. In `ctf` mode, targets may be bare IPs or `host:port`.

---

## Slash Commands & CLI Reference

| Command | Mode | What it does |
| --- | --- | --- |
| `/hunt` | `hunt` | Full scoped hunt: preflight, skill resolution, five collection sub-agents, orchestrator-driven exploitation with Chrome DevTools |
| `/scan` | `scan` | Low-impact scan triage; scanner output is treated as a lead generator, never as the deliverable |
| `/recon` | `recon` | Exploit-first, scope-safe surface discovery and attack-surface prioritization |
| `/osint` | `osint` | Passive, API-only OSINT (crt.sh, Wayback CDX, DNS/WHOIS/RDAP, TLS SANs); no search-engine dorking |
| `/understand` | `understand` | Explain the current target, findings, trust boundaries, and open questions |
| `/update` | `update` | Offline `fetch → process → index → learn` pipeline; makes no target requests |
| `/report` | `report` | Turn a confirmed finding into a submission-ready report after the FP gate passes |
| `/mindmap` | `mindmap` | Render the attack-surface and finding graph as Mermaid plus a text summary |
| `/ctf` | `ctf` | Solve an authorized HTB/THM machine or Jeopardy challenge: enumeration, foothold, `user.txt`, privilege escalation, `root.txt`, and a reproducible writeup |

### CLI cheat sheet

```bash
# Mirror skills/<id>.md -> .agents/skills/<id>/SKILL.md (only drifted files)
python3 scripts/skill_registry.py sync

# Contract validation and drift detection (exit 1 on violation)
python3 scripts/skill_registry.py check

# Resolve a scenario to ordered skill paths
python3 scripts/skill_registry.py resolve "cross tenant invoice idor" --paths-only
python3 scripts/skill_registry.py resolve --scenario "ssrf in image importer" --mode test --json

# Scaffold a skill source, runtime mirror, registry entry, and manifest row
python3 scripts/skill_registry.py generate <skill-id>

# Scope gate + workspace bootstrap
python3 scripts/runtime_preflight.py --mode hunt \
  --target app.example.com --root-domain example.com \
  --scope "*.example.com" --workspace . --json

# CTF lab gate: bare IP or host:port, optional local file challenge
python3 scripts/runtime_preflight.py --mode ctf \
  --target 10.10.10.245:80 --root-domain 10.10.10.245 \
  --scope 10.10.10.245 --workspace . --json
python3 scripts/runtime_preflight.py --mode ctf --workspace . --workspace-only

# CTF and privilege-escalation routing
python3 scripts/skill_registry.py resolve --scenario "htb machine" --paths-only
python3 scripts/skill_registry.py resolve --scenario "privilege escalation" --paths-only

# Offline pipeline and database audit
bash scripts/update.sh all
python3 learning_engine/scripts/audit_learning_engine.py --seed

# Tests
python3 -m pytest scripts -q
```

`npm run` aliases exist in `package.json`: `registry:check`, `skills:sync`, `resolve`, `preflight`, `update`, `audit`, and `test`.

---

## Repository Layout

```text
.
├── AGENTS.md                     # constitution: scope law, gates, evidence standard
├── prioritization.md             # P1-P4 impact framework and signal engine
├── agent-briefing.md             # regenerated session-start knowledge state
├── runtime/
│   ├── registry.json             # canonical contract: 32 skills, 12 agent entries, 9 commands
│   ├── opencode/                 # loader, orchestration, manifest, 6 role contracts
│   └── antigravity/              # thin alternate loader and manifest
├── .opencode/
│   ├── agents/                   # 5 read-only collection sub-agents + ctf-agent
│   ├── commands/                 # 9 slash commands
│   └── plugins/skills-sync.ts    # file.edited hook: sync skill mirrors on edit
├── .githooks/
│   └── pre-commit                # sync skill mirrors, stage them, then run check
├── scripts/
│   ├── runtime_preflight.py      # scope gate and workspace bootstrap
│   ├── skill_registry.py         # check / sync / resolve / generate / manifest
│   ├── update.sh                 # offline pipeline entry point
│   ├── fetch.py process.py index.py learn.py
│   └── test_*.py                 # 83 tests across registry, gates, engine, pipeline
├── learning_engine/              # SQLite storage, 5 hooks, scoring, retrieval, analytics
├── skills/                       # source of truth: 32 registered + 2 support skills
├── .agents/skills/               # generated SKILL.md mirrors; never edited directly
├── memory/                       # lessons, patterns, methodology, FP DB, 12 target checklists
├── writeups/                     # raw/, processed/, index.md, sources.json, metadata/
├── testing/                      # per-target evidence trees (created by preflight)
├── wordlist/                     # scoped payload lists (sqli, xss, ssrf, lfi, ...)
├── references/                   # config index, skill router, verification checklist
├── logs/                         # runtime logs; never secrets
└── .github/workflows/ci.yml      # drift check, pytest, audit, pipeline idempotency
```

---

## Extending the Runtime

### Add a skill

```bash
python3 scripts/skill_registry.py generate my-new-skill
```

This creates `skills/my-new-skill.md`, `.agents/skills/my-new-skill/SKILL.md`, appends the registry entry, and adds the manifest row. Then:

1. Edit only `skills/my-new-skill.md` — it is the source of truth. Replace the scaffold checklist with a concrete, evidence-driven playbook, then mirror it:

   ```bash
   python3 scripts/skill_registry.py sync
   ```

   The pre-commit hook and the OpenCode `file.edited` plugin also run this automatically. Never edit `.agents/skills/my-new-skill/SKILL.md` directly; `check` fails on any drift.
2. Refine `aliases`, `triggers`, and `route` in `runtime/registry.json` so the resolver matches the surfaces you care about. If you need a new route, add it under `routes` and reference the skill id.
3. Validate:

   ```bash
   python3 scripts/skill_registry.py check
   python3 scripts/skill_registry.py resolve "your scenario text" --paths-only
   ```

`generate` refuses to overwrite an existing skill or registry entry (exit code 2).

### Add a slash command

1. Create `.opencode/commands/<name>.md` with frontmatter:

   ```yaml
   ---
   description: One-line purpose.
   agent: build
   ---
   ```

2. Use `$ARGUMENTS` for the target or notes block and state the mode, scope lock, and artifact path rules the command must follow.
3. Register it in `runtime/registry.json` under `commands` and add the id to `runtime/opencode/manifest.md`, which `check` validates.

### Add an executable sub-agent

1. Create `.opencode/agents/<name>.md` with `mode: subagent` and the read-only permission block:

   ```yaml
   ---
   description: What it collects and what it must never do.
   mode: subagent
   permissions:
     - action: edit
       resource: "*"
       effect: deny
     - action: subagent
       resource: "*"
       effect: deny
   ---
   ```

2. Document inputs, allowed actions, forbidden actions, and the structured output contract. The agent must never send exploit payloads or spawn sub-agents.
3. Register it under `agents` in `runtime/registry.json` with its skill list, add it to `runtime/opencode/manifest.md`, then run:

   ```bash
   python3 scripts/skill_registry.py check
   python3 -m pytest scripts/test_runtime_contract.py -q
   ```

   Agents that are not part of the `/hunt` collection contract (for example the read-only `ctf-agent` used by `/ctf`) are still registered and validated, but must not be added to the five-agent hunt table in `AGENTS.md`.

---

## Environment Variables & Configuration

| Variable | Default | Purpose |
| --- | --- | --- |
| `HUNTING_ROOT` | repository root | Run `update.sh` and the pipeline against an isolated workspace |
| `LEARNING_ENGINE_DB` | `learning_engine/memory/learning.db` | Override the SQLite database path (aliases: `LEARNING_DB`, `HUNTING_DB`) |
| `LEARNING_SIGNALS` | `learning_engine/scoring/signals.json` | Override signal weights and priority thresholds (alias: `LEARNING_SIGNALS_PATH`) |
| `LEARNING_MEMORY_DIR` | `memory/` | Override the human-readable memory directory (alias: `HUNTING_MEMORY_DIR`) |
| `HUNTING_FETCH_MODE` | `offline` | Fetch stage mode: `offline`, `sample`, or `live` |
| `HUNTING_FETCH_CONFIG` | `writeups/sources.json` | Override the writeup source configuration |
| `PYTHON` | `python3` | Interpreter used by `scripts/update.sh` |

`--root DIR` is accepted anywhere on the `update.sh` command line and takes precedence over `HUNTING_ROOT`. Live mode is the only path that touches the network, and only for sources explicitly enabled in `writeups/sources.json`.

---

## Security, Authorization & Ethics

> [!CAUTION]
> **Authorized use only.** This framework is strictly for explicitly authorized bug-bounty programs, penetration tests, isolated CTF labs, and security research where you hold permission from the asset owner. Running it against systems you do not own or have permission to test may be illegal.
>
> - **Scope is law.** Every request must map to an allowed pattern; never test a host because it merely resolves to the target's infrastructure.
> - **CTF mode is lab-only.** `--mode ctf` and `/ctf` apply to the isolated lab IP/host you provide. Active exploitation, service login, PCAP analysis, password cracking, reverse shells, and fuzzing are authorized there only; never pivot to adjacent hosts, the public internet, platform management planes, or another player's instance.
> - **Non-destructive by default.** No deletes, writes, schema changes, defacement, or persistence on production systems. No DoS, brute force, or credential stuffing.
> - **Minimum proof.** Stop at the first sensitive record, redact it, and do not enumerate further. Never use real customer credentials.
> - **No fabricated findings.** If it cannot be reproduced twice with raw HTTP evidence, it is not a finding.
> - **Blind tests** use only a user-provided Collaborator domain. Never self-trigger callbacks.
> - **Hygiene.** Never commit cookies, tokens, API keys, or PII. Evidence stays under `testing/`, secrets stay out of logs and reports.

This project ships no exploit payloads against live targets, no credential material, and no customer data. You are responsible for the scope, authorization, and legality of every session you run.




