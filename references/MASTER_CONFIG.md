# Master Configuration — Complete Agent System Overview

| Field | Value |
| --- | --- |
| **Version** | `1.0` (registry version `1`) |
| **Last Updated** | `2026-11-28` |
| **Purpose** | Provide the complete system overview: load order, skill sources, workspace layout, and the 4-phase execution flow. |
| **Authority** | `AGENTS.md` wins every conflict. `runtime/registry.json` and `scripts/skill_registry.py` are the skill source of truth. |
| **When to load** | Load only when debugging the architecture. For day-to-day hunting, use `agent-briefing.md`, `AGENTS.md`, and `references/CONFIG_INDEX.md`. |

All paths are shown relative to the hunting root. From `references/`, prefix a
path with `../` to open it.

---

## 1. System architecture

### 1.1 Configuration files in load order

| Order | File | Role | Load rule |
| ---: | --- | --- | --- |
| 1 | [agent-briefing.md](../agent-briefing.md) | Regenerated knowledge state; current lessons and priorities | Read first at every session start. Never hand-edit. |
| 2 | [AGENTS.md](../AGENTS.md) | Supreme constitution: scope, safety, evidence, gates, workflow | Read in full after the briefing. Re-read after context compaction. |
| 3 | [prioritization.md](../prioritization.md) | P1–P4 scoring, promotion, demotion, reporting thresholds | Read after `AGENTS.md`. Subordinate to the constitution. |
| 4 | [runtime/opencode/loader.md](../runtime/opencode/loader.md) | On-demand skill activation rules and the boot sequence | Load on demand when a surface triggers skills or a deferral decision is needed. |
| 5 | [runtime/opencode/ORCHESTRATION.md](../runtime/opencode/ORCHESTRATION.md) | Session initialization, phase gates, and routing | Load at the first phase gate or when starting a new target tree. |
| 6 | [references/VERIFICATION_CHECKLIST.md](VERIFICATION_CHECKLIST.md) | Readiness audit and current status | Load before a supervised hunt and after structural changes. |

> **Runtime boot overlay.** `AGENTS.md` §2.1 remains authoritative. The runtime
> loader and manifest load between `AGENTS.md` and `prioritization.md`:
> `runtime/opencode/loader.md` → `runtime/opencode/manifest.md` →
> `prioritization.md` → `runtime/registry.json`. `runtime/opencode/ORCHESTRATION.md`
> loads at the first phase gate, not during bulk boot.

### 1.2 Skill sources

| Source | Path | Role | Rule |
| --- | --- | --- | --- |
| Source mirrors | `skills/<skill>.md` | Human-readable source playbooks | Load on demand when the resolver returns the skill. |
| Active runtime copies | `.agents/skills/<skill>/SKILL.md` | Runtime skill copies used by agents | Load on demand; keep behavior consistent with the source mirror. |
| Registry | [runtime/registry.json](../runtime/registry.json) | Canonical skills, aliases, routes, agents, commands | Never bypass; the resolver reads it. |
| Resolver | [scripts/skill_registry.py](../scripts/skill_registry.py) | Deterministic scenario → ordered skill paths | Run before every test; load every returned path. |
| Foundation rules | [skills/master-bugbounty-rules.md](../skills/master-bugbounty-rules.md) | Runtime foundation rules | Load first. Not a registry-indexed skill. |
| Learning integration | [.agents/skills/learning-engine-integration/SKILL.md](../.agents/skills/learning-engine-integration/SKILL.md) | Five-hook integration contract | Load second. |
| Registry foundation | [skills/recon-methodology.md](../skills/recon-methodology.md) | Scope, target model, baseline, evidence discipline | The resolver always returns it first. |

**Mandatory learning rule.** Load the learning engine every hunt. Read
`learning_engine/engine.py` and `learning_engine/VALIDATION.md`, then call the
five hooks in order: `before_recon`, `during_testing`, `after_finding`,
`before_summary`, `after_triage`. Never test without recalled context.

### 1.3 Working directory tree

Create one tree per authorized target:

```text
testing/<root-domain>/<subdomain>/
  notes/
  requests/
  responses/
  screenshots/
  scripts/
  scans/
  wordlists/
  urls/
  subdomains/
  evidence/
  reports/
```

| Standard folder | Purpose |
| --- | --- |
| `notes/` | Session bootstrap, scope decisions, MINDMAP, chain board, tested-variant ledger, summaries |
| `requests/` | Raw HTTP requests, redacted |
| `responses/` | Raw HTTP responses, redacted |
| `screenshots/` | Browser proof; supports raw HTTP, never replaces it |
| `scripts/` | Per-target helpers |
| `scans/` | Scanner output with tool name and version |
| `wordlists/` | Target-specific lists |
| `urls/` | Deduplicated route inventory |
| `subdomains/` | Discovery output |
| `evidence/` | Minimal, redacted proof |
| `reports/` | Submission-ready reports, only when requested |

- Use `_root` as the subdomain folder when the target equals the root domain.
- Never write artifacts in the project root.
- Never create ad-hoc folders outside the standard set; use `notes/` for new artifact types.
- Keep raw evidence intact; clean temporary files.

### 1.4 Runtime configuration and entry points

| Entry point | Path | Purpose |
| --- | --- | --- |
| Runtime loader | [runtime/opencode/loader.md](../runtime/opencode/loader.md) | OpenCode runtime entry point |
| Orchestration manual | [runtime/opencode/ORCHESTRATION.md](../runtime/opencode/ORCHESTRATION.md) | Phase gates, ownership, routing, hard stops |
| Generated manifest | [runtime/opencode/manifest.md](../runtime/opencode/manifest.md) | Inventory; generated, never the source of truth |
| Agent contracts | `runtime/opencode/agents/*.md` | Orchestrator, five collection agents, compatibility roles |
| Boot gate | [scripts/runtime_preflight.py](../scripts/runtime_preflight.py) | Scope validation, tree creation, bootstrap |
| Commands | `.opencode/commands/*.md` | Slash commands: `hunt`, `recon`, `scan`, `dorking`, `understand`, `report`, `update`, `mindmap` |
| Browser config | [.opencode.json](../.opencode.json) | Chrome DevTools MCP configuration |

---

## 2. Execution flow

### 2.1 Phase 1 — BOOT (<5 minutes)

| Step | Action | Output |
| ---: | --- | --- |
| 1 | Read `agent-briefing.md` first | Current knowledge state and learned biases |
| 2 | Load foundations: `AGENTS.md`, `prioritization.md`, `learning_engine/engine.py`, `learning_engine/VALIDATION.md`, `skills/master-bugbounty-rules.md`, `.agents/skills/learning-engine-integration/SKILL.md` | Rules and hook contracts |
| 3 | Lock scope with `scripts/runtime_preflight.py` | `testing/<root-domain>/<subdomain>/` and `notes/session-bootstrap.md` |
| 4 | Fingerprint tech, framework, auth, WAF/CDN with 1–2 requests | Quick target model |
| 5 | Check prior history in `testing/`: `notes/MINDMAP.md`, `notes/tested-variants.md`, `notes/CONTEXT_LEDGER.md`, `urls/`, `subdomains/`, `evidence/` | Reuse decision |
| 6 | Run `learning_engine.before_recon`; create or update `notes/MINDMAP.md` | Lessons, patterns, ordered skills, priority |
| 7 | Record `READY TO HUNT` and start immediately | No waiting for a perfect plan |

### 2.2 Phase 2 — DISCOVERY ↔ EXPLOIT (interleaved)

- Start hunting immediately. Discovery is minimum-viable input, not the mission.
- Spawn all five collection agents at `hunt_start`, fire-and-forget, at most 3 concurrently: `recon-agent`, `dorking-agent`, `understand-agent`, then `js-agent`, `fuzzing-agent`.
- Reuse the `understand-agent` live session; never re-login or re-register.
- Respect the WAF gate: `fuzzing-agent` waits for `recon-agent` WAF/CDN status.
- For every discovered endpoint: resolve skills → build the attack model → test directly → record the result.
- Update `notes/chain-board.md` after every test.
- 10–15 minutes with no signal → mark low-yield and pivot per `prioritization.md`.

### 2.3 Phase 3 — DEEP EXPLOIT (continuous)

| Step | Action |
| ---: | --- |
| 1 | Resolve skills for the surface with `scripts/skill_registry.py resolve --scenario "<surface>" --mode test --paths-only`. |
| 2 | Load every returned path; read and apply `memory/targets/<vuln>.md`. |
| 3 | Build the attack model: value at stake, authority decision, attacker-controlled inputs, proof, stop condition. |
| 4 | Climb the bypass ladder one variable at a time: identity/state, IDs/tenants, method/path, parser/content-type, headers, workflow, platform, encoding. |
| 5 | Response-diff every test: baseline vs attack, with a control; ignore jitter, cache, generic errors, and SPA shells. |
| 6 | Validate signals: FP-DB signature check → replay 2x → response-diff → FP gate. |
| 7 | On confirmation, update the chain board and `memory/CONTEXT_LEDGER.md`; on refutation, update `memory/FALSE_POSITIVE_DB.md`. |

### 2.4 Phase 4 — REPORT (gated)

- Run only when `[Master]` explicitly requests a report.
- Collect every `CONFIRMED` finding.
- Run the ten-question FP gate from `AGENTS.md` §7.2; any "NO" downgrades to LEAD.
- Apply `false-positive-analysis` (alias `false-positive-filter`).
- Apply `reporting-triage` (alias `evidence-validation-and-severity-calibration`).
- Rank by exploitability and real impact; write a structured summary in `notes/`.
- Write one finding per report, redact secrets, and follow the evidence standard.
- Call `learning_engine.after_triage` after every triage decision.

### 2.5 Phase mapping

| Runtime phase | `AGENTS.md` phase | `ORCHESTRATION.md` stage | Owner |
| --- | --- | --- | --- |
| Phase 1 — BOOT | Phase 0 — BOOT | BOOT | Orchestrator |
| Phase 2 — DISCOVERY ↔ EXPLOIT | Phases 1–2 — SURFACE DISCOVERY ↔ EXPLOIT | DISPATCH + SYNTHESIS + EXPLOIT | Five collection agents + orchestrator |
| Phase 3 — DEEP EXPLOIT | Continuation of Phases 1–2 | EXPLOIT (continuous) | Orchestrator |
| Phase 4 — REPORT | Phase 3 — REPORT | REPORT (gated) | Orchestrator |

---

## 3. When to debug structure

Load this file only when debugging the architecture. For normal hunting, use the
briefing and the runtime loader.

| Symptom | First file to check | Then |
| --- | --- | --- |
| Wrong skills load | [runtime/registry.json](../runtime/registry.json) | [scripts/skill_registry.py](../scripts/skill_registry.py), [references/skill-router.md](skill-router.md) |
| Boot gate fails | [scripts/runtime_preflight.py](../scripts/runtime_preflight.py) | `AGENTS.md` §2.3, `memory/` required files |
| Phase ownership is unclear | [runtime/opencode/ORCHESTRATION.md](../runtime/opencode/ORCHESTRATION.md) | `AGENTS.md` §9, `prioritization.md` §4 |
| Manifest is stale | [runtime/opencode/manifest.md](../runtime/opencode/manifest.md) | `python scripts/skill_registry.py manifest` |
| Skill path is missing | [references/VERIFICATION_CHECKLIST.md](VERIFICATION_CHECKLIST.md) | Record the gap in `notes/tested-variants.md` and `memory/CONTEXT_LEDGER.md`; fail closed |
| Reference is broken | [references/reference-map.md](reference-map.md) | Run the link check and fix the path or record the gap |
