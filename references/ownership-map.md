# Ownership Map — File Governance & Responsibility

| Field | Value |
| --- | --- |
| **Version** | `1.0` |
| **Last Updated** | `2026-11-28` |
| **Purpose** | Define who owns each file, what may change, and how shared knowledge is protected. |
| **Authority** | `AGENTS.md` wins every conflict. |

All paths are shown relative to the hunting root. From `references/`, prefix a
path with `../` to open it.

## Core principle

- **Shared files are immutable.** Treat constitution, prioritization, briefing, foundation rules, and memory as read-only reference. Shared knowledge subdirectories are append-only or pipeline-regenerated, not freely editable.
- **Runtime files are orchestration-only.** They route work, enforce gates, and describe agents; they do not duplicate shared knowledge.
- **No duplication.** Link to the canonical file instead of copying its rules into another document.
- **One owner per change.** A change to a shared file goes through its owner and the matching gate; a change to a runtime file is coordinated with the runtime owner.

---

## Table 1 — Shared knowledge (immutable, root level)

| File | Owner | Purpose | Modification policy |
| --- | --- | --- | --- |
| [agent-briefing.md](../agent-briefing.md) | Knowledge pipeline (`scripts/update.sh learn`) | Regenerated knowledge state; read first | Update only via `/update`; never hand-edit. |
| [AGENTS.md](../AGENTS.md) | Constitution owner | Supreme law: scope, safety, evidence, gates | DO NOT MODIFY without explicit owner instruction; every conflict resolves here. |
| [prioritization.md](../prioritization.md) | Signal-engine owner | P1–P4 scoring, promotion, demotion, reporting thresholds | DO NOT MODIFY; subordinate to `AGENTS.md`. |
| [skills/master-bugbounty-rules.md](../skills/master-bugbounty-rules.md) | Foundation owner | Runtime foundation rules loaded first | DO NOT MODIFY; reference only. |
| [.agents/skills/learning-engine-integration/SKILL.md](../.agents/skills/learning-engine-integration/SKILL.md) | Learning-engine owner | Five-hook integration contract loaded second | DO NOT MODIFY; reference only. |
| [runtime/opencode/loader.md](../runtime/opencode/loader.md) | Runtime owner | Boot sequence and on-demand skill activation | Reference only; coordinated runtime change. |
| [runtime/opencode/ORCHESTRATION.md](../runtime/opencode/ORCHESTRATION.md) | Runtime owner | Phase gates, ownership, routing, hard stops | Reference only; coordinated runtime change. |

---

## Table 2 — Shared knowledge subdirectories (append-only)

| Path | Owner | Purpose | Modification policy |
| --- | --- | --- | --- |
| `skills/` | Skill owners | Source playbooks mirrored by `.agents/skills/` | Append or update through a registry change plus tests; keep mirrors consistent. |
| `memory/methodology.md` | Learning pipeline | Operating loop and decision rules | Update via `/update`; preserve historical sections. |
| `memory/patterns.md` | Learning pipeline | Reusable cross-target patterns | Append or update only with evidence or repetition; `/update` regenerates generated sections. |
| `memory/report-lessons.md` | Learning pipeline | Distilled, sourced lessons | Append via `/update`; every entry needs provenance. |
| `memory/targets/` | Vulnerability-class owners | Per-class checklists | Append or update when a new class or lesson appears; preserve history. |
| `memory/FALSE_POSITIVE_DB.md` | Triage owner | Disproved findings and signatures | Append-only; never delete a signature; increment hit counts. |
| `memory/CONTEXT_LEDGER.md` | Orchestrator | Cross-session, per-target context | Append-only, pipe-delimited; never drop history. |
| `writeups/raw/` | Update pipeline | Ingested raw writeups | Append-only; never overwrite a conflicting raw writeup. |
| `writeups/processed/` | Update pipeline | Normalized, structured writeups | Regenerate from raw; no hand edits. |
| `writeups/index.md` | Update pipeline | Generated retrieval index | Regenerate only; never hand-edit. |
| `writeups/metadata/` | Update pipeline | Fetch, process, conflict, and reject metadata | Append or regenerate with the pipeline. |
| `learning_engine/` | Learning-engine owner | Hooks, scoring, SQLite memory, validation | Code change plus tests; coordinate schema and DB changes. |

---

## Table 3 — Runtime configuration (lightweight orchestration)

| Path | Owner | Purpose | Modification policy |
| --- | --- | --- | --- |
| [runtime/opencode/loader.md](../runtime/opencode/loader.md) | Runtime owner | OpenCode entry point | Orchestration-only; coordinated change. |
| [runtime/opencode/ORCHESTRATION.md](../runtime/opencode/ORCHESTRATION.md) | Runtime owner | Phase gates, ownership, routing, hard stops | Orchestration-only; keep consistent with `AGENTS.md` and `prioritization.md`. |
| [runtime/opencode/manifest.md](../runtime/opencode/manifest.md) | Generated output | Inventory of skills, agents, commands | Regenerate with `python3 scripts/skill_registry.py manifest`; never hand-edit. |
| `runtime/opencode/agents/*.md` | Runtime owner | Agent role contracts | Orchestration-only; coordinated change; keep the registry paths valid. |
| `.opencode/commands/*.md` | Command owner | Slash command entry points | Orchestration-only; coordinated change; keep the registry command paths valid. |
| [runtime/registry.json](../runtime/registry.json) | Registry owner | Canonical skills, aliases, routes, agents, commands | Change through registry review plus `scripts/skill_registry.py check` and tests. |
| [scripts/skill_registry.py](../scripts/skill_registry.py) | Registry owner | Deterministic scenario → skill resolver | Code change plus tests; never invent a skill to satisfy a surface. |
| [scripts/runtime_preflight.py](../scripts/runtime_preflight.py) | Runtime owner | Boot gate and bootstrap creator | Code change plus tests; never bypass a hard stop. |

---

## Table 4 — Target workspace

| Path | Owner | Purpose | Modification policy |
| --- | --- | --- | --- |
| `testing/<root-domain>/<subdomain>/` | Hunting agent | Per-target notes, requests, responses, evidence, reports | Per-target artifacts; no governance review needed; follow the 11-folder standard. |
| `testing/_template/` | Runtime owner | Layout reference | Do not treat as a target; do not hunt against it. |
| `testing/README.md` | Runtime owner | Workspace rules | Reference only; keep consistent with `AGENTS.md` §13. |

---

## Change protocol

1. **Shared knowledge:** do not edit. If a change is required, route it through the owner and the matching pipeline or constitution review.
2. **Runtime configuration:** make a coordinated change, then run `python3 scripts/skill_registry.py check`, `python3 -m pytest scripts -q`, and `bash scripts/update.sh all` twice.
3. **Generated files:** regenerate, never hand-edit. This includes `agent-briefing.md`, `writeups/index.md`, and `runtime/opencode/manifest.md`.
4. **Target workspace:** append per-target artifacts freely, but never place secrets, tokens, cookies, or customer data in shared or committed files.
5. **Conflict:** `AGENTS.md` wins. Record the decision and ask `[Master]` when a boundary is ambiguous.
