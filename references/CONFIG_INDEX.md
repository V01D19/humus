# Config Index — Lightweight Runtime Map

| Field | Value |
| --- | --- |
| **Version** | `1.0` |
| **Last Updated** | `2026-11-28` |
| **Purpose** | Give a short runtime map: what loads, where skills come from, what guides knowledge, and where commands enter. |
| **Authority** | `AGENTS.md` wins. `runtime/registry.json` + `scripts/skill_registry.py` are the skill source of truth. |

All paths are shown relative to the hunting root. From `references/`, prefix a
path with `../` to open it.

## Runtime load order

1. [agent-briefing.md](../agent-briefing.md) — read first; current knowledge state.
2. [AGENTS.md](../AGENTS.md) — constitution, scope, safety, gates.
3. [runtime/opencode/loader.md](../runtime/opencode/loader.md) → [runtime/opencode/manifest.md](../runtime/opencode/manifest.md) — runtime entry and generated inventory.
4. [prioritization.md](../prioritization.md) — P1–P4 signal engine.
5. [runtime/registry.json](../runtime/registry.json) — canonical skills, aliases, routes, agents, commands.
6. [runtime/opencode/ORCHESTRATION.md](../runtime/opencode/ORCHESTRATION.md) — load at the first phase gate, not during bulk boot.
7. [runtime/AGENT_SKILL_ACTIVATION.md](../runtime/AGENT_SKILL_ACTIVATION.md) and [runtime/AGENT_INIT_TEMPLATE.md](../runtime/AGENT_INIT_TEMPLATE.md) — on demand.
8. [references/VERIFICATION_CHECKLIST.md](VERIFICATION_CHECKLIST.md) — readiness audit before a supervised hunt.

## Active skill sources

| Source | Path | Use |
| --- | --- | --- |
| Source mirrors | `skills/<skill>.md` | Readable playbooks; load on demand. |
| Runtime copies | `.agents/skills/<skill>/SKILL.md` | Active copies used by agents; load on demand. |
| Resolver | [scripts/skill_registry.py](../scripts/skill_registry.py) | Run before every test; load every returned path. |
| Foundation rules | [skills/master-bugbounty-rules.md](../skills/master-bugbounty-rules.md) | Load first. |
| Learning integration | [.agents/skills/learning-engine-integration/SKILL.md](../.agents/skills/learning-engine-integration/SKILL.md) | Load second. |
| Registry foundation | [skills/recon-methodology.md](../skills/recon-methodology.md) | Resolver always returns it first. |

## Knowledge sources

| Priority | Source | Rule |
| ---: | --- | --- |
| 1 | `memory/targets/<vuln>.md` | Read and apply the class checklist before testing. |
| 2 | [memory/report-lessons.md](../memory/report-lessons.md) | Read before treating processed reports as guidance. |
| 3 | [memory/patterns.md](../memory/patterns.md) | Use patterns to guide the next test; require evidence or repetition before updating. |
| 4 | [memory/methodology.md](../memory/methodology.md) | Use the operating loop and decision rules. |
| 5 | [writeups/index.md](../writeups/index.md) | Retrieval only; generated, never hand-edited. |
| 6 | `writeups/processed/` | Read the best matches found through the index. |
| 7 | Base training | Last resort; never skip a local memory file. |

## Command and agent entry points

| Entry point | Path | Purpose |
| --- | --- | --- |
| Slash commands | `.opencode/commands/*.md` | `hunt`, `recon`, `scan`, `dorking`, `understand`, `report`, `update`, `mindmap` |
| Orchestrator contract | [runtime/opencode/agents/orchestrator.md](../runtime/opencode/agents/orchestrator.md) | Session ownership and hard stops |
| Collection agents | `runtime/opencode/agents/*-agent.md` | `recon-agent`, `dorking-agent`, `js-agent`, `fuzzing-agent`, `understand-agent` |
| Update pipeline | `bash scripts/update.sh all` | Fetch → process → index → learn → rebuild briefing |
| Browser config | [.opencode.json](../.opencode.json) | Chrome DevTools MCP for actions and visibility |
| Boot gate | [scripts/runtime_preflight.py](../scripts/runtime_preflight.py) | Scope validation, tree creation, bootstrap |

## Guardrails in one line

- **Scope:** every request maps to an approved host, path, protocol, and port; never drift to a host that merely resolves to the target.
- **Target stickiness:** exhaust primary scope before any pivot; document all four exhaustion conditions and the "why low-yield" note.
- **Skill gate:** run the resolver before every test, load every returned path, and record every deferral with a reason.
- **Learning gate:** call `before_recon` before testing; never test without recalled context.
- **Evidence gate:** baseline + attack + control + account context; response-diff before claiming a signal.
- **Reporting gate:** no PoC or report until `[Master]` explicitly asks.

## Target workspace rule

- One tree per target: `testing/<root-domain>/<subdomain>/`.
- Use `_root` when the target equals the root domain.
- Use the 11 standard folders: `notes`, `requests`, `responses`, `screenshots`, `scripts`, `scans`, `wordlists`, `urls`, `subdomains`, `evidence`, `reports`.
- Never write artifacts in the project root; never create ad-hoc folders outside the standard set.

## Current status

**Current Status: Ready for supervised autonomous hunting**

> Conditional on the link check in [references/reference-map.md](reference-map.md)
> showing zero broken foundation references. If a foundation path is missing,
> record the gap and fail closed before the first live request.
