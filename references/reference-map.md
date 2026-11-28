# Reference Map — Cross-File Dependencies & Routing

| Field | Value |
| --- | --- |
| **Version** | `1.0` |
| **Last Updated** | `2026-11-28` |
| **Purpose** | Show how the support documents, constitution, registry, runtime, memory, and commands depend on each other. |
| **Authority** | `AGENTS.md` wins every conflict. `runtime/registry.json` and `scripts/skill_registry.py` are the skill hub. |

## Reference conventions

| Form | Meaning |
| --- | --- |
| `../FILE.md` | Project root, one directory above `references/`. |
| `FILE.md` | Same directory (`references/`). |
| `../` | Up one directory. |
| `runtime/...`, `scripts/...`, `skills/...` | Root-relative paths shown for readability; from `references/`, prefix with `../` to open. |
| `*` in a code span | A glob or placeholder, not a literal link. |

> **Wiring note.** `agent-briefing.md` is generated and `AGENTS.md` is immutable.
> They refer to the skill router, foundations, and gates conceptually; this
> `references/` layer supplies the concrete paths. Do not hand-edit either file to
> add links. Update the generator or the owning source instead.

---

## File cross-reference matrix

| File | Purpose | Referenced by | References to |
| --- | --- | --- | --- |
| [agent-briefing.md](../agent-briefing.md) | Regenerated knowledge state; read first at session start | `AGENTS.md` §2.1; `runtime/opencode/ORCHESTRATION.md` §5; `runtime/opencode/manifest.md` §4; `.opencode/commands/understand.md`; `.opencode/commands/update.md`; `references/MASTER_CONFIG.md`; `references/CONFIG_INDEX.md` | `AGENTS.md`, `prioritization.md`, `runtime/opencode/loader.md`, `runtime/opencode/ORCHESTRATION.md`, `runtime/registry.json`, `learning_engine/`, `memory/`, `writeups/`, `.opencode/commands/*.md` |
| [AGENTS.md](../AGENTS.md) | Supreme constitution: scope, safety, evidence, gates, workflow | Every runtime file, command, skill, script, and reference; `prioritization.md` §Authority; `agent-briefing.md` §4; `runtime/opencode/loader.md`; `runtime/opencode/ORCHESTRATION.md` §Authority; `runtime/opencode/manifest.md` §Authority | `prioritization.md`, `agent-briefing.md`, `runtime/registry.json`, `runtime/opencode/loader.md`, `runtime/opencode/ORCHESTRATION.md`, `runtime/opencode/manifest.md`, `runtime/opencode/agents/*.md`, `scripts/skill_registry.py`, `scripts/runtime_preflight.py`, `learning_engine/`, `memory/`, `writeups/`, `.opencode/commands/*.md`, `testing/<root-domain>/<subdomain>/` |
| [prioritization.md](../prioritization.md) | P1–P4 signal engine, promotion/demotion, reporting thresholds | `AGENTS.md` §2.1 and §7.4; `agent-briefing.md` §4; `runtime/opencode/ORCHESTRATION.md` §5; `runtime/opencode/manifest.md` §3; `references/MASTER_CONFIG.md`; `references/CONFIG_INDEX.md`; `references/VERIFICATION_CHECKLIST.md` | `AGENTS.md`, `runtime/registry.json`, `scripts/skill_registry.py`, `learning_engine/`, `memory/FALSE_POSITIVE_DB.md`, `memory/report-lessons.md`, `memory/patterns.md`, `memory/methodology.md`, `memory/targets/<vuln>.md`, `memory/CONTEXT_LEDGER.md`, `writeups/`, `testing/<root-domain>/<subdomain>/` |
| [runtime/opencode/ORCHESTRATION.md](../runtime/opencode/ORCHESTRATION.md) | Phase gates, ownership, routing, sub-agent contract, hard stops | [runtime/opencode/loader.md](../runtime/opencode/loader.md); [runtime/opencode/manifest.md](../runtime/opencode/manifest.md); `agent-briefing.md` §4; `references/MASTER_CONFIG.md`; `references/CONFIG_INDEX.md`; `runtime/opencode/agents/*.md` | `AGENTS.md`, `prioritization.md`, `agent-briefing.md`, `runtime/registry.json`, `runtime/opencode/loader.md`, `runtime/opencode/manifest.md`, `runtime/opencode/agents/*.md`, `scripts/skill_registry.py`, `scripts/runtime_preflight.py`, `learning_engine/`, `memory/`, `testing/<root-domain>/<subdomain>/` |
| [runtime/opencode/loader.md](../runtime/opencode/loader.md) | OpenCode runtime entry point and boot gate sequence | `AGENTS.md` §2.1; `agent-briefing.md` §4; `runtime/opencode/manifest.md`; `references/MASTER_CONFIG.md`; `references/CONFIG_INDEX.md` | `runtime/opencode/ORCHESTRATION.md`, `runtime/opencode/manifest.md`, `runtime/registry.json`, `AGENTS.md`, `scripts/runtime_preflight.py`, `scripts/skill_registry.py`, `learning_engine/` |
| [runtime/opencode/manifest.md](../runtime/opencode/manifest.md) | Generated inventory and compatibility view; never the source of truth | `runtime/opencode/loader.md`; `AGENTS.md` §2.1; `agent-briefing.md` §4; `references/MASTER_CONFIG.md`; `references/CONFIG_INDEX.md` | `runtime/registry.json`, `runtime/opencode/ORCHESTRATION.md`, `runtime/opencode/loader.md`, `AGENTS.md`, `prioritization.md`, `skills/<skill>.md`, `.agents/skills/<skill>/SKILL.md`, `runtime/opencode/agents/*.md`, `scripts/skill_registry.py`, `memory/`, `writeups/`, `testing/<root-domain>/<subdomain>/` |
| [references/skill-router.md](skill-router.md) | Human-readable trigger map by attack surface | `agent-briefing.md` §4 ("the skill router"); `references/MASTER_CONFIG.md`; `references/CONFIG_INDEX.md`; `references/VERIFICATION_CHECKLIST.md`; `references/reference-map.md` | `runtime/registry.json`, `scripts/skill_registry.py`, `skills/<skill>.md`, `.agents/skills/<skill>/SKILL.md`, `memory/targets/<vuln>.md`, `AGENTS.md`, `prioritization.md`, `runtime/opencode/manifest.md` |
| [runtime/registry.json](../runtime/registry.json) | Canonical machine-readable skills, aliases, routes, agents, commands | `scripts/skill_registry.py`; `scripts/runtime_preflight.py`; `runtime/opencode/loader.md`; `runtime/opencode/manifest.md`; `runtime/opencode/ORCHESTRATION.md`; `AGENTS.md`; `prioritization.md`; `agent-briefing.md`; `references/skill-router.md`; `references/CONFIG_INDEX.md` | `skills/<skill>.md`, `.agents/skills/<skill>/SKILL.md`, `runtime/opencode/agents/*.md`, `.opencode/commands/*.md` (as path contracts) |
| [scripts/skill_registry.py](../scripts/skill_registry.py) | Deterministic scenario → ordered skill resolver; registry validator | `AGENTS.md` §4.1 and §15.8; `prioritization.md` §3.2; `runtime/opencode/ORCHESTRATION.md` §3 and §5; `runtime/opencode/manifest.md` §7; `runtime/opencode/loader.md`; `agent-briefing.md` §5; `references/skill-router.md`; `references/CONFIG_INDEX.md` | `runtime/registry.json`, `runtime/opencode/manifest.md`, `skills/<skill>.md`, `.agents/skills/<skill>/SKILL.md` |
| [scripts/runtime_preflight.py](../scripts/runtime_preflight.py) | Boot gate, scope validation, testing tree, session bootstrap | `AGENTS.md` §2.3; `runtime/opencode/ORCHESTRATION.md` §5; `runtime/opencode/manifest.md` §4; `runtime/opencode/loader.md`; `agent-briefing.md` §4; `references/MASTER_CONFIG.md`; `references/CONFIG_INDEX.md`; `references/VERIFICATION_CHECKLIST.md` | `memory/report-lessons.md`, `memory/patterns.md`, `memory/methodology.md`, `memory/FALSE_POSITIVE_DB.md`, `memory/CONTEXT_LEDGER.md`, `testing/<root-domain>/<subdomain>/`, `logs/`, `scripts/skill_registry.py`, `runtime/registry.json` |
| [skills/master-bugbounty-rules.md](../skills/master-bugbounty-rules.md) | Runtime foundation rules; load first | `runtime/opencode/manifest.md` §3, §4, §7; `agent-briefing.md` §4 ("master rules"); `references/skill-router.md`; `references/MASTER_CONFIG.md`; `references/CONFIG_INDEX.md` | `AGENTS.md`, `prioritization.md`, `runtime/registry.json`, `learning_engine/`, `memory/` |
| [.agents/skills/learning-engine-integration/SKILL.md](../.agents/skills/learning-engine-integration/SKILL.md) | Five-hook integration contract; load second | `runtime/opencode/manifest.md` §3, §4, §7; `agent-briefing.md` §4; `references/skill-router.md`; `references/MASTER_CONFIG.md`; `references/CONFIG_INDEX.md` | `learning_engine/engine.py`, `learning_engine/VALIDATION.md`, `AGENTS.md` §2.4 and §11, `prioritization.md` §3.4, `memory/` |
| `memory/*` | Lessons, patterns, methodology, false positives, context ledger, target checklists | `AGENTS.md` §11 and §13; `prioritization.md` §11 and §12; `runtime/opencode/ORCHESTRATION.md` §5 and §10; `runtime/opencode/manifest.md` §8; `agent-briefing.md` §11 and §12; `references/skill-router.md`; `references/CONFIG_INDEX.md`; `references/VERIFICATION_CHECKLIST.md` | `writeups/processed/`, `learning_engine/`, `testing/<root-domain>/<subdomain>/notes/`, `agent-briefing.md` |
| `writeups/*` | Raw corpus, processed entries, generated index, metadata | `AGENTS.md` §11.4; `prioritization.md` §1.4 and §11; `runtime/opencode/ORCHESTRATION.md` §5; `runtime/opencode/manifest.md` §8; `agent-briefing.md` §12; `references/CONFIG_INDEX.md` | `memory/report-lessons.md`, `memory/patterns.md`, `memory/methodology.md`, `agent-briefing.md`, `writeups/index.md` |
| `.opencode/commands/*.md` | Slash command entry points | `AGENTS.md` Repository Contract; `runtime/registry.json` `commands`; `runtime/opencode/manifest.md` §2.1; `references/CONFIG_INDEX.md` | `AGENTS.md`, `prioritization.md`, `agent-briefing.md`, `scripts/runtime_preflight.py`, `scripts/skill_registry.py`, `runtime/opencode/*`, `memory/`, `testing/<root-domain>/<subdomain>/` |
| [runtime/AGENT_SKILL_ACTIVATION.md](../runtime/AGENT_SKILL_ACTIVATION.md) | On-demand skill activation rules | `references/MASTER_CONFIG.md`; `references/CONFIG_INDEX.md`; `references/VERIFICATION_CHECKLIST.md` | `runtime/registry.json`, `scripts/skill_registry.py`, `skills/<skill>.md`, `.agents/skills/<skill>/SKILL.md`, `AGENTS.md` §4, `prioritization.md` §3 |
| [runtime/AGENT_INIT_TEMPLATE.md](../runtime/AGENT_INIT_TEMPLATE.md) | On-demand session initialization template | `references/MASTER_CONFIG.md`; `references/CONFIG_INDEX.md`; `references/VERIFICATION_CHECKLIST.md` | `agent-briefing.md`, `AGENTS.md` §2, `scripts/runtime_preflight.py`, `scripts/skill_registry.py`, `testing/<root-domain>/<subdomain>/` |
| [references/MASTER_CONFIG.md](MASTER_CONFIG.md) | Complete system overview and load order | `references/CONFIG_INDEX.md`; `references/VERIFICATION_CHECKLIST.md`; `references/reference-map.md` | `agent-briefing.md`, `AGENTS.md`, `prioritization.md`, `runtime/AGENT_SKILL_ACTIVATION.md`, `runtime/AGENT_INIT_TEMPLATE.md`, `references/VERIFICATION_CHECKLIST.md`, `runtime/opencode/*`, `runtime/registry.json`, `scripts/*`, `learning_engine/`, `memory/`, `writeups/`, `testing/` |
| [references/CONFIG_INDEX.md](CONFIG_INDEX.md) | Short runtime map | `references/MASTER_CONFIG.md`; `references/reference-map.md` | `agent-briefing.md`, `AGENTS.md`, `runtime/opencode/*`, `prioritization.md`, `runtime/registry.json`, `runtime/AGENT_SKILL_ACTIVATION.md`, `runtime/AGENT_INIT_TEMPLATE.md`, `references/VERIFICATION_CHECKLIST.md`, `scripts/*`, `memory/`, `writeups/`, `.opencode/commands/*.md` |
| [references/VERIFICATION_CHECKLIST.md](VERIFICATION_CHECKLIST.md) | Readiness audit and current status | `references/MASTER_CONFIG.md`; `references/CONFIG_INDEX.md`; `references/reference-map.md` | `runtime/registry.json`, `scripts/skill_registry.py`, `scripts/runtime_preflight.py`, `agent-briefing.md`, `AGENTS.md`, `prioritization.md`, `learning_engine/`, `memory/`, `writeups/`, `testing/` |
| [references/ownership-map.md](ownership-map.md) | File governance and responsibility | `references/MASTER_CONFIG.md`; `references/CONFIG_INDEX.md`; `references/reference-map.md` | `AGENTS.md`, `prioritization.md`, `agent-briefing.md`, `skills/`, `memory/`, `writeups/`, `learning_engine/`, `runtime/opencode/*`, `.opencode/commands/*.md`, `testing/` |

---

## Dependency note

The resolver and registry are the hub:

```text
runtime/registry.json
        │
        ▼
scripts/skill_registry.py  ──►  skills/<skill>.md
        │                         .agents/skills/<skill>/SKILL.md
        ▼
runtime/opencode/{loader,ORCHESTRATION,manifest}.md
        │
        ▼
agent-briefing.md ──► AGENTS.md ──► prioritization.md
        │
        ▼
memory/ + writeups/ + learning_engine/ + testing/<root-domain>/<subdomain>/
```

Every reference must resolve to an existing path. Run a link check from the
hunting root and report every broken reference. Do not silently keep a broken
path; fix it or record the gap in `testing/<root-domain>/<subdomain>/notes/tested-variants.md`
and `memory/CONTEXT_LEDGER.md`.

### Link check

Run:

```bash
cd hunting
python - <<'PY'
import re
from pathlib import Path

root = Path.cwd()
refs = sorted((root / "references").glob("*.md"))
missing = []
checked = 0
for doc in refs:
    text = doc.read_text(encoding="utf-8")
    for target in re.findall(r"\[[^\]]*\]\(([^)]+)\)", text):
        if target.startswith(("http://", "https://", "#", "mailto:")):
            continue
        if any(ch in target for ch in "*<>"):
            continue
        checked += 1
        path = (doc.parent / target).resolve()
        if not path.exists():
            missing.append((str(doc.relative_to(root)), target))
print(f"checked: {checked}")
print(f"missing: {len(missing)}")
for doc, target in missing:
    print(f"  {doc} -> {target}")
PY
```

**Result (2026-11-28):** `checked: 82` links; `missing: 18` link occurrences
across **4 unique paths**. Run the command above after any structural change and
update this table.

| Status | Path | Action |
| --- | --- | --- |
| MISSING | `skills/master-bugbounty-rules.md` | Create the foundation rule file or record the gap; do not substitute an unregistered skill. |
| MISSING | `.agents/skills/learning-engine-integration/SKILL.md` | Create the five-hook integration skill or record the gap. |
| MISSING | `runtime/AGENT_SKILL_ACTIVATION.md` | Create the on-demand activation doc or record the gap. |
| MISSING | `runtime/AGENT_INIT_TEMPLATE.md` | Create the on-demand init template or record the gap. |

> These four paths are required by the runtime and this reference layer but are
> absent from the current tree. The docs reference them because the runtime
> contract requires them. Until they exist, the readiness status is conditional:
> fail closed and record the gap in
> `testing/<root-domain>/<subdomain>/notes/tested-variants.md` and
> `memory/CONTEXT_LEDGER.md` before a live hunt. Do not invent a substitute
> skill ID or path.
