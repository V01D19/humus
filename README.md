# Hunting Runtime

A gated bug-bounty workspace: deterministic skill routing, an offline writeup
pipeline, and a SQLite learning engine that turns every session into reusable
knowledge.

## Quick start

```bash
cd hunting

# 1. Validate the registry contract
python scripts/skill_registry.py check

# 2. Boot an authorized session (creates testing/<root>/<sub>/)
python scripts/runtime_preflight.py \
  --mode hunt --target app.example.com \
  --root-domain example.com --scope example.com,*.example.com

# 3. Resolve the scenario to ordered skills
python scripts/skill_registry.py resolve "blind sql injection in login"

# 4. Run the offline learning pipeline (idempotent)
bash scripts/update.sh all

# Optional: fetch only, offline sample mode (default) or live URL sources
bash scripts/update.sh fetch --offline
bash scripts/update.sh fetch --live   # only after configuring real sources

# 5. Audit the learning database
python learning_engine/scripts/audit_learning_engine.py --seed
```

## Structure

| Path | Purpose |
| --- | --- |
| `AGENTS.md` | constitution and hard stops |
| `prioritization.md` | P1–P4 framework |
| `agent-briefing.md` | regenerated knowledge state |
| `runtime/registry.json` | canonical skills, aliases, routes, agents, commands |
| `runtime/opencode/` | loader, orchestration, manifest, agent roles |
| `runtime/antigravity/` | thin runtime loader and manifest |
| `skills/` + `.agents/skills/` | source playbooks + active runtime copies |
| `scripts/` | registry, preflight, offline pipeline |
| `learning_engine/` | SQLite memory and five hooks |
| `memory/` | lessons, patterns, methodology, FP DB, target checklists |
| `writeups/` | raw corpus, processed entries, index, configurable `sources.json` |
| `.opencode/commands/` | slash commands |
| `testing/` | per-target evidence trees (created by preflight) |
| `wordlist/` | scoped payload lists |
| `logs/` | run logs (never secrets) |

## Five learning hooks

```python
from learning_engine import Engine

with Engine() as engine:
    engine.seed_patterns()
    engine.before_recon({"target": "app.example.com", "vuln_classes": ["sqli"]})
    engine.during_testing([{"id": "s1", "vuln_class": "sqli", "signal": "sql_boolean_differential"}])
    engine.after_finding({...})
    engine.after_triage("F-001", "confirmed", "true-positive")
    engine.before_summary()
```

## Test

```bash
python -m pytest scripts -v
```

52 tests cover the registry, runtime gates, learning engine, structured writeup
pipeline, configurable offline/live sources and idempotent regeneration.

## Environment

- `HUNTING_ROOT` — run the pipeline against an isolated workspace.
- `LEARNING_ENGINE_DB` — override the SQLite database path.
- `LEARNING_SIGNALS` — override `learning_engine/scoring/signals.json`.
- `LEARNING_MEMORY_DIR` — override the human-readable memory directory.
- `HUNTING_FETCH_MODE` — `offline` (default), `sample`, or `live` for the fetch stage.
- `HUNTING_FETCH_CONFIG` — override `writeups/sources.json`.
