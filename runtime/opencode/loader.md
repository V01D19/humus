# OpenCode Runtime Loader

This file is the entry point for the OpenCode runtime. Read it first, then load:

1. `runtime/opencode/ORCHESTRATION.md` ([`ORCHESTRATION.md`](ORCHESTRATION.md))
   — phases, gates and delegation rules.
2. `runtime/opencode/manifest.md` ([`manifest.md`](manifest.md))
   — generated inventory of skills, agents and commands.
3. `runtime/registry.json` — canonical machine-readable contract.
4. `AGENTS.md` — the constitution and non-negotiable rules.

## Boot sequence

```
runtime_preflight.py  ->  skill_registry.py resolve  ->  load skill playbooks
        |                         |                            |
        v                         v                            v
  scope + tree             ordered skills              execute with evidence
        |                         |                            |
        +-------------------------+----------------------------+
                                  v
                    learning_engine hooks (5)
```

## Non-negotiable boot gates

- Preflight must return `ok: true`.
- The resolved skill list must start with `recon-methodology`.
- The session must have a target, root domain and explicit scope.
- Missing memory infrastructure is a hard stop.

## Loading rules

- Load the foundation skill and every resolved specialist skill in order.
- Do not load a skill whose path is missing; fail closed.
- Treat `manifest.md` as generated output, never as the source of truth.
- Treat `skills/<id>.md` as the only editable skill source. `.agents/skills/<id>/SKILL.md` is a generated runtime mirror covering the 21 registered skills and the 2 support skills. Run `python3 scripts/skill_registry.py sync` after editing a source; `check` fails on drift. The pre-commit hook and the `.opencode/plugins/skills-sync.ts` `file.edited` plugin automate it.
- Re-run resolution whenever the scenario or target changes.

## Failure behaviour

If any loader step fails, stop and report the failing gate. Do not improvise a
test, do not widen scope and do not continue with partial context.
