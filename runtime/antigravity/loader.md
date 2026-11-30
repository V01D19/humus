# Antigravity Loader

Antigravity uses the same registry contract as OpenCode, with a thinner runtime.

## Boot sequence

1. Read `runtime/registry.json` (canonical).
2. Read `runtime/antigravity/manifest.md` (generated view).
3. Run `scripts/runtime_preflight.py` with the requested mode and scope.
4. Resolve the scenario with `scripts/skill_registry.py resolve`.
5. Load the foundation skill, then each resolved specialist skill.

## Differences from OpenCode

- No interactive command layer; commands map to direct script invocations.
- Agent roles are advisory; a single executor may perform multiple roles, but the
  phase gates and hard stops still apply.
- The learning engine hooks are mandatory at the same phase boundaries.

## Hard stops

- Preflight failure.
- Missing skill path.
- Scope or authorization ambiguity.
- Missing memory infrastructure.

## Manifest

The Antigravity manifest is generated from the same registry. Regenerate it with:

```bash
python3 scripts/skill_registry.py manifest
```
