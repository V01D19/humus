---
description: Full intelligence update - fetch, process, index, and learn from write-ups
agent: build
---

# /update — Full Intelligence Pipeline

Target or notes:
$ARGUMENTS

## Mandates

- Follow `AGENTS.md` and `prioritization.md` in full.
- Read `agent-briefing.md`, then load `skills/master-bugbounty-rules.md` and `.agents/skills/learning-engine-integration/SKILL.md`.
- Keep the pipeline offline and idempotent. Never overwrite a conflicting raw write-up.
- No browser step: this command makes no target requests. The browser mandate does not apply.

## Common Contract

1. Read `agent-briefing.md` first.
2. Verify `python3 scripts/skill_registry.py check`.
3. Run `scripts/runtime_preflight.py` with `--mode update`.
4. Resolve the update scenario and load every returned skill.
5. Enforce artifact paths; never write to the project root.
6. Apply the FP gate before any claim: a lesson or pattern requires a processed write-up as evidence. Never promote an unbacked claim.

## Scope Lock

- This command is offline. It makes no target requests and never scans or fetches a live host.
- Scope is the local workspace: `writeups/`, `memory/`, and `agent-briefing.md` only.
- Use `--workspace-only` so the preflight validates the workspace and memory infrastructure without creating a fake target tree.

## Artifact Path Rule

- Write only inside `writeups/` (`raw/`, `processed/`, `index.md`), `memory/` (`report-lessons.md`, `patterns.md`, `methodology.md`, `targets/<vuln>.md`), and `agent-briefing.md`.
- New raw write-ups go to `writeups/raw/<source>/<topic>_<timestamp>.md`; processed entries are written as `writeups/processed/<slug>.md` and `<slug>.json`, where `<slug>` is the slugified raw path.
- Never write to the project root. `logs/` is for runtime logs only.

## Required Startup

1. Read `agent-briefing.md`.
2. Verify `python3 scripts/skill_registry.py check`.
3. Run the offline preflight gate. Update has no live target, so validate the workspace only and create no target tree:

```bash
python3 scripts/runtime_preflight.py --mode update --workspace "$PWD" --workspace-only
```

4. Resolve with:

```bash
python3 scripts/skill_registry.py resolve \
  --scenario "write-up intelligence update" --mode update --paths-only
```

5. Load every returned skill from `skills/<skill>.md` and `.agents/skills/<skill>/SKILL.md`.

## Pipeline

Run `bash scripts/update.sh all` or the equivalent stages autonomously, in this order.

### a. Fetch

1. Read the configured public sources.
2. Fetch new write-ups into `writeups/raw/` organized by source: `github/`, `hackerone/`, `medium/`, `yeswehack/`, `bugboard/`, `projectzero/`, `vickieli/`, `nahamsec/`, `cobalt/`, `cloudflare/`, and any other configured source.
3. Save each new write-up as `writeups/raw/<source>/<topic>_<timestamp>.md`.
4. Never overwrite an existing raw file; skip and record the conflict.

### b. Process

1. Convert raw write-ups into structured files under `writeups/processed/`.
2. Require `title`, `source`, and `vuln_class`; skip malformed input and record it.
3. Apply triple-layer deduplication, first file wins:
   - exact source URL;
   - normalized title;
   - SHA256 content hash of the first 300 body characters.
4. Record every skip reason in `writeups/metadata/processed.json` (`skipped`) and every malformed input in `rejects.json`; never drop input silently.
5. Process recursively under `writeups/raw/`, but never ingest `writeups/raw/conflicts/`.

### c. Index

1. Rebuild `writeups/index.md` as a table.
2. Generated columns are: `#`, Title, Class, Date, Entry point, Tags, Source, Entry. Treat `scripts/index.py` as authoritative; if the schema changes, record the delta in `notes/` and keep the generated file authoritative.
3. Do not hand-edit generated output. If `scripts/update.sh index` emits a different schema, record the delta in `notes/` and keep the generated file authoritative.

### d. Extract Lessons

1. Extract durable lessons into `memory/report-lessons.md`.
2. Attach the source write-up to every lesson.
3. Reject lessons with no source.

### e. Update Methodology and Patterns

1. Update `memory/methodology.md` with new techniques.
2. Update `memory/patterns.md` with recurring signals and FP traps.
3. Preserve existing human-authored sections; replace only generated blocks.

### f. Refresh Target Checklists

1. Count vulnerability types across processed write-ups.
2. Generate or refresh `memory/targets/<vuln>.md` only for types appearing 3+ times.
3. Leave existing checklists for lower-frequency types untouched.

### g. Refresh the Briefing

1. Update the timestamp and knowledge count through `scripts/update.sh learn`; never hand-edit generated output.
2. Preserve every static section; never overwrite the file wholesale. Static sections stay intact.
3. Confirm the write-up count matches `writeups/index.md`.

## After the Pipeline

1. Run the learning-engine audit in report-only mode when present. If `--report-only` is unsupported, run the default audit, which is read-only unless `--seed` is passed:

```bash
python3 learning_engine/scripts/audit_learning_engine.py --report-only
```

2. Re-read `agent-briefing.md` and confirm the timestamp and counts.
3. Record the update summary in the session notes under `notes/`.

## Output Structure

1. Fetch status and sources queried.
2. New write-ups per source.
3. Processing status: new, skipped, errors.
4. Index total.
5. Memory files updated.
6. Top vulnerability categories.
7. Briefing timestamp confirmation.
