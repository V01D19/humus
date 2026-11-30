---
description: Write a Bugcrowd-ready report from confirmed bug evidence
agent: build
---

# /report — Bugcrowd-Ready Report From Confirmed Evidence

Target or notes:
$ARGUMENTS

## Mandates

- Follow `AGENTS.md` and `prioritization.md` in full.
- Load the boot foundation files first: `skills/master-bugbounty-rules.md` and `.agents/skills/learning-engine-integration/SKILL.md` (not registry-indexed).
- Use these registered skills: `reporting-triage` and `false-positive-analysis`.
- For a Bugcrowd or red-team program, apply `reporting-triage` plus the program's own template.
- Browser mandate: use `chrome-devtools-mcp` and Chrome DevTools TOGETHER when re-verifying browser reproduction; never one without the other.

## Common Contract

1. Read `agent-briefing.md` first.
2. Verify `python3 scripts/skill_registry.py check`.
3. Run `scripts/runtime_preflight.py` with `--mode report`; stop on any gate failure.
4. Resolve the finding class and load every returned skill.
5. Enforce the artifact path rule; never write to the project root.
6. Run the COMPLETE FP gate from `AGENTS.md` §7 before writing a single line.

## Scope Lock

- Report only findings that map to an allowed scope pattern; record the scope citation for every claim.
- Out-of-scope evidence is context only and never appears in a report.
- Do not re-test or widen scope while writing; return to `/hunt` for any missing proof.

## Artifact Path Rule

- Reports go under `testing/<root-domain>/reports/` or `testing/<root-domain>/<subdomain>/reports/`.
- Supporting files go in `evidence/`, `requests/`, `responses/`, and `screenshots/` under the same target tree.
- Never write to the project root. `logs/` is for runtime logs only.
- Redact secrets, cookies, tokens, and customer data from every attached file.

## Required Startup

1. Run the report preflight gate:

```bash
python3 scripts/runtime_preflight.py \
  --target "<exact target>" --root-domain "<root>" \
  --scope "<scope-patterns>" \
  --scenario "<validated report finding>" --mode report \
  --workspace "$PWD" --ensure-session
```

`$PWD` is the repository root. Stop if `ok` is not true.

2. Resolve the report skills:

```bash
python3 scripts/skill_registry.py resolve \
  --scenario "validated report <finding class>" --mode report --paths-only
```

3. Load every returned skill from `skills/<skill>.md` and `.agents/skills/<skill>/SKILL.md`.
4. Run the COMPLETE FP gate from `AGENTS.md` §7: signature hash, ten-question checklist, and findings-strength verification.
5. Confirm the finding is in the REPORTABLE state with raw evidence: baseline and modified request/response, account/role/tenant context, timestamps, and a reproducible chain.
6. Read `memory/report-lessons.md` and the closest `memory/targets/<vuln>.md` checklist before choosing severity wording.

Only REPORTABLE-state findings with raw evidence may be rendered. A REPORTABLE state means eligible, not submitted.

## Writing Rules

- Write only when the evidence is sufficient. If it is weak, output a `Not ready to report` section instead of a report.
- In that section, list exactly what proof is missing and the safest next validation step.
- Never claim data breach, account takeover, RCE, admin access, or cross-tenant impact unless the evidence proves it.
- Never inflate severity. Calibrate against `prioritization.md` and state the assumption behind any conditional severity.
- One finding per report. Do not bundle unrelated weaknesses.
- Use the raw HTTP pair as primary proof; screenshots support only.
- Quote only the minimum sensitive data needed, and redact the rest.

## Workflow

1. Load the confirmed finding and its evidence index.
2. Re-verify reproduction 2x from a clean session; stop if it does not reproduce.
3. Run the FP gate and record the answers in `notes/`.
4. Map the exploit chain from attacker input to crossed boundary to impact.
5. Choose severity and write the justification from `prioritization.md`.
6. Write reproduction steps as numbered actions with exact raw requests.
7. Attach evidence paths and a minimal proof of concept.
8. Write remediation and state the limitations honestly.
9. Add triager notes covering preconditions, affected roles, and what was not tested.
10. Save the report under the target `reports/` folder and record submission state in `notes/`.

## Output Structure

1. Title.
2. Affected asset.
3. Severity with justification.
4. Impact statement.
5. Reproduction steps with raw requests.
6. Evidence paths.
7. Remediation.
8. Limitations.
9. Triager notes.
