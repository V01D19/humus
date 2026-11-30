# Verification Checklist — Audit & Readiness

| Field | Value |
| --- | --- |
| **Version** | `1.0` |
| **Last Updated** | `2026-11-28` |
| **Purpose** | Verify that the skill layer, boot rules, learning pipeline, and reporting gates are ready before a supervised hunt. |
| **Authority** | `AGENTS.md` wins every conflict. `runtime/registry.json` and `scripts/skill_registry.py` are the skill source of truth. |

> **How to verify.** Mark each box only after checking the live repository. A
> failed box is a hard stop: record the gap in
> `testing/<root-domain>/<subdomain>/notes/tested-variants.md` and
> `memory/CONTEXT_LEDGER.md`, then fix it or ask `[Master]`. Never improvise a
> substitute skill or skip a gate.

All paths are shown relative to the hunting root. From `references/`, prefix a
path with `../` to open it.

---

## 1. Skill coverage

- [ ] `skills/<skill>.md` mirrors exist for every skill in `runtime/registry.json`.
- [ ] `.agents/skills/<skill>/SKILL.md` active folders exist for every skill in `runtime/registry.json`.
- [ ] `master-bugbounty-rules` loads first from `skills/master-bugbounty-rules.md`; a runtime copy exists at `.agents/skills/master-bugbounty-rules/SKILL.md` when present.
- [ ] `learning-engine-integration` loads second from `.agents/skills/learning-engine-integration/SKILL.md`.
- [ ] `recon-methodology` is the registry foundation and the resolver returns it first.
- [ ] `python3 scripts/skill_registry.py check` passes with `OK: registry contract valid`.
- [ ] `python3 scripts/skill_registry.py resolve --scenario "<surface>" --mode test --paths-only` returns ordered paths, all of which exist.
- [ ] No skill path is missing; fail closed and record the gap if one is.

**Verify**

```bash
python3 scripts/skill_registry.py check
python3 scripts/skill_registry.py resolve --scenario "idor on invoice objects" --mode test --paths-only
```

---

## 2. Startup & hunting rules

- [ ] `agent-briefing.md` is read first at every session start.
- [ ] `AGENTS.md` is read next and defines the workflow, scope law, and hard stops.
- [ ] The 4-phase interleaved flow is followed: Phase 1 BOOT → Phase 2 DISCOVERY↔EXPLOIT → Phase 3 DEEP EXPLOIT → Phase 4 REPORT (gated). This maps to `AGENTS.md` Phase 0, Phases 1–2, and Phase 3; see `references/MASTER_CONFIG.md` §2.5.
- [ ] Exact-host scope is locked; every request maps to an approved pattern.
- [ ] Target stickiness is enforced; exhaustion is documented before any pivot.
- [ ] Prior-data check covers `testing/<root-domain>/<subdomain>/`: `notes/MINDMAP.md`, `notes/tested-variants.md`, `notes/CONTEXT_LEDGER.md`, `urls/`, `subdomains/`, and `evidence/`.
- [ ] Bootstrap exists at `testing/<root-domain>/<subdomain>/notes/session-bootstrap.md` and `MINDMAP.md` is created.
- [ ] JS deep analysis runs on every discovered bundle, inline script, and source map before the next test.
- [ ] Skill gates are enforced with the resolver; every deferral has a recorded reason.
- [ ] Preflight returns `ok: true`, `allowed: true`, `status: "ok"`, and a valid `testing_dir`.
- [ ] Recall gate runs `learning_engine.before_recon`; lessons, patterns, ordered skills, and priority are attached.
- [ ] WAF gate is respected: `fuzzing-agent` waits for `recon-agent` WAF/CDN status.
- [ ] Collection agents run at most 3 concurrently and never two on one endpoint.
- [ ] The orchestrator performs all exploitation and validation; sub-agents collect only.

**Verify**

```bash
python3 scripts/runtime_preflight.py \
  --mode hunt \
  --target <host> \
  --root-domain <root-domain> \
  --scope "<scope-patterns>" \
  --workspace "$PWD" \
  --json
```

Hard stop on any error code: `out_of_scope`, `subdomain_mismatch`,
`workspace_escape`, `missing_memory_infrastructure`, `invalid_target`,
`invalid_root_domain`, or `invalid_mode`.

---

## 3. Learning & update pipeline

- [ ] `memory/report-lessons.md` is consulted before `writeups/processed/` is treated as guidance.
- [ ] `memory/patterns.md`, `memory/methodology.md`, and `memory/targets/<vuln>.md` guide the next test.
- [ ] `writeups/index.md` is used for retrieval only; it is generated and never hand-edited.
- [ ] Raw writeups flow to `writeups/raw/` first, then `writeups/processed/`, then `writeups/index.md`, then lessons, then `agent-briefing.md`.
- [ ] `/update` rebuilds `agent-briefing.md` with the current date, writeup count, and learned biases.
- [ ] `bash scripts/update.sh all` runs offline and is idempotent on a second run.
- [ ] The five learning hooks run in order: `before_recon`, `during_testing`, `after_finding`, `before_summary`, `after_triage`.
- [ ] Every lesson has provenance: a source file, URL, or session evidence path.
- [ ] No secrets, tokens, cookies, API keys, or customer data are stored in `memory/`, `writeups/`, or `logs/`.

**Verify**

```bash
bash scripts/update.sh all
bash scripts/update.sh all
python3 learning_engine/scripts/audit_learning_engine.py --seed
```

---

## 4. Validation & reporting

- [ ] Scanner output is treated as leads, never as findings.
- [ ] The FP filter runs before severity: `false-positive-analysis` with alias `false-positive-filter`.
- [ ] Evidence validation and severity calibration run before any report: `reporting-triage` with alias `evidence-validation-and-severity-calibration`.
- [ ] Evidence hygiene runs before severity: raw baseline/attack pair, account/role/tenant context, state proof, redaction, and scope citation.
- [ ] The FP-DB signature hash is checked before promoting an observation beyond LEAD.
- [ ] The finding reproduces 2x from a clean session with the same account state.
- [ ] Response-diff compares baseline vs attack with a control and ignores jitter, cache, generic errors, and SPA shells.
- [ ] Authorization impact is proven with 2+ controlled accounts, roles, or tenants.
- [ ] A structured summary exists in `testing/<root-domain>/<subdomain>/notes/` with findings by state, evidence paths, priority, and next action.
- [ ] Report skills load only when `[Master]` explicitly requests a report; no PoC or report is written early.
- [ ] Severity is calibrated to `prioritization.md`; no inflation from patterns, scanner labels, or endpoint names.
- [ ] Shared evidence is redacted; no secrets or customer data remain in artifacts.

**Verify**

```bash
# FP DB signature gate (OBSERVATION -> LEAD)
sig=$(printf '%s' "$status:$body_len:$body_substr" | sha256sum | awk '{print substr($1,1,8)}')
grep -qi "$sig" memory/FALSE_POSITIVE_DB.md
```

---

## 5. Repository gates

- [ ] `python3 scripts/skill_registry.py check` passes.
- [ ] `python3 -m pytest scripts -q` passes.
- [ ] `bash scripts/update.sh all` passes twice.
- [ ] `.github/workflows/` CI is green for the registry, engine, and pipeline.
- [ ] No generated file is hand-edited: `writeups/index.md`, `runtime/opencode/manifest.md`, `agent-briefing.md`.

---

## Current Status

**Current Status: Ready for supervised autonomous hunting**

> Scope: supervised, authorized, non-destructive hunting only. This status is
> conditional on the link check in `references/reference-map.md` showing zero
> broken foundation references. If any foundation path is missing, record the gap
> and fail closed before the first live request.
