---
id: learning-engine-integration
name: learning-engine-integration
description: "load and use the persistent learning engine for adaptive hunting, signal scoring, memory retrieval, and triage feedback ingestion across hunts"
aliases: [learning-engine, adaptive-learning, learning-hooks]
triggers: [learning, memory, signal, triage, recall, exploitability]
route: foundation
status: runtime
---

# Learning Engine Integration

> **Authority.** `AGENTS.md` is the supreme constitution; `prioritization.md` governs P1–P4 and severity; `agent-briefing.md` carries the current knowledge state. If this file conflicts with `AGENTS.md`, `AGENTS.md` wins.
>
> **Boot position.** Read `agent-briefing.md` first, then `AGENTS.md`, then `skills/master-bugbounty-rules.md`, then this skill. Loaded **SECOND** in every session, immediately after `master-bugbounty-rules` and before any recon. `recon-methodology` remains the first skill returned by `scripts/skill_registry.py`; this is a boot-order foundation file, not a registry-indexed specialist skill.
>
> **Runtime mirror.** Source: `skills/learning-engine-integration.md`. Active copy: `.agents/skills/learning-engine-integration/SKILL.md`. Keep both identical.
>
> **Contract.** `learning_engine/VALIDATION.md` and `learning_engine/core/schema.py` define accepted inputs, states, and output shapes. `learning_engine/scoring/signals.json` defines weights. The five hooks in `learning_engine/engine.py` are the stable API.
>
> **Address the user as `[Master]`** until a preferred form is set, per `skills/master-bugbounty-rules.md`.

## 1. PURPOSE

This skill is loaded automatically before every hunt and provides pre-hunt intelligence, real-time signal scoring, finding persistence, post-triage learning, report-lesson retrieval, and exploitability ranking.

Use it to make each session cumulative:

- Recall what worked and what produced false positives before touching the target.
- Score new signals against the configured weights instead of relying on instinct alone.
- Persist every observation so the target profile, ranking, and triage history survive context loss.
- Convert program triage responses into durable evidence.
- Retrieve similar local cases before deciding reportability, severity, or chain value.
- Rank persisted findings by exploitability before a summary or report.

The engine is a memory and scoring aid, not an oracle. It does not replace scope, evidence, the FP gate, or the user's authorization. A high score is a reason to test deeper, not a finding.

## 2. PREREQUISITES

- The engine lives at `learning_engine/`. It is pure Python with no third-party runtime dependencies; the test suite uses `pytest`.
- Python 3.10+ is required (the package uses PEP 604 unions such as `str | Path`).
- Run commands from the repository root so `learning_engine` is importable. If importing from another directory, add the repository root to `sys.path` first.
- Initialize once at agent start and reuse the instance:

```python
from learning_engine import LearningEngine

engine = LearningEngine()  # alias of learning_engine.Engine
```

- The default database is `learning_engine/memory/learning.db`. Override it with `Engine(db_path=...)`, `LEARNING_ENGINE_DB`, or `LEARNING_DB`. Override signals with `LEARNING_SIGNALS` and the human-readable memory directory with `LEARNING_MEMORY_DIR`.
- Create one engine per session/process. The engine owns one SQLite connection; do not share it across threads. Close it at session end with `engine.close()` or use `with LearningEngine() as engine:`.
- Seed the default patterns once on a fresh database with `engine.seed_patterns()`; the operation is idempotent.
- The SQLite database is authoritative for scores, states, and triage history. `memory/*.md` files are the human-readable memory layer and must stay consistent with it.
- `learning_engine/schemas/` and `learning_engine/docs/` are not present in this checkout. Do not import or reference them as if they exist; the canonical schema is `learning_engine/core/schema.py` and the canonical contract is `learning_engine/VALIDATION.md`.

## 3. INTEGRATION POINTS

Each point below states the exact call, when to make it, why it matters, and how to use the result. All hooks validate before touching SQLite and raise `learning_engine.ValidationError` (a `ValueError`) on bad input.

### Integration Point 1 — Before Recon: Load Intelligence

**Call**

```python
intel = engine.before_recon({
    "target": "app.example.com",
    "scope": ["app.example.com", "*.example.com"],
    "vuln_classes": ["idor", "auth"],
    "scenario": "tenant billing API; Next.js; GraphQL",
})
```

**When** After scope parse and preflight, before any recon tool runs.

**Why** Recalls matching lessons and weighted patterns, resolves the ordered skill set for the scenario, assigns a recon priority, and records a `recon_sessions` row for the target profile.

**Use** Read the returned `priority`, `skills`, `lessons`, `patterns`, and `recommendations`. Put the highest-value surfaces first. Apply recalled lessons before testing; do not just display them.

**Also read `memory/report-lessons.md` before opening processed write-ups.** `writeups/index.md` is for retrieval only; the lesson file is the hunter's distilled memory and carries the reusable judgment.

Compatibility notes:

- There is no `before_recon(target, technologies)` signature. Pass one context dictionary.
- `target` must be a bare hostname: no scheme, path, space, or slash.
- Technologies are not a first-class argument. Put them in `scenario` (for example, `"nextjs graphql tenant api"`) and record the fingerprint in `notes/`.
- `vuln_classes` and `scope` are lists of strings. Aliases such as `classes`, `domain`, `host`, and `asset` are accepted by validation, but prefer the canonical names.

Documented output shape: `ok`, `target`, `scope`, `vuln_classes`, `priority`, `skills`, `lessons`, `patterns`, `recommendations`, `generated_at`.

### Integration Point 2 — During Testing: Score Signals

**Call**

```python
scored = engine.during_testing([
    {
        "id": "sig-1",
        "vuln_class": "idor",
        "signal": "tenant_boundary",
        "confidence": 0.8,
    },
])
```

**When** Every time a new signal is discovered: an endpoint, a JavaScript leak, a header, a behavior, a parser differential, or a callback.

**Why** Scores each signal from its configured weight, confidence, and class multiplier; returns a bounded `score` in `[0, 100]`, a `score_ratio` in `[0, 1]`, and a priority. This keeps testing proportional to historical value.

**Use** High score or `P1`/`P2` means test deeper, build the chain, and capture evidence. Low score means record the observation and move on unless a concrete chain raises it. Record the signal, score, and decision in `notes/tested-variants.md`.

Compatibility notes:

- `signals` must be a list of dictionaries, or a single `{"signals": [...]}` object. Each signal requires `id`, `vuln_class`, and `signal`.
- `confidence` and `weight` are optional numbers in `[0, 1]`. An explicit `weight` overrides `signals.json`.
- The engine accepts at most 500 signals per call (`EngineConfig.max_signals`).
- Unknown signal names use `default_weight` (`0.4`). They do not fail; map them deliberately or pass an explicit weight.
- There is no public `engine.score_signal(...)` hook. The internal `engine.scorer.score_signal(...)` exists but is not part of the five-hook contract.

Documented output shape: `ok`, `signals` (scored and sorted by score descending), `count`, `highest_priority`, `generated_at`.

### Integration Point 3 — After Finding: Persist Memory

**Call**

```python
finding = engine.after_finding({
    "id": "F-20261128-001",
    "target": "app.example.com",
    "root_domain": "example.com",
    "vuln_class": "idor",
    "title": "Cross-tenant invoice read via X-Tenant-Id",
    "state": "candidate",
    "severity": "high",
    "confidence": 0.7,
    "evidence": "testing/example.com/app/evidence/20261128T1015-invoices-idor.req.txt",
    "metadata": {
        "subdomain": "app",
        "signals": ["tenant_boundary"],
        "notes": "testing/example.com/app/notes/tested-variants.md",
    },
})
```

**When** After documenting the observation or finding in `notes/`; always call it, even for low-confidence observations.

**Why** Upserts the finding row, updates the target history, and makes the observation available to recall, ranking, triage, and analytics. Persistence is how a session survives context loss.

**Use** Use a stable, unique `id` per finding. Start at `state="candidate"`; move to `testing`, `triaged`, `needs-more-info`, `confirmed`, `reported`, and so on as evidence changes. `severity` is one of `critical`, `high`, `medium`, `low`, `info`; `confidence` is `0.0`–`1.0`. Record the evidence path and notes path so the row is auditable.

Compatibility notes:

- There is no keyword-style `after_finding(target=..., subdomain=..., ...)`. Pass one finding dictionary.
- `subdomain` and `signals` are not validated top-level fields. Put them in `metadata`.
- Accepted aliases include `finding_id`/`findingId`/`uuid` → `id`, `domain`/`host`/`asset` → `target`, `class`/`category`/`vulnerability_class` → `vuln_class`, `status` → `state`, and `name`/`summary` → `title`.
- Defaults: `state="candidate"`, `severity="medium"`, `confidence=0.5`, and `title` falls back to `id`.
- The call upserts by `id`; re-submitting the same `id` updates the row rather than duplicating it.

Documented output shape: `ok`, `finding` (the persisted row), `finding_id`, plus the top-level finding fields.

### Integration Point 3.5 — On Strong Lead: Expand Similar Cases

**Call**

```python
matches = engine.search("tenant boundary", limit=10)
```

**When** A lead looks credible enough for confirmation, impact expansion, reportability, or final severity calibration.

**Why** Similar-case expansion finds known false-positive traps, proven proof methods, chain opportunities, and defensible impact. It prevents both reinventing a dead test and copying a severity that does not apply here.

**Use**

1. Start from `memory/report-lessons.md`. Apply the distilled lesson before reading any full write-up.
2. Read `memory/patterns.md` and the matching `memory/targets/<vuln>.md` checklist.
3. Use `engine.search(text)` for lessons and patterns. It searches `report-lessons.md` and the SQLite `patterns` table only; it does not search write-ups.
4. Search `writeups/index.md` by vulnerability class, mechanism, affected feature, and trust boundary. The index columns are `#`, `Title`, `Class`, `Date`, `Entry point`, `Tags`, `Source`, and `Entry`.
5. Read matching `writeups/processed/<slug>.md` or `.json` only after the lesson pass. The structured fields are `entry_point`, `precondition`, `trust_boundary`, `bypass`, `proof_method`, `fp_trap`, `chain_opportunity`, and `tags`.
6. Record the analogies and differences in `notes/`. Never copy a write-up's severity without re-proving impact on this target.

### Integration Point 3.75 — During `/update`: Learn From Reports

**Call**

```bash
bash scripts/update.sh all
# or: python3 scripts/update.py all
```

**When** After collecting new write-ups or at the end of a learning cycle. The stages are `fetch` → `process` → `index` → `learn`.

**Why** The pipeline turns collected reports into reusable hunting judgment, not merely a searchable document pile. `process.py` normalizes the structured entry; `learn.py` distills lessons and regenerates the knowledge state.

**Use** Ensure every processed entry carries the structured fields that make a lesson reusable: `entry_point`, `precondition`, `trust_boundary`, `bypass`, `proof_method`, `fp_trap`, `chain_opportunity`, and `tags`. Record the matching skills and the priority change in `tags`, the lesson text, or `notes/`; `process.py` does not emit separate `skills` or `priority` fields. Then run the audit and tests.

What `/update` actually generates:

- `writeups/processed/` structured entries and `writeups/index.md`.
- `memory/report-lessons.md` distilled lessons with provenance.
- The generated blocks in `memory/patterns.md` and `memory/methodology.md`.
- `agent-briefing.md` with the current date, write-up count, lessons, and learned biases.

Compatibility notes:

- `/update` does **not** generate `memory/targets/*.md` or `memory/FALSE_POSITIVE_DB.md`. Maintain those manually from validated evidence and record provenance.
- Never hand-edit generated files: `writeups/index.md`, `agent-briefing.md`, or the marker-delimited generated blocks in `patterns.md` and `methodology.md`.
- Every lesson needs provenance: a source file, URL, or session evidence path. Do not invent a lesson.
- The pipeline is offline and idempotent by design; run it twice when validating a change.

### Integration Point 4 — After Triage: Learn from Feedback

**Call**

```python
triage = engine.after_triage(
    "F-20261128-001",
    "confirmed",          # status
    "true-positive",      # feedback_type
    "Program accepted; provenance: program_triage / tester / 2026-11-28",
)
```

**When** The program responds: accepted, duplicate, informative, false positive, out of scope, or needs more information. Never use a session-level opinion as feedback.

**Why** Moves the finding to its triage state, inserts a `triage` row, and records an `after_triage` event. The current implementation commits the state update and the triage insert in separate transactions; verify both rows if the process is interrupted. The recorded outcome is the evidence used to reinforce successful patterns and penalize noisy ones during review.

**Use** Map the program outcome to the engine vocabulary:

| Program outcome | `status` | `feedback_type` |
| --- | --- | --- |
| Accepted / paid | `confirmed` | `true-positive` |
| Duplicate | `duplicate` | `duplicate` |
| Informative / no impact | `triaged` | `informational` |
| False positive | `false-positive` | `false-positive` |
| Out of scope | `rejected` | `out-of-scope` |
| Needs more information | `needs-more-info` | `needs-more-info` |
| Submitted, awaiting decision | Not a triage event. Use `after_finding` with `state="reported"`; call `after_triage` only when the program responds. | — |
| Closed / resolved by program | `closed` or `resolved` | `true-positive` or `informational`, whichever reflects the decision |

Compatibility notes:

- The actual signature is `after_triage(finding_id, status, feedback_type, note="")`. There is no `provenance=` keyword. Put provenance text in `note`.
- `accepted` and `informative` are not valid `status` values; use the mapping above. `false_positive` is accepted as the underscore alias of `false-positive`. The valid feedback spelling is `informational`, not `informative`.
- Valid statuses are `needs-more-info`, `triaged`, `confirmed`, `rejected`, `false-positive`, `duplicate`, `reported`, `closed`, and `resolved` (hyphen and underscore spellings accepted).
- Valid feedback types are `true-positive`, `false-positive`, `duplicate`, `informational`, `out-of-scope`, and `needs-more-info`.
- The engine records the outcome; it does not automatically rewrite `signals.json` weights or pattern rows. Tune weights deliberately after reviewing the triage history.
- An unknown `finding_id` returns `{"ok": false, "error": "not_found"}` rather than raising. Persist the finding with `after_finding` first.

Documented output shape: `ok`, `finding_id`, `status`, `feedback_type`, `triage_id`, `finding`, `updated_at`.

### Integration Point 5 — Before Summary: Rank by Exploitability

**Call**

```python
summary = engine.before_summary(limit=50)
```

**When** Before a structured summary, a report decision, or session close.

**Why** Ranks persisted findings by severity, confidence, and recency, and aggregates counts by state and priority. This is the exploitability view used to present the highest-value work first.

**Use** Read `findings`, `finding_ids`, `by_state`, `by_priority`, and `top_patterns`. Present the highest-value findings first. Use the ranking to decide what to report, what needs more evidence, and what to close.

Compatibility notes:

- There is no `before_summary(findings)` signature. It reads persisted findings from SQLite; persist with `after_finding` first.
- `limit` is the maximum number of rows returned, not a filter. If you need a target or class subset, filter the returned rows or query the database.
- The implementation sorts by severity rank, then confidence descending, then the stored `updated_at` string. Treat severity and confidence as the dominant order.

Documented output shape: `ok`, `total`, `findings` (ranked), `by_state`, `by_priority`, `top_patterns`, `generated_at`.

## 4. SIGNAL REGISTRY

The authoritative signal keys and weights live in `learning_engine/scoring/signals.json`. The current defaults are:

| Tier | Signal keys and weights |
| --- | --- |
| High (>= 0.85) | `metadata_reachable` 1.00, `auth_bypass` 0.95, `upload_execution` 0.95, `tenant_boundary` 0.90, `ssrf_callback` 0.90, `stored_xss` 0.90, `xxe_file_read` 0.85, `xss_execution` 0.85, `cloud_bucket_exposure` 0.85 |
| Medium (0.60–0.84) | `idor_candidate` 0.80, `sql_boolean_differential` 0.80, `default_credentials` 0.75, `sql_time_delay` 0.75, `sql_error_signature` 0.70, `cors_credentials` 0.70, `business_logic_abuse` 0.70, `csrf_state_change` 0.65, `race_condition` 0.65 |
| Low (< 0.60) | `error_signature` 0.55, `information_disclosure` 0.50, `reflected_input` 0.50, `open_redirect` 0.45, `graphql_introspection` 0.40, `technology_fingerprint` 0.35, `outdated_component` 0.35, `rate_limit_absent` 0.30, `waf_block` 0.20 |
| Default | Any unknown key uses `default_weight` 0.40 |

Signal input contract:

```python
{
    "id": "sig-1",              # required, non-empty
    "vuln_class": "idor",       # required, lowercased by validation
    "signal": "tenant_boundary",# required, lowercased by validation
    "confidence": 0.8,          # optional, 0.0-1.0, default 1.0
    "weight": 0.9,              # optional, 0.0-1.0; overrides signals.json
}
```

Earlier drafts used a different signal vocabulary. Those names are not keys in `signals.json`; if passed unchanged they fall back to `0.4`. Map them before calling `during_testing`:

| Requested name(s) | Use this key / action |
| --- | --- |
| `cross_tenant_access`, `tenant_boundary` | `tenant_boundary` (0.90) |
| `graphql_introspection`, `hidden_graphql_field`, `unauthenticated_graphql` | `graphql_introspection` (0.40); pass an explicit higher `weight` for a high-value unauthenticated GraphQL surface, or use `auth_bypass` (0.95) once access is proven |
| `internal_admin_route`, `admin_panel_exposed`, `unauthenticated_endpoint` | `auth_bypass` (0.95) if access is unauthorized; otherwise `information_disclosure` (0.50) |
| `api_key_exposed`, `pii_in_response`, `sourcemap_exposed`, `debug_endpoint`, `hidden_api_endpoint`, `stack_trace_exposed`, `cacheable_sensitive` | `information_disclosure` (0.50) or `error_signature` (0.55); pass an explicit `weight` when the data is sensitive |
| `s3_bucket_listed` | `cloud_bucket_exposure` (0.85) |
| `payment_bypass_candidate`, `mass_assignment_candidate` | `business_logic_abuse` (0.70), or `idor_candidate` (0.80) for ownership changes |
| `default_credential_candidate` | `default_credentials` (0.75) |
| `template_injection_hint` | No exact key; pass an explicit `weight` (0.70–0.90) with the appropriate `vuln_class` |
| `jwt_token_found`, `oauth_flow_detected` | `auth_bypass` (0.95) only after a bypass is demonstrated; otherwise pass an explicit low/medium `weight` |
| `idor_parameter` | `idor_candidate` (0.80) |
| `ssrf_url_parameter`, `blind_ssrf_candidate` | `ssrf_callback` (0.90) only after a callback; before that, pass an explicit low `weight` |
| `prototype_pollution_gadget` | No exact key; pass an explicit `weight` with `vuln_class` `client` or `api` |
| `race_condition_candidate` | `race_condition` (0.65) |
| `host_header_injection`, `open_redirect_param` | `open_redirect` (0.45); pass an explicit higher `weight` only when impact is proven |
| `staging_system`, `legacy_endpoint`, `version_disclosure` | `technology_fingerprint` (0.35) or `outdated_component` (0.35) |
| `xml_external_entity` | `xxe_file_read` (0.85) |
| `reflected_param_only` | `reflected_input` (0.50) |
| `rate_limit_missing` | `rate_limit_absent` (0.30) |
| `cors_wildcard` | `cors_credentials` (0.70) only with credentialed CORS; otherwise pass an explicit low `weight` |
| `cookie_without_flags` | No exact key; pass an explicit low `weight` (0.10–0.30) |

To make a requested name first-class, add it under `weights` in `signals.json` with a value in `[0, 1]`, then rerun the validation tests. Do not assume a name is tracked just because it appears in a draft.

## 5. SCORING AUTO-ESCALATION

Scoring is multiplicative and bounded. It is not an additive percentage system:

```text
ratio = clamp(weight * confidence * class_multiplier, 0.0, 1.0)
score = round(100 * ratio)
```

- `weight` comes from the signal when present, otherwise from `signals.json`; unknown names use `0.40`.
- `confidence` defaults to `1.0` and is clamped to `[0, 1]`.
- `class_multiplier` comes from `signals.json`; unknown classes use `1.0`.
- The result is always bounded: `score` is `0–100`, `score_ratio` is `0.0–1.0`.
- Priority thresholds: `P1 >= 80`, `P2 >= 60`, `P3 >= 40`, `P4 < 40`.

Current class multipliers:

| Class | Multiplier |
| --- | --- |
| `sqli`, `ssrf`, `xxe`, `idor`, `auth`, `upload`, `cloud` | 1.00 |
| `xss`, `api` | 0.95 |
| `logic` | 0.90 |
| `client` | 0.85 |
| `recon` | 0.60 |

There are **no** additive `+30%` or `+20%` auto-escalation modifiers in the engine. The only automatic boost is the per-signal weight multiplied by the class multiplier. Use this mapping instead of assuming an undocumented modifier:

| Requested boost | Actual mechanism |
| --- | --- |
| `cross_tenant` +30% | `tenant_boundary` weight 0.90 with the `idor` class multiplier 1.00 |
| `admin_bypass` +30% | `auth_bypass` weight 0.95 with the `auth` class multiplier 1.00 |
| `state_changing` +20% | `csrf_state_change` 0.65 or `business_logic_abuse` 0.70; `logic` multiplier 0.90 |
| `sensitive_data` +20% | `information_disclosure` 0.50; pass an explicit higher `weight` for PII or secrets |
| `auth_bypass` +30% | `auth_bypass` weight 0.95 |
| `chainable` +20% | No scorer modifier. Record `chain_opportunity` in metadata/write-ups and rank the chain through severity, confidence, and `graph.builder`; do not fake a score boost |
| `payment_impact` +30% | `business_logic_abuse` 0.70 with the `logic` class multiplier 0.90 |

If a signal genuinely deserves more weight, pass an explicit `weight` in the signal dictionary or add a named weight to `signals.json`. Never describe a score as "boosted by 30%" unless the configured weight and multiplier actually produce that result.

## 6. MEMORY BUCKETS

The engine has no physical `accepted/`, `duplicates/`, `informative/`, `false_positive/`, `chains/`, or `target_profiles/` directories. Those are **logical buckets** backed by SQLite tables, finding states, and the human-readable memory files. Do not create empty directories to imitate them.

| Logical bucket | Physical source of truth | Purpose | Learning effect |
| --- | --- | --- | --- |
| `heuristics/` | `patterns` table; `memory/patterns.md` | Validated signal patterns only | Pattern rows carry weight and occurrences; seed defaults with `engine.seed_patterns()`. Triage feedback is recorded separately; pattern weights are not auto-updated. |
| Pending finding state | `findings` rows with `candidate`, `new`, `open`, `testing`, `triaged`, or `needs-more-info` | Initial storage for observations | Traceability only. Pending rows do not train heuristics or justify a report. |
| `accepted/` | `findings.state = confirmed` or `reported`; `triage` rows with `feedback_type = true-positive` | Signal reinforced from triage evidence | Records the accepted outcome for review and ranking; reinforce the pattern deliberately in `signals.json` or the pattern rows. |
| `duplicates/` | `findings.state = duplicate`; `triage.feedback_type = duplicate` | Duplicate signal penalized, pattern refined | Records duplicate history for deliberate review; retrieval and scoring do not automatically penalize the pattern. |
| `informative/` | `findings.state = triaged` (or `needs-more-info`); `triage.feedback_type = informational` | Signal weight may reduce | Records low-value/no-impact outcomes; keep them out of reportable rankings. Weight changes are deliberate. |
| `false_positive/` | `findings.state = false-positive` or `rejected`; `triage.feedback_type = false-positive` or `out-of-scope` | Signal penalized, pattern downgraded | Records durable FP evidence for review; also update `memory/FALSE_POSITIVE_DB.md` with the signature and lesson. Scoring does not auto-downgrade. |
| `chains/` | `events` table; `learning_engine/graph/builder.py`; `chain_opportunity` in processed write-ups; `notes/chain-board.md` | Chain frequency tracked | Review chain value with `build_graph`/`to_mermaid` and the chain board; there is no chain folder or chain table. |
| `target_profiles/` | `recon_sessions` plus `findings` (`target`, `root_domain`); `memory/targets/`; `memory/CONTEXT_LEDGER.md` | Technology, surface, and bug-class accumulation | `before_recon` records sessions and recalls patterns/lessons; target history is derived from these sources. |

Important: `after_triage` records the outcome durably, but it does not automatically rewrite pattern weights or `signals.json`. The state update and the triage insert use separate transactions; verify both rows if the process is interrupted. Treat the triage table as evidence for deliberate tuning. If legacy JSON or `.bak` folders appear, treat them as migration/recovery artifacts only; migrate the data into SQLite or the memory files before relying on it.

## 7. ANALYTICS

Available today through the public engine surface:

| Call | Returns / use |
| --- | --- |
| `engine.audit()` | Diagnostics: finding/triage/pattern counts, orphan triage rows, invalid states, and SQLite `integrity_check`. |
| `engine.before_summary(limit=50)` | Ranked findings, `by_state`, `by_priority`, and `top_patterns`. |
| `engine.patterns()` | Pattern summary: `patterns`, `total`, `by_class`, `top_weight`. |
| `engine.analytics()` | Method alias for `engine.patterns()`. It is a method, not an object. |
| `engine.seed_patterns()` | Idempotently insert the default patterns. |
| `engine.search(text, limit=10)` | Search lessons and patterns. Does not search write-ups. |
| `graph.builder.build_graph(findings, routes=None, target="target")` | Deterministic attack-surface/finding graph. |
| `graph.builder.to_mermaid(graph)` | Mermaid rendering of the graph. |
| `engine.storage.query_all(sql, params)` | Ad-hoc read-only aggregates over `findings`, `triage`, `patterns`, `recon_sessions`, and `events`. Internal surface; not part of the five-hook contract. |
| `engine.close()` | Close the SQLite connection. |

These requested methods do **not** exist in this package. Calling them raises `AttributeError`:

| Requested call | Status | Closest supported workflow |
| --- | --- | --- |
| `engine.get_statistics()` | Not implemented | `engine.audit()` plus `engine.before_summary(limit=50)` |
| `engine.get_tuning()` | Not implemented | `engine.patterns()` plus a review of `learning_engine/scoring/signals.json` |
| `engine.get_heatmap()` | Not implemented | Query `findings` grouped by `target`, `vuln_class`, and `state` via `engine.storage.query_all(...)` or `sqlite3` |
| `engine.get_chains()` | Not implemented | Build a graph from `before_summary()["findings"]` with `build_graph`; inspect `events` and `chain_opportunity` metadata |
| `engine.rebuild_graph()` | Not implemented | Rebuild from the current findings: `build_graph(summary["findings"], target=...)` |
| `engine.analytics.highest_signal_surfaces(limit=10)` | Not implemented; `engine.analytics` is a method, not an object | Aggregate findings by `target`/`vuln_class`; inspect `patterns` and `signals.json` |
| `engine.analytics.duplicate_heavy_patterns()` | Not implemented | Query `triage` where `feedback_type = 'duplicate'`, join `findings`, group by `vuln_class`/`target` |
| `engine.analytics.target_summary(target)` | Not implemented | Filter `before_summary()["findings"]` by `target`; query `recon_sessions` for prior sessions |

For ad-hoc aggregates, prefer a read-only SQLite query so you do not mutate the learning store:

```python
rows = engine.storage.query_all(
    "SELECT target, vuln_class, COUNT(*) AS n "
    "FROM findings GROUP BY target, vuln_class ORDER BY n DESC"
)
```

Do not treat `engine.storage` internals as a stable public API. If an aggregate becomes routine, add a tested analytics method rather than embedding SQL in a hunt note.

## 8. QUICK REFERENCE

Initialize once at agent start, call the hooks in order, and close at session end:

```python
from learning_engine import LearningEngine

engine = LearningEngine()  # defaults to learning_engine/memory/learning.db

# 1) Before recon: recall lessons/patterns, resolve skills, assign priority.
intel = engine.before_recon({
    "target": "app.example.com",
    "scope": ["app.example.com", "*.example.com"],
    "vuln_classes": ["idor", "auth"],
    "scenario": "tenant billing API; Next.js; GraphQL",
})

# 2) During testing: score every new signal.
scored = engine.during_testing([
    {"id": "sig-1", "vuln_class": "idor", "signal": "tenant_boundary", "confidence": 0.8},
])

# 3) After finding: persist the observation, even at low confidence.
finding = engine.after_finding({
    "id": "F-20261128-001",
    "target": "app.example.com",
    "root_domain": "example.com",
    "vuln_class": "idor",
    "title": "Cross-tenant invoice read via X-Tenant-Id",
    "state": "candidate",
    "severity": "high",
    "confidence": 0.7,
    "evidence": "testing/example.com/app/evidence/20261128T1015-invoices-idor.req.txt",
    "metadata": {"subdomain": "app", "signals": ["tenant_boundary"]},
})

# 3.5) On a strong lead: search lessons/patterns, then the write-up index.
matches = engine.search("tenant boundary", limit=10)

# 4) After triage: record the program outcome, not a session opinion.
triage = engine.after_triage(
    finding["finding_id"],
    "confirmed",          # status
    "true-positive",      # feedback_type
    "Program accepted; provenance: program_triage / tester / 2026-11-28",
)

# 5) Before summary: rank persisted findings by exploitability.
ranked = engine.before_summary(limit=50)

# Analytics anytime.
stats = engine.audit()
patterns = engine.patterns()
engine.close()
```

Compatibility summary for older drafts:

| Requested call | Use instead |
| --- | --- |
| `engine.before_recon(target, technologies)` | `engine.before_recon({"target": ..., "scenario": ...})` |
| `engine.after_finding(target=..., subdomain=..., ...)` | `engine.after_finding({...})`; put `subdomain` and `signals` in `metadata` |
| `engine.after_triage(finding_id, feedback_type, notes, provenance)` | `engine.after_triage(finding_id, status, feedback_type, note)`; put provenance in `note` |
| `engine.before_summary(findings)` | `engine.before_summary(limit=...)` after persisting the findings |
| `engine.get_statistics()` / `get_tuning()` / `get_heatmap()` / `get_chains()` / `rebuild_graph()` | See §7 for the supported equivalents |
| `engine.analytics.highest_signal_surfaces(...)` / `duplicate_heavy_patterns()` / `target_summary(...)` | See §7; `engine.analytics` is a method, not an analytics object |

## 9. FILE LOCATIONS

| Path | Role | Status in this checkout |
| --- | --- | --- |
| `learning_engine/` | Engine package: `engine.py`, `core/`, `scoring/`, `ingestion/`, `retrieval/`, `analytics/`, `graph/`, `scripts/` | Present |
| `learning_engine/engine.py` | Five public hooks and lifecycle methods | Present |
| `learning_engine/memory/learning.db` | Authoritative SQLite memory: `findings`, `triage`, `patterns`, `recon_sessions`, `events` | Present |
| `learning_engine/scoring/signals.json` | Signal weights, class multipliers, priority thresholds | Present |
| `learning_engine/scripts/audit_learning_engine.py` | Database audit CLI; supports `--report-only`, `--seed`, `--json`, `--db` | Present |
| `learning_engine/VALIDATION.md` | Hook input/output contract, enums, signal schema, thresholds | Present |
| `learning_engine/core/schema.py` | Canonical enums and SQL schema | Present |
| `learning_engine/schemas/*.json` | Requested schema directory | **Not present.** Do not reference it as existing; use `core/schema.py` and `VALIDATION.md`. |
| `learning_engine/docs/*.md` | Requested docs directory | **Not present.** Use `learning_engine/README.md`, `VALIDATION.md`, `AGENTS.md`, and `agent-briefing.md`. |
| `memory/report-lessons.md` | Distilled, sourced lessons; the hunter's memory | Present |
| `memory/patterns.md` | Human-readable cross-target patterns | Present |
| `memory/methodology.md` | Operating loop and decision rules | Present |
| `memory/targets/` | Per-vulnerability-class checklists | Present (12 files) |
| `memory/FALSE_POSITIVE_DB.md` | Disproved findings and signatures | Present |
| `memory/CONTEXT_LEDGER.md` | Cross-session per-target context | Present |
| `writeups/index.md` | Generated retrieval index | Present |
| `writeups/processed/` | Normalized structured write-ups (`.md` and `.json`) | Present |
| `writeups/raw/` | Ingested raw write-ups | Present when populated |
| `skills/learning-engine-integration.md` | Source skill playbook | Present |
| `.agents/skills/learning-engine-integration/SKILL.md` | Active runtime copy | Present; keep identical to the source |
| `agent-briefing.md` | Regenerated knowledge state; read first at session start | Present |
| `runtime/registry.json` | Canonical machine-readable registry | Present; this skill is boot-time foundation, not registry-indexed |
| `runtime/opencode/manifest.md` | Generated inventory and boot order | Present; never the source of truth |

Audit command:

```bash
python3 learning_engine/scripts/audit_learning_engine.py --report-only
```

`--report-only` is a compatibility alias for the default audit-without-seeding behavior. Use `--seed` to seed the default patterns, and `--json` for machine-readable output.

Legacy JSON or `.bak` folders are migration/recovery artifacts only. None are present in this checkout; if one appears, migrate it into SQLite or the memory files before relying on it. Never treat a legacy artifact as the source of truth.

## 10. TESTING REQUIREMENT

After writing or changing this skill, verify the engine contract. Run from the hunting root:

```bash
python3 learning_engine/scripts/audit_learning_engine.py --report-only
python3 -m pytest scripts/test_learning_engine.py -q
```

When the change touches the engine, skills, registry, or pipeline, run the full gate:

```bash
python3 -m pytest scripts -q
python3 scripts/skill_registry.py check
bash scripts/update.sh all
bash scripts/update.sh all   # must be idempotent
```

Confirm all five hooks accept and return the documented shapes with a disposable database:

```python
import tempfile
from pathlib import Path
from learning_engine import LearningEngine

with tempfile.TemporaryDirectory() as tmp:
    engine = LearningEngine(db_path=Path(tmp) / "learning.db")
    intel = engine.before_recon({
        "target": "app.example.com",
        "scope": ["app.example.com"],
        "vuln_classes": ["idor"],
    })
    scored = engine.during_testing([
        {"id": "s1", "vuln_class": "idor", "signal": "tenant_boundary", "confidence": 0.8},
    ])
    finding = engine.after_finding({
        "id": "F-1",
        "target": "app.example.com",
        "vuln_class": "idor",
        "title": "contract smoke test",
        "confidence": 0.6,
    })
    triage = engine.after_triage("F-1", "confirmed", "true-positive", "provenance: test")
    summary = engine.before_summary(limit=10)

    assert all(result["ok"] for result in (intel, scored, finding, triage, summary))
    assert 0 <= scored["signals"][0]["score"] <= 100
    assert 0.0 <= scored["signals"][0]["score_ratio"] <= 1.0
    engine.close()
```

Pass criteria:

- Audit exits `0` with `ok: true`, `integrity: ok`, `orphan_triage: 0`, and `invalid_states: 0`.
- The learning-engine test suite passes; the full `scripts` suite passes when the change touches shared code.
- All five hooks return their documented keys and `ok: true` for valid input.
- Signal scores are bounded: `0 <= score <= 100` and `0.0 <= score_ratio <= 1.0`.
- `during_testing` returns signals sorted by score descending.
- `after_triage` on an unknown id returns `{"ok": false, "error": "not_found"}` rather than raising.
- `python3 scripts/skill_registry.py check` passes, and the update pipeline is idempotent.

Report **pass** or **fail** with the command, the observed result, and any failing assertion. Never claim a pass without running the commands. If a gate fails, stop, report the exact failure, and fix the input or the code; never bypass validation to make the skill look correct.

### Verification record

| Date | Command | Result |
| --- | --- | --- |
| 2026-11-28 | `python3 learning_engine/scripts/audit_learning_engine.py --report-only` | **PASS** — `integrity: ok`, `orphan_triage: 0`, `invalid_states: 0`, 12 patterns. |
| 2026-11-28 | `python3 -m pytest scripts/test_learning_engine.py -q` | **PASS** — 18 passed. |
| 2026-11-28 | `python3 -m pytest scripts -q` | **PASS** — 52 passed. |
| 2026-11-28 | `python3 scripts/skill_registry.py check` | **PASS** — `OK: registry contract valid (17 skills, 11 agents, 8 commands)`. |
| 2026-11-28 | Five-hook disposable-DB smoke | **PASS** — all hooks returned `ok`; scores bounded (`95/38/2`, priorities `P1/P4/P4`); unknown triage id returned `not_found`. |
