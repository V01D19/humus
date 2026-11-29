# Learning Engine Validation Contract

The engine validates every public hook before touching SQLite. Invalid input
raises `learning_engine.ValidationError` (a `ValueError`).

## Finding states (`FINDING_STATES`)

| State | Meaning |
| --- | --- |
| `candidate` / `new` / `open` | hypothesis, not yet tested |
| `testing` | active validation |
| `triaged` / `needs-more-info` | awaiting evidence or a decision |
| `confirmed` | reproducible, in scope, security impact proven |
| `rejected` / `false-positive` | disproved |
| `duplicate` | already reported |
| `reported` | submitted to the program |
| `closed` / `resolved` | program closed the report |

Hyphen and underscore spellings are both accepted for `needs-more-info` and
`false-positive`.

## Triage states (`TRIAGE_STATES`)

Triage may move a finding to `needs-more-info`, `triaged`, `confirmed`,
`rejected`, `false-positive`, `duplicate`, `reported`, `closed` or `resolved`.

## Feedback types (`FEEDBACK_TYPES`)

`true-positive`, `false-positive`, `duplicate`, `informational`, `out-of-scope`,
`needs-more-info` (hyphen and underscore spellings accepted).

## Severities (`SEVERITIES`)

`critical`, `high`, `medium`, `low`, `info`.

## Signal schema (`during_testing`)

```json
{
  "id": "signal-1",
  "vuln_class": "sqli",
  "signal": "sql_boolean_differential",
  "confidence": 0.8,
  "weight": 0.6
}
```

- `id`, `vuln_class` and `signal` are required non-empty strings.
- `confidence` and `weight` are optional numbers in `[0, 1]`.
- Unknown signal names use `default_weight` from `scoring/signals.json`.
- Each result carries a bounded normalized `score_ratio` in `[0, 1]`
  (alias `normalized_score`), an integer `score` in `[0, 100]` for priority
  thresholds, and a `priority`.
- Results are returned sorted by `score` descending.
- Every scored signal is persisted to the `signals` table so `during_testing`
  leaves an audit trail even when no finding is created.

## Priority thresholds

| Priority | Score |
| --- | --- |
| P1 | >= 80 |
| P2 | >= 60 |
| P3 | >= 40 |
| P4 | < 40 |

## Hook output shapes

### `before_recon`

`ok`, `target`, `scope`, `vuln_classes`, `priority`, `skills`, `lessons`,
`patterns`, `recommendations`, `generated_at`.

### `during_testing`

`ok`, `signals` (scored), `count`, `persisted`, `highest_priority`,
`generated_at`.

### `after_finding`

`ok`, `finding` (persisted row), `impact_score`, `confidence`, plus top-level
finding fields. `confidence` measures certainty; `impact_score` is derived from
`severity` (or an explicit `impact_score`/`score`). Priority follows impact, and
a non-confirmed state is capped at `P2` so a high-confidence candidate is never
auto-promoted to `P1`.

### `after_triage`

`ok`, `finding_id`, `status`, `feedback_type`, `triage_id`, `finding`,
`updated_at`. Unknown ids return `{"ok": false, "error": "not_found"}`. Invalid
or missing `status`/`feedback_type` returns a structured
`{"ok": false, "error": "invalid_status"|"invalid_feedback_type", ...}` instead
of raising.

### `before_summary`

`ok`, `total`, `findings` (ranked by severity, confidence, recency), `by_state`,
`by_priority`, `top_patterns`, `generated_at`.
