# Context Ledger

Append-only session context. Newest entries at the top. Keep every row
pipe-delimited and compact (about 3-5 lines per meaningful action).

## Entry format

```text
timestamp | target | action | result | evidence path | next action
```

| Timestamp | Target | Action | Result | Evidence | Next action |
| --- | --- | --- | --- | --- | --- |
| 2026-01-01T00:00Z | bootstrap | repository scaffolding only | scope locked to the repository; no live target tested | - | run preflight for the first authorized target |
