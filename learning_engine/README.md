# Learning Engine

SQLite-backed memory for the hunting runtime. Five public hooks, validated
inputs, bounded scores and deterministic analytics.

```python
from learning_engine import Engine

with Engine("memory/learning.db") as engine:
    engine.seed_patterns()
    engine.before_recon({"target": "app.example.com", "vuln_classes": ["sqli"]})
    engine.after_finding({
        "id": "F-001",
        "target": "app.example.com",
        "vuln_class": "sqli",
        "title": "Boolean SQLi in login",
        "state": "candidate",
        "severity": "high",
        "confidence": 0.8,
    })
    engine.after_triage("F-001", "confirmed", "true-positive", "control pair")
    engine.before_summary()
```

## Layout

| Path | Purpose |
| --- | --- |
| `engine.py` | public API and hook orchestration |
| `core/` | config, schema, validation, SQLite storage |
| `scoring/` | bounded signal scoring + `signals.json` |
| `ingestion/` | finding and triage persistence |
| `retrieval/` | lesson/pattern recall |
| `analytics/` | pattern summary and idempotent seeding |
| `graph/` | deterministic graph + Mermaid renderer |
| `scripts/audit_learning_engine.py` | health audit |
| `memory/learning.db` | default database (created on first use) |

## Contract

- Invalid input raises `ValidationError`.
- `during_testing` returns scores in `[0, 100]`, sorted descending.
- `after_triage` on an unknown id returns `{"ok": false, "error": "not_found"}`.
- Pattern seeding is idempotent.
- State and feedback vocabularies live in `core/schema.py`.

## Environment

- `LEARNING_ENGINE_DB` — override the database path.
- `LEARNING_SIGNALS` — override `signals.json`.
- `LEARNING_MEMORY_DIR` — override the human-readable memory directory.
