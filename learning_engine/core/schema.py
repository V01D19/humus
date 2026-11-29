"""Canonical enums and SQL schema for the learning engine.

These tuples are the documented contract used by validation, ingestion and
reporting.  Add new values here first, then update the tests and docs.
"""

from __future__ import annotations

# A finding moves through these states.  ``candidate`` and ``testing`` are
# pre-confirmation; ``confirmed`` and ``reported`` are reportable.
FINDING_STATES: tuple[str, ...] = (
    "candidate",
    "new",
    "open",
    "testing",
    "triaged",
    "needs-more-info",
    "needs_more_info",
    "confirmed",
    "rejected",
    "false-positive",
    "false_positive",
    "duplicate",
    "reported",
    "closed",
    "resolved",
)

# Triage is allowed to move a finding into any terminal or follow-up state.
TRIAGE_STATES: tuple[str, ...] = (
    "needs-more-info",
    "needs_more_info",
    "triaged",
    "confirmed",
    "rejected",
    "false-positive",
    "false_positive",
    "duplicate",
    "reported",
    "closed",
    "resolved",
)

# Feedback vocabulary used when a report is accepted, rejected or closed.
# Both hyphen and underscore spellings are accepted for compatibility.
FEEDBACK_TYPES: tuple[str, ...] = (
    "true-positive",
    "true_positive",
    "false-positive",
    "false_positive",
    "duplicate",
    "informational",
    "out-of-scope",
    "out_of_scope",
    "needs-more-info",
    "needs_more_info",
)

# Backwards-friendly aliases used by integrations and older tests.
STATES = FINDING_STATES
VALID_STATES = FINDING_STATES
VALID_FEEDBACK_TYPES = FEEDBACK_TYPES
FEEDBACK = FEEDBACK_TYPES

SEVERITIES: tuple[str, ...] = ("critical", "high", "medium", "low", "info")

# Score threshold -> priority.  Ordered high to low.
PRIORITY_THRESHOLDS: tuple[tuple[str, int], ...] = (
    ("P1", 80),
    ("P2", 60),
    ("P3", 40),
    ("P4", 0),
)

SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

SCHEMA_SQL = """
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS findings (
    id          TEXT PRIMARY KEY,
    target      TEXT NOT NULL,
    root_domain TEXT,
    vuln_class  TEXT NOT NULL,
    title       TEXT NOT NULL,
    state       TEXT NOT NULL,
    severity    TEXT NOT NULL DEFAULT 'medium',
    confidence  REAL NOT NULL DEFAULT 0.5,
    score       INTEGER NOT NULL DEFAULT 0,
    priority    TEXT NOT NULL DEFAULT 'P4',
    evidence    TEXT,
    metadata    TEXT,
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_findings_target ON findings(target);
CREATE INDEX IF NOT EXISTS idx_findings_state ON findings(state);
CREATE INDEX IF NOT EXISTS idx_findings_class ON findings(vuln_class);

CREATE TABLE IF NOT EXISTS triage (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    finding_id    TEXT NOT NULL,
    status        TEXT NOT NULL,
    feedback_type TEXT NOT NULL,
    note          TEXT,
    created_at    TEXT NOT NULL,
    FOREIGN KEY (finding_id) REFERENCES findings(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_triage_finding ON triage(finding_id);

CREATE TABLE IF NOT EXISTS patterns (
    id          TEXT PRIMARY KEY,
    name        TEXT NOT NULL,
    vuln_class  TEXT NOT NULL,
    weight      REAL NOT NULL,
    occurrences INTEGER NOT NULL DEFAULT 0,
    description TEXT,
    updated_at  TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_patterns_class ON patterns(vuln_class);

CREATE TABLE IF NOT EXISTS recon_sessions (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    target       TEXT NOT NULL,
    vuln_classes TEXT,
    skills       TEXT,
    priority     TEXT,
    created_at   TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS events (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    event      TEXT NOT NULL,
    payload    TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS signals (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    signal_id  TEXT NOT NULL,
    vuln_class TEXT,
    signal     TEXT,
    weight     REAL,
    confidence REAL,
    score      INTEGER,
    priority   TEXT,
    payload    TEXT,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_signals_class ON signals(vuln_class);
CREATE INDEX IF NOT EXISTS idx_signals_signal ON signals(signal);
"""
