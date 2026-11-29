"""SQLite storage layer.

One connection per engine.  All rows are returned as plain dictionaries so the
rest of the package never depends on ``sqlite3.Row``.  JSON columns are encoded
and decoded here.
"""

from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from .schema import FINDING_STATES, SCHEMA_SQL


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


def _dumps(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def _loads(value: Any, default: Any) -> Any:
    if value is None or value == "":
        return default
    if not isinstance(value, str):
        return value
    try:
        return json.loads(value)
    except (TypeError, ValueError):
        return default


class Storage:
    def __init__(self, db_path: str | Path):
        self.db_path = str(db_path)
        if self.db_path != ":memory:":
            Path(self.db_path).expanduser().parent.mkdir(parents=True, exist_ok=True)
        self.connection = sqlite3.connect(self.db_path, timeout=10)
        self.connection.row_factory = sqlite3.Row
        self.connection.execute("PRAGMA foreign_keys = ON")

    # ------------------------------------------------------------------
    # Lifecycle / primitives
    # ------------------------------------------------------------------
    def initialize(self) -> None:
        self.connection.executescript(SCHEMA_SQL)
        self.connection.commit()

    def close(self) -> None:
        self.connection.close()

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        try:
            yield self.connection
            self.connection.commit()
        except Exception:
            self.connection.rollback()
            raise

    def execute(self, sql: str, params: tuple[Any, ...] = ()) -> sqlite3.Cursor:
        return self.connection.execute(sql, params)

    def query_all(self, sql: str, params: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
        return [dict(row) for row in self.connection.execute(sql, params).fetchall()]

    def query_one(self, sql: str, params: tuple[Any, ...] = ()) -> dict[str, Any] | None:
        row = self.connection.execute(sql, params).fetchone()
        return dict(row) if row else None

    # ------------------------------------------------------------------
    # Findings
    # ------------------------------------------------------------------
    @staticmethod
    def _finding_row(row: dict[str, Any] | None) -> dict[str, Any] | None:
        if row is None:
            return None
        row = dict(row)
        row["metadata"] = _loads(row.get("metadata"), {})
        return row

    def upsert_finding(self, data: dict[str, Any]) -> dict[str, Any]:
        with self.transaction() as conn:
            conn.execute(
                """
                INSERT INTO findings (
                    id, target, root_domain, vuln_class, title, state, severity,
                    confidence, score, priority, evidence, metadata, created_at,
                    updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    target=excluded.target,
                    root_domain=excluded.root_domain,
                    vuln_class=excluded.vuln_class,
                    title=excluded.title,
                    state=excluded.state,
                    severity=excluded.severity,
                    confidence=excluded.confidence,
                    score=excluded.score,
                    priority=excluded.priority,
                    evidence=excluded.evidence,
                    metadata=excluded.metadata,
                    updated_at=excluded.updated_at
                """,
                (
                    data["id"],
                    data["target"],
                    data.get("root_domain", ""),
                    data["vuln_class"],
                    data["title"],
                    data["state"],
                    data["severity"],
                    float(data["confidence"]),
                    int(data.get("score", 0)),
                    data.get("priority", "P4"),
                    data.get("evidence", ""),
                    _dumps(data.get("metadata", {})),
                    data["created_at"],
                    data["updated_at"],
                ),
            )
        return self.get_finding(data["id"])  # type: ignore[return-value]

    def get_finding(self, finding_id: str) -> dict[str, Any] | None:
        return self._finding_row(
            self.query_one("SELECT * FROM findings WHERE id = ?", (finding_id,))
        )

    def list_findings(self, limit: int = 100) -> list[dict[str, Any]]:
        rows = self.query_all(
            "SELECT * FROM findings ORDER BY updated_at DESC LIMIT ?", (int(limit),)
        )
        return [self._finding_row(row) for row in rows]  # type: ignore[misc]

    def update_finding_state(self, finding_id: str, state: str) -> dict[str, Any] | None:
        with self.transaction() as conn:
            conn.execute(
                "UPDATE findings SET state = ?, updated_at = ? WHERE id = ?",
                (state, utc_now(), finding_id),
            )
        return self.get_finding(finding_id)

    def count_by_state(self) -> dict[str, int]:
        rows = self.query_all(
            "SELECT state, COUNT(*) AS count FROM findings GROUP BY state"
        )
        return {row["state"]: int(row["count"]) for row in rows}

    def count_by_priority(self) -> dict[str, int]:
        rows = self.query_all(
            "SELECT priority, COUNT(*) AS count FROM findings GROUP BY priority"
        )
        return {row["priority"]: int(row["count"]) for row in rows}

    # ------------------------------------------------------------------
    # Triage
    # ------------------------------------------------------------------
    def insert_triage(
        self,
        finding_id: str,
        status: str,
        feedback_type: str,
        note: str = "",
        created_at: str | None = None,
    ) -> dict[str, Any]:
        created = created_at or utc_now()
        with self.transaction() as conn:
            cursor = conn.execute(
                """
                INSERT INTO triage (finding_id, status, feedback_type, note, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (finding_id, status, feedback_type, note, created),
            )
            triage_id = int(cursor.lastrowid)
        return {
            "id": triage_id,
            "finding_id": finding_id,
            "status": status,
            "feedback_type": feedback_type,
            "note": note,
            "created_at": created,
        }

    def list_triage(self, finding_id: str | None = None) -> list[dict[str, Any]]:
        if finding_id:
            return self.query_all(
                "SELECT * FROM triage WHERE finding_id = ? ORDER BY id",
                (finding_id,),
            )
        return self.query_all("SELECT * FROM triage ORDER BY id")

    # ------------------------------------------------------------------
    # Patterns
    # ------------------------------------------------------------------
    def insert_pattern_ignore(self, pattern: dict[str, Any]) -> bool:
        """Insert a pattern if its id is new.  Returns True when inserted."""
        return self.upsert_pattern(pattern)

    def get_pattern(self, pattern_id: str) -> dict[str, Any] | None:
        return self.query_one("SELECT * FROM patterns WHERE id = ?", (pattern_id,))

    def upsert_pattern(self, pattern: dict[str, Any]) -> bool:
        """Insert or refresh a pattern definition.

        Weight and description are refreshed from the tuned defaults so an
        existing database picks up changes, while the learned ``occurrences``
        counter is preserved.  Returns ``True`` when the row was newly inserted.
        """
        existed = self.get_pattern(str(pattern["id"])) is not None
        with self.transaction() as conn:
            conn.execute(
                """
                INSERT INTO patterns
                    (id, name, vuln_class, weight, occurrences, description, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    name=excluded.name,
                    vuln_class=excluded.vuln_class,
                    weight=excluded.weight,
                    description=excluded.description,
                    updated_at=excluded.updated_at
                """,
                (
                    pattern["id"],
                    pattern["name"],
                    pattern["vuln_class"],
                    float(pattern["weight"]),
                    int(pattern.get("occurrences", 0)),
                    pattern.get("description", ""),
                    pattern.get("updated_at") or utc_now(),
                ),
            )
        return not existed

    def list_patterns(self) -> list[dict[str, Any]]:
        return self.query_all(
            "SELECT * FROM patterns ORDER BY weight DESC, id ASC"
        )

    def count_patterns(self) -> int:
        row = self.query_one("SELECT COUNT(*) AS count FROM patterns")
        return int(row["count"]) if row else 0

    # ------------------------------------------------------------------
    # Events / sessions / diagnostics
    # ------------------------------------------------------------------
    def insert_event(self, event: str, payload: Any) -> None:
        with self.transaction() as conn:
            conn.execute(
                "INSERT INTO events (event, payload, created_at) VALUES (?, ?, ?)",
                (event, _dumps(payload), utc_now()),
            )

    def insert_recon_session(
        self, target: str, vuln_classes: Any, skills: Any, priority: str
    ) -> None:
        with self.transaction() as conn:
            conn.execute(
                """
                INSERT INTO recon_sessions (target, vuln_classes, skills, priority, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (target, _dumps(vuln_classes), _dumps(skills), priority, utc_now()),
            )

    # ------------------------------------------------------------------
    # Signals (during_testing audit trail)
    # ------------------------------------------------------------------
    def insert_signal(self, scored: dict[str, Any]) -> int:
        """Persist one scored signal so ``during_testing`` leaves an audit trail."""
        with self.transaction() as conn:
            cursor = conn.execute(
                """
                INSERT INTO signals
                    (signal_id, vuln_class, signal, weight, confidence, score,
                     priority, payload, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    str(scored.get("id", "")),
                    str(scored.get("vuln_class", "")),
                    str(scored.get("signal", "")),
                    float(scored.get("weight", 0.0)),
                    float(scored.get("confidence", 0.0)),
                    int(scored.get("score", 0)),
                    str(scored.get("priority", "P4")),
                    _dumps(scored),
                    utc_now(),
                ),
            )
            return int(cursor.lastrowid)

    def list_signals(self, limit: int = 100) -> list[dict[str, Any]]:
        rows = self.query_all(
            "SELECT * FROM signals ORDER BY id DESC LIMIT ?", (int(limit),)
        )
        for row in rows:
            row["payload"] = _loads(row.get("payload"), {})
        return rows

    def count_signals(self) -> int:
        row = self.query_one("SELECT COUNT(*) AS count FROM signals")
        return int(row["count"]) if row else 0

    def diagnostics(self) -> dict[str, Any]:
        findings = self.query_one("SELECT COUNT(*) AS count FROM findings")
        triage = self.query_one("SELECT COUNT(*) AS count FROM triage")
        patterns = self.query_one("SELECT COUNT(*) AS count FROM patterns")
        signals = self.query_one("SELECT COUNT(*) AS count FROM signals")
        orphan_triage = self.query_one(
            """
            SELECT COUNT(*) AS count FROM triage t
            LEFT JOIN findings f ON f.id = t.finding_id
            WHERE f.id IS NULL
            """
        )
        placeholders = ", ".join("?" for _ in FINDING_STATES)
        invalid_states = self.query_one(
            "SELECT COUNT(*) AS count FROM findings "
            "WHERE state IS NULL OR state = '' "
            f"OR state NOT IN ({placeholders})",
            FINDING_STATES,
        )
        return {
            "db_path": self.db_path,
            "findings": int(findings["count"]) if findings else 0,
            "triage": int(triage["count"]) if triage else 0,
            "patterns": int(patterns["count"]) if patterns else 0,
            "signals": int(signals["count"]) if signals else 0,
            "orphan_triage": int(orphan_triage["count"]) if orphan_triage else 0,
            "invalid_states": int(invalid_states["count"]) if invalid_states else 0,
            "integrity": self.connection.execute("PRAGMA integrity_check").fetchone()[0],
        }

    # Compatibility aliases for integrations with different naming.
    save_finding = upsert_finding
    add_finding = upsert_finding
    insert_finding = upsert_finding
    get_findings = list_findings
    all_findings = list_findings
    triage_history = list_triage
    get_patterns = list_patterns
