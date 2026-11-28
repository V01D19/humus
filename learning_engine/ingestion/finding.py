"""Finding ingestion: validate, normalize, score and persist."""

from __future__ import annotations

from typing import Any

from ..core.storage import Storage, utc_now
from ..core.validation import validate_finding
from ..scoring.engine import SignalScorer


class FindingIngestor:
    def __init__(self, storage: Storage, scorer: SignalScorer | None = None):
        self.storage = storage
        self.scorer = scorer

    def ingest(self, finding: dict[str, Any]) -> dict[str, Any]:
        data = validate_finding(finding)
        now = utc_now()
        existing = self.storage.get_finding(data["id"])
        created_at = existing["created_at"] if existing else now

        confidence = float(data["confidence"])
        raw_score = data.get("score")
        if raw_score is None:
            raw_score = int(round(confidence * 100))
        score = max(0, min(100, int(raw_score)))
        priority = str(data.get("priority") or "")
        if not priority and self.scorer is not None:
            priority = self.scorer.priority_for(score)
        priority = priority or "P4"

        row = self.storage.upsert_finding(
            {
                "id": data["id"],
                "target": data["target"],
                "root_domain": data.get("root_domain", ""),
                "vuln_class": data["vuln_class"],
                "title": data["title"],
                "state": data["state"],
                "severity": data["severity"],
                "confidence": confidence,
                "score": score,
                "priority": priority,
                "evidence": data.get("evidence", ""),
                "metadata": data.get("metadata", {}),
                "created_at": created_at,
                "updated_at": now,
            }
        )
        self.storage.insert_event(
            "after_finding",
            {
                "finding_id": data["id"],
                "state": data["state"],
                "priority": priority,
                "score": score,
            },
        )
        result = {"ok": True, "finding": row, "finding_id": row["id"]}
        for key in (
            "id",
            "target",
            "vuln_class",
            "title",
            "state",
            "severity",
            "confidence",
            "score",
            "priority",
            "created_at",
            "updated_at",
        ):
            result[key] = row[key]
        return result
