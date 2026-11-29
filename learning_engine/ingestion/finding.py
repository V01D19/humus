"""Finding ingestion: validate, normalize, score and persist.

``confidence`` measures how sure we are that a behavior is real.  ``impact_score``
measures the damage if it is real.  They are independent: a high-confidence
candidate is not automatically P1.  Priority is derived from severity-based
impact, and any unconfirmed state is capped at P2 until the chain is proven.
"""

from __future__ import annotations

from typing import Any

from ..core.storage import Storage, utc_now
from ..core.validation import validate_finding
from ..scoring.engine import SignalScorer

# Severity -> impact score used when the caller does not supply ``impact_score``.
SEVERITY_IMPACT: dict[str, int] = {
    "critical": 95,
    "high": 80,
    "medium": 60,
    "low": 40,
    "info": 10,
}

# States where the impact chain is proven.  Everything else is pre-confirmation
# and cannot be promoted to P1 on confidence alone.
CONFIRMED_STATES = {"confirmed", "reported", "resolved"}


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
        severity = str(data["severity"])
        state = str(data["state"])

        # Impact score is severity-driven (or explicitly supplied).  Confidence
        # is deliberately NOT used as the impact score.
        raw_impact = data.get("impact_score")
        if raw_impact is None:
            raw_impact = data.get("score")
        if raw_impact is None:
            raw_impact = SEVERITY_IMPACT.get(severity, 60)
        impact_score = max(0, min(100, int(raw_impact)))

        priority = str(data.get("priority") or "")
        if not priority and self.scorer is not None:
            priority = self.scorer.priority_for(impact_score)
        priority = priority or "P4"
        if state not in CONFIRMED_STATES and priority == "P1":
            # Unconfirmed findings are leads, not reportable P1 impact.
            priority = "P2"

        row = self.storage.upsert_finding(
            {
                "id": data["id"],
                "target": data["target"],
                "root_domain": data.get("root_domain", ""),
                "vuln_class": data["vuln_class"],
                "title": data["title"],
                "state": state,
                "severity": severity,
                "confidence": confidence,
                "score": impact_score,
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
                "state": state,
                "priority": priority,
                "impact_score": impact_score,
                "confidence": confidence,
            },
        )
        result = {
            "ok": True,
            "finding": row,
            "finding_id": row["id"],
            "impact_score": impact_score,
            "confidence": confidence,
        }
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
