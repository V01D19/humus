"""Triage ingestion: update finding state and record feedback."""

from __future__ import annotations

from typing import Any

from ..core.storage import Storage, utc_now
from ..core.validation import (
    _require_non_empty_str,
    validate_feedback_type,
    validate_triage_state,
)


class TriageIngestor:
    def __init__(self, storage: Storage):
        self.storage = storage

    def triage(
        self,
        finding_id: str,
        status: str,
        feedback_type: str,
        note: str = "",
    ) -> dict[str, Any]:
        finding_id = _require_non_empty_str(finding_id, "finding_id")
        existing = self.storage.get_finding(finding_id)
        if existing is None:
            return {
                "ok": False,
                "error": "not_found",
                "finding_id": finding_id,
                "message": "finding is not present in the learning database",
            }

        state = validate_triage_state(status)
        feedback = validate_feedback_type(feedback_type)
        updated = self.storage.update_finding_state(finding_id, state)
        triage_row = self.storage.insert_triage(
            finding_id, state, feedback, str(note or "")
        )
        self.storage.insert_event(
            "after_triage",
            {
                "finding_id": finding_id,
                "status": state,
                "feedback_type": feedback,
            },
        )
        return {
            "ok": True,
            "finding_id": finding_id,
            "status": state,
            "feedback_type": feedback,
            "note": str(note or ""),
            "triage_id": triage_row["id"],
            "finding": updated,
            "updated_at": updated["updated_at"] if updated else utc_now(),
        }

    def history(self, finding_id: str) -> list[dict[str, Any]]:
        return self.storage.list_triage(finding_id)
