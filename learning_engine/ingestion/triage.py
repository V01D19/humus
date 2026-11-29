"""Triage ingestion: update finding state and record feedback."""

from __future__ import annotations

from typing import Any

from ..core.storage import Storage, utc_now
from ..core.validation import (
    ValidationError,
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
        try:
            finding_id = _require_non_empty_str(finding_id, "finding_id")
        except ValidationError as exc:
            return {
                "ok": False,
                "error": "invalid_finding_id",
                "message": str(exc),
            }

        existing = self.storage.get_finding(finding_id)
        if existing is None:
            return {
                "ok": False,
                "error": "not_found",
                "finding_id": finding_id,
                "message": "finding is not present in the learning database",
            }

        try:
            state = validate_triage_state(status)
        except ValidationError as exc:
            return {
                "ok": False,
                "error": "invalid_status",
                "finding_id": finding_id,
                "message": str(exc),
            }
        try:
            feedback = validate_feedback_type(feedback_type)
        except ValidationError as exc:
            return {
                "ok": False,
                "error": "invalid_feedback_type",
                "finding_id": finding_id,
                "message": str(exc),
            }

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
