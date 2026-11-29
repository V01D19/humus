"""Public learning engine API (five hooks)."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Mapping

from .analytics.patterns import DEFAULT_PATTERNS, PatternAnalytics
from .core.config import EngineConfig
from .core.schema import SEVERITY_RANK
from .core.storage import Storage, utc_now
from .core.validation import (
    ValidationError,
    validate_context,
    validate_finding,
    validate_signals,
    validate_state,
)
from .ingestion.finding import FindingIngestor
from .ingestion.triage import TriageIngestor
from .retrieval.search import Retriever
from .scoring.engine import SignalScorer

HIGH_IMPACT_CLASSES = {"auth", "idor", "ssrf", "sqli", "xxe", "upload", "cloud"}


def _resolve_skills(scenario: str) -> list[str]:
    """Resolve skills without making the engine depend on the CLI package."""
    try:
        scripts = Path(__file__).resolve().parents[1] / "scripts"
        if str(scripts) not in sys.path:
            sys.path.insert(0, str(scripts))
        import skill_registry  # type: ignore

        return list(skill_registry.resolve_scenario(scenario)["skills"])
    except Exception:  # noqa: BLE001 - recall must not fail closed
        return ["recon-methodology"]


class Engine:
    """SQLite-backed learning engine.

    Parameters are optional; paths resolve from ``EngineConfig`` and can be
    overridden with ``LEARNING_ENGINE_DB``, ``LEARNING_SIGNALS`` and
    ``LEARNING_MEMORY_DIR``.
    """

    def __init__(
        self,
        db_path: str | Path | None = None,
        signals_path: str | Path | None = None,
        memory_dir: str | Path | None = None,
    ):
        self.config = EngineConfig.resolve(db_path, signals_path, memory_dir)
        self.storage = Storage(self.config.db_path)
        self.storage.initialize()
        self.scorer = SignalScorer(self.config.signals_path)
        self.finding_ingestor = FindingIngestor(self.storage, self.scorer)
        self.triage_ingestor = TriageIngestor(self.storage)
        self.retriever = Retriever(self.storage, self.config.memory_dir)
        self.pattern_analytics = PatternAnalytics(self.storage)

    # ------------------------------------------------------------------
    # Hook 1: before_recon
    # ------------------------------------------------------------------
    def before_recon(self, context: dict[str, Any]) -> dict[str, Any]:
        data = validate_context(context)
        target = data["target"]
        vuln_classes = data["vuln_classes"]
        scenario = str(data.get("scenario") or " ".join(vuln_classes) or target)
        skills = _resolve_skills(scenario)
        recalled = self.retriever.recall(target, vuln_classes)
        priority = self._recon_priority(vuln_classes, recalled["patterns"])

        recommendations: list[str] = []
        if recalled["lessons"]:
            recommendations.append(
                f"Apply {len(recalled['lessons'])} recalled lesson(s) before testing."
            )
        if recalled["patterns"]:
            recommendations.append(
                "Prioritize matching patterns: "
                + ", ".join(str(p["name"]) for p in recalled["patterns"][:3])
            )
        if "recon-methodology" in skills:
            recommendations.append("Capture a baseline before any active test.")
        recommendations.append("Record hypotheses as candidate findings, not bugs.")

        generated_at = utc_now()
        self.storage.insert_recon_session(target, vuln_classes, skills, priority)
        self.storage.insert_event(
            "before_recon",
            {"target": target, "priority": priority, "skills": skills},
        )
        return {
            "ok": True,
            "target": target,
            "domain": target,
            "scope": data["scope"],
            "vuln_classes": vuln_classes,
            "classes": vuln_classes,
            "priority": priority,
            "skills": skills,
            "suggested_skills": skills,
            "lessons": recalled["lessons"],
            "recalled_lessons": recalled["lessons"],
            "patterns": recalled["patterns"],
            "matched_patterns": recalled["patterns"],
            "recommendations": recommendations,
            "generated_at": generated_at,
        }

    @staticmethod
    def _recon_priority(vuln_classes: list[str], patterns: list[dict[str, Any]]) -> str:
        classes = {str(item).lower() for item in vuln_classes}
        weights = [float(p.get("weight", 0)) for p in patterns]
        if not weights:
            # A fresh DB has no recalled patterns yet.  Fall back to the tuned
            # default weights so priority is identical before and after seeding.
            weights = [
                float(p["weight"])
                for p in DEFAULT_PATTERNS
                if str(p.get("vuln_class", "")).lower() in classes
            ]
        top = max(weights, default=0.0)
        if top >= 0.9:
            return "P1"
        if classes & HIGH_IMPACT_CLASSES or top >= 0.7:
            return "P2"
        if classes or patterns:
            return "P3"
        return "P4"

    # ------------------------------------------------------------------
    # Hook 2: during_testing
    # ------------------------------------------------------------------
    def during_testing(self, signals: list[dict[str, Any]]) -> dict[str, Any]:
        validated = validate_signals(signals)
        if len(validated) > self.config.max_signals:
            raise ValidationError(
                f"too many signals ({len(validated)} > {self.config.max_signals})"
            )
        ranked = self.scorer.rank(validated)
        # Persist every scored signal so there is an auditable trail even when
        # the session ends without a finding.
        for signal in ranked:
            self.storage.insert_signal(signal)
        return {
            "ok": True,
            "signals": ranked,
            "results": ranked,
            "scored": ranked,
            "count": len(ranked),
            "persisted": len(ranked),
            "highest_priority": ranked[0]["priority"] if ranked else "P4",
            "generated_at": utc_now(),
        }

    # ------------------------------------------------------------------
    # Hook 3: after_finding
    # ------------------------------------------------------------------
    def after_finding(self, finding: dict[str, Any]) -> dict[str, Any]:
        return self.finding_ingestor.ingest(finding)

    # ------------------------------------------------------------------
    # Hook 4: after_triage
    # ------------------------------------------------------------------
    def after_triage(
        self,
        finding_id: str | Mapping[str, Any],
        status: str | None = None,
        feedback_type: str | None = None,
        note: str = "",
    ) -> dict[str, Any]:
        # Accept either positional arguments or a single triage mapping.
        if isinstance(finding_id, Mapping):
            payload = dict(finding_id)
            finding_id = (
                payload.get("finding_id") or payload.get("id") or payload.get("finding")
            )
            status = status or payload.get("status") or payload.get("state")
            feedback_type = (
                feedback_type
                or payload.get("feedback_type")
                or payload.get("feedback")
            )
            note = note or str(payload.get("note", ""))
        return self.triage_ingestor.triage(
            finding_id, status, feedback_type, note  # type: ignore[arg-type]
        )

    # ------------------------------------------------------------------
    # Hook 5: before_summary
    # ------------------------------------------------------------------
    def before_summary(self, limit: int = 10) -> dict[str, Any]:
        limit = max(1, int(limit))
        rows = self.storage.list_findings(limit=limit)
        validated: list[dict[str, Any]] = []
        for row in rows:
            validate_finding(row)  # raises on corrupt persisted state
            validate_state(row["state"])
            validated.append(row)
        ranked = sorted(
            validated,
            key=lambda row: (
                SEVERITY_RANK.get(str(row.get("severity", "medium")), 99),
                -float(row.get("confidence", 0)),
                str(row.get("updated_at", "")),
            ),
        )
        return {
            "ok": True,
            "generated_at": utc_now(),
            "total": len(ranked),
            "findings": ranked,
            "ranked": ranked,
            "items": ranked,
            "finding_ids": [row["id"] for row in ranked],
            "by_state": self.storage.count_by_state(),
            "by_priority": self.storage.count_by_priority(),
            "top_patterns": self.storage.list_patterns()[:5],
        }

    # ------------------------------------------------------------------
    # Analytics / lifecycle
    # ------------------------------------------------------------------
    def patterns(self) -> dict[str, Any]:
        return self.pattern_analytics.summary()

    # Compatibility aliases.
    pattern_summary = patterns

    def analytics(self) -> dict[str, Any]:
        return self.patterns()

    def seed_patterns(
        self, patterns: list[dict[str, Any]] | None = None
    ) -> dict[str, Any]:
        return self.pattern_analytics.seed(patterns)

    def search(self, text: str, limit: int = 10) -> dict[str, Any]:
        return self.retriever.search(text, limit=limit)

    def audit(self) -> dict[str, Any]:
        return self.storage.diagnostics()

    def close(self) -> None:
        self.storage.close()

    def __enter__(self) -> "Engine":
        return self

    def __exit__(self, *exc_info: Any) -> None:
        self.close()


# Alias used by integrations that prefer the longer name.
LearningEngine = Engine

_MODULE_ENGINE: Engine | None = None


def get_default_engine() -> Engine:
    global _MODULE_ENGINE
    if _MODULE_ENGINE is None:
        _MODULE_ENGINE = Engine()
    return _MODULE_ENGINE


def reset_default_engine() -> None:
    global _MODULE_ENGINE
    if _MODULE_ENGINE is not None:
        _MODULE_ENGINE.close()
        _MODULE_ENGINE = None


# Module-level facade (also re-exported from ``learning_engine``).
def before_recon(context: dict[str, Any]) -> dict[str, Any]:
    return get_default_engine().before_recon(context)


def during_testing(signals: list[dict[str, Any]]) -> dict[str, Any]:
    return get_default_engine().during_testing(signals)


def after_finding(finding: dict[str, Any]) -> dict[str, Any]:
    return get_default_engine().after_finding(finding)


def after_triage(
    finding_id: str | dict[str, Any],
    status: str | None = None,
    feedback_type: str | None = None,
    note: str = "",
) -> dict[str, Any]:
    return get_default_engine().after_triage(finding_id, status, feedback_type, note)


def before_summary(limit: int = 10) -> dict[str, Any]:
    return get_default_engine().before_summary(limit)


def patterns() -> dict[str, Any]:
    return get_default_engine().patterns()


def seed_patterns(patterns: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    return get_default_engine().seed_patterns(patterns)


def search(text: str, limit: int = 10) -> dict[str, Any]:
    return get_default_engine().search(text, limit=limit)
