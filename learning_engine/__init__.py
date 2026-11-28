"""Learning engine package.

Public API (five hooks)
-----------------------
- ``before_recon(context)``      recall lessons/patterns before testing.
- ``during_testing(signals)``    score bounded signals and assign priority.
- ``after_finding(finding)``     persist a validated finding.
- ``after_triage(finding_id, status, feedback_type, note)``
- ``before_summary(limit)``      rank findings and aggregate state.

The module-level functions use a lazily created default :class:`Engine`.  Set
``LEARNING_ENGINE_DB`` to point at a different SQLite file (useful in tests).

The facade lives in :mod:`learning_engine.engine`; this package re-exports it
so both ``learning_engine.before_recon`` and
``learning_engine.engine.before_recon`` share one default-engine singleton.
"""

from __future__ import annotations

from .core.schema import (
    FEEDBACK,
    FEEDBACK_TYPES,
    FINDING_STATES,
    PRIORITY_THRESHOLDS,
    SEVERITIES,
    STATES,
    TRIAGE_STATES,
    VALID_FEEDBACK_TYPES,
    VALID_STATES,
)
from .core.validation import ValidationError
from .engine import (
    Engine,
    LearningEngine,
    after_finding,
    after_triage,
    before_recon,
    before_summary,
    during_testing,
    get_default_engine,
    patterns,
    reset_default_engine,
    search,
    seed_patterns,
)

__all__ = [
    "Engine",
    "LearningEngine",
    "ValidationError",
    "FINDING_STATES",
    "STATES",
    "VALID_STATES",
    "TRIAGE_STATES",
    "FEEDBACK_TYPES",
    "FEEDBACK",
    "VALID_FEEDBACK_TYPES",
    "SEVERITIES",
    "PRIORITY_THRESHOLDS",
    "before_recon",
    "during_testing",
    "after_finding",
    "after_triage",
    "before_summary",
    "patterns",
    "seed_patterns",
    "search",
    "get_default_engine",
    "reset_default_engine",
]
