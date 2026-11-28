"""Configuration for the learning engine."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

PACKAGE_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_DB = PACKAGE_ROOT / "memory" / "learning.db"
DEFAULT_SIGNALS = PACKAGE_ROOT / "scoring" / "signals.json"
DEFAULT_MEMORY_DIR = PACKAGE_ROOT.parent / "memory"


@dataclass(frozen=True)
class EngineConfig:
    """Resolved paths and limits for one engine instance."""

    db_path: Path
    signals_path: Path = field(default=DEFAULT_SIGNALS)
    memory_dir: Path = field(default=DEFAULT_MEMORY_DIR)
    summary_limit: int = 50
    max_signals: int = 500

    @classmethod
    def resolve(
        cls,
        db_path: str | Path | None = None,
        signals_path: str | Path | None = None,
        memory_dir: str | Path | None = None,
    ) -> "EngineConfig":
        db_override = (
            db_path
            or os.environ.get("LEARNING_ENGINE_DB")
            or os.environ.get("LEARNING_DB")
            or os.environ.get("HUNTING_DB")
            or DEFAULT_DB
        )
        resolved_db = Path(db_override).expanduser()
        if str(resolved_db) != ":memory:":
            resolved_db = resolved_db.resolve()
        signals_override = (
            signals_path
            or os.environ.get("LEARNING_SIGNALS")
            or os.environ.get("LEARNING_SIGNALS_PATH")
            or DEFAULT_SIGNALS
        )
        resolved_signals = Path(signals_override).expanduser().resolve()
        memory_override = (
            memory_dir
            or os.environ.get("LEARNING_MEMORY_DIR")
            or os.environ.get("HUNTING_MEMORY_DIR")
            or DEFAULT_MEMORY_DIR
        )
        resolved_memory = Path(memory_override).expanduser().resolve()
        return cls(
            db_path=resolved_db,
            signals_path=resolved_signals,
            memory_dir=resolved_memory,
        )
