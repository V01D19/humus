"""Pytest bootstrap: make the hunting package importable from repo root."""

from __future__ import annotations

import sys
from pathlib import Path

HUNTING_ROOT = Path(__file__).resolve().parent
for candidate in (HUNTING_ROOT, HUNTING_ROOT / "scripts"):
    value = str(candidate)
    if value not in sys.path:
        sys.path.insert(0, value)
