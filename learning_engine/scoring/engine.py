"""Bounded signal scoring.

Each signal produces an integer score in ``[0, 100]`` and a normalized
``score_ratio`` in ``[0, 1]``::

    ratio = clamp(weight * confidence * class_multiplier, 0, 1)
    score = round(100 * ratio)

``weight`` comes from the signal itself when present, otherwise from
``signals.json``.  ``confidence`` defaults to ``1.0``.  The class multiplier
lets high-impact classes (SQLi, SSRF, IDOR) outrank informational ones without
allowing the score to leave its bounds.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from ..core.config import DEFAULT_SIGNALS
from ..core.schema import PRIORITY_THRESHOLDS
from ..core.validation import validate_weights


class SignalScorer:
    def __init__(self, signals_path: str | Path | None = None):
        self.path = Path(signals_path or DEFAULT_SIGNALS).expanduser().resolve()
        with self.path.open("r", encoding="utf-8") as handle:
            payload = json.load(handle)
        self.config = validate_weights(payload)
        self.weights: dict[str, float] = {
            str(key): float(value)
            for key, value in self.config["weights"].items()
        }
        self.class_multipliers: dict[str, float] = {
            str(key): float(value)
            for key, value in self.config.get("class_multipliers", {}).items()
        }
        self.default_weight = float(self.config.get("default_weight", 0.4))
        thresholds = self.config.get("priority_thresholds", {})
        self.thresholds: list[tuple[str, int]] = sorted(
            ((str(name), int(value)) for name, value in thresholds.items()),
            key=lambda item: item[1],
            reverse=True,
        ) or list(PRIORITY_THRESHOLDS)

    def priority_for(self, score: int) -> str:
        bounded = max(0, min(100, int(score)))
        for name, threshold in self.thresholds:
            if bounded >= threshold:
                return name
        return self.thresholds[-1][0] if self.thresholds else "P4"

    def score_signal(self, signal: dict[str, Any]) -> dict[str, Any]:
        base = signal.get("weight")
        if base is None:
            base = self.weights.get(str(signal.get("signal", "")), self.default_weight)
        base = max(0.0, min(1.0, float(base)))
        confidence = max(0.0, min(1.0, float(signal.get("confidence", 1.0))))
        multiplier = self.class_multipliers.get(
            str(signal.get("vuln_class", "")).lower(), 1.0
        )
        raw = max(0.0, min(1.0, base * confidence * multiplier))
        score = int(round(raw * 100))
        return {
            **signal,
            "weight": round(base, 4),
            "confidence": round(confidence, 4),
            "score": score,
            "score_ratio": round(raw, 4),
            "normalized_score": round(raw, 4),
            "priority": self.priority_for(score),
        }

    def rank(self, signals: list[dict[str, Any]]) -> list[dict[str, Any]]:
        scored = [self.score_signal(signal) for signal in signals]
        return sorted(scored, key=lambda item: (-int(item["score"]), str(item["id"])))


def load_signals_config(path: str | Path | None = None) -> dict[str, Any]:
    """Load and validate a signals configuration file."""
    source = Path(path or DEFAULT_SIGNALS).expanduser().resolve()
    with source.open("r", encoding="utf-8") as handle:
        return validate_weights(json.load(handle))


def score(
    signals: list[dict[str, Any]], signals_path: str | Path | None = None
) -> list[dict[str, Any]]:
    """Convenience wrapper around :class:`SignalScorer`."""
    return SignalScorer(signals_path).rank(signals)
