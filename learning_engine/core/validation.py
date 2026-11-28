"""Input validation for the learning engine.

All public hooks validate before touching storage.  Invalid input raises
:class:`ValidationError` (a ``ValueError`` subclass) so callers can treat it as
a normal bad-input error.
"""

from __future__ import annotations

from typing import Any, Iterable, Mapping

from .schema import (
    FEEDBACK_TYPES,
    FINDING_STATES,
    SEVERITIES,
    TRIAGE_STATES,
)


class ValidationError(ValueError):
    """Raised when a hook receives malformed input."""


def _require_mapping(value: Any, name: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise ValidationError(f"{name} must be a mapping/object")
    return value


def _require_non_empty_str(value: Any, name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{name} must be a non-empty string")
    return value.strip()


def validate_state(state: Any, allowed: Iterable[str] = FINDING_STATES) -> str:
    """Validate a finding state against the documented enum."""
    allowed_set = set(allowed)
    value = _require_non_empty_str(state, "state").lower().replace(" ", "-")
    if value not in allowed_set:
        raise ValidationError(
            f"state {value!r} is not one of {sorted(allowed_set)}"
        )
    return value


def validate_triage_state(state: Any) -> str:
    """Validate a triage status against ``TRIAGE_STATES``."""
    return validate_state(state, TRIAGE_STATES)


def validate_feedback_type(feedback_type: Any) -> str:
    """Validate feedback against ``FEEDBACK_TYPES``.

    Hyphen and underscore spellings are both accepted; the supplied spelling is
    preserved so callers can round-trip their own vocabulary.
    """
    value = _require_non_empty_str(feedback_type, "feedback_type").lower().replace(
        " ", "-"
    )
    if value not in FEEDBACK_TYPES:
        raise ValidationError(
            f"feedback_type {value!r} is not one of {list(FEEDBACK_TYPES)}"
        )
    return value


def validate_severity(severity: Any) -> str:
    """Validate severity against ``SEVERITIES``."""
    value = _require_non_empty_str(severity, "severity").lower()
    if value not in SEVERITIES:
        raise ValidationError(f"severity {value!r} is not one of {list(SEVERITIES)}")
    return value


def validate_confidence(confidence: Any) -> float:
    try:
        value = float(confidence)
    except (TypeError, ValueError) as exc:
        raise ValidationError("confidence must be a number between 0 and 1") from exc
    if not 0.0 <= value <= 1.0:
        raise ValidationError("confidence must be between 0 and 1")
    return value


def validate_target(target: Any) -> str:
    value = _require_non_empty_str(target, "target")
    if "/" in value or "\\" in value or " " in value:
        raise ValidationError("target must be a hostname, not a path or URL")
    return value.lower()


def validate_context(context: Any) -> dict[str, Any]:
    """Validate and normalize the ``before_recon`` input."""
    data = dict(_require_mapping(context, "context"))
    if "target" not in data:
        for alias in ("domain", "host", "target_domain", "asset"):
            if alias in data:
                data["target"] = data[alias]
                break
    if "vuln_classes" not in data:
        for alias in ("classes", "vulnerability_classes", "categories"):
            if alias in data:
                data["vuln_classes"] = data[alias]
                break
    data["target"] = validate_target(data.get("target"))
    scope = data.get("scope", [])
    if scope is not None and not isinstance(scope, (list, tuple)):
        raise ValidationError("scope must be a list of strings")
    data["scope"] = [str(item) for item in (scope or [])]
    classes = data.get("vuln_classes", [])
    if classes is not None and not isinstance(classes, (list, tuple)):
        raise ValidationError("vuln_classes must be a list of strings")
    data["vuln_classes"] = [str(item) for item in (classes or [])]
    return data


def validate_signal(signal: Any) -> dict[str, Any]:
    """Validate one signal object used by ``during_testing``."""
    data = dict(_require_mapping(signal, "signal"))
    if "id" not in data:
        for alias in ("finding_id", "signal_id", "name"):
            if alias in data:
                data["id"] = data[alias]
                break
    if "vuln_class" not in data:
        for alias in ("class", "category", "vulnerability_class"):
            if alias in data:
                data["vuln_class"] = data[alias]
                break
    if "signal" not in data:
        for alias in ("type", "signal_type", "kind"):
            if alias in data:
                data["signal"] = data[alias]
                break
    for field in ("id", "vuln_class", "signal"):
        data[field] = _require_non_empty_str(data.get(field), field)
    data["id"] = str(data["id"])
    data["vuln_class"] = str(data["vuln_class"]).lower()
    data["signal"] = str(data["signal"]).lower()
    if "confidence" in data:
        data["confidence"] = validate_confidence(data["confidence"])
    if "weight" in data:
        data["weight"] = validate_confidence(data["weight"])
    return data


def validate_signals(signals: Any) -> list[dict[str, Any]]:
    """Validate a list of signals, accepting ``{"signals": [...]}`` too."""
    if isinstance(signals, Mapping):
        signals = signals.get("signals")
    if not isinstance(signals, (list, tuple)):
        raise ValidationError("signals must be a list")
    return [validate_signal(signal) for signal in signals]


def validate_finding(finding: Any) -> dict[str, Any]:
    """Validate and normalize a finding for ``after_finding``.

    Common aliases (``finding_id``, ``class``, ``status``, ``domain``) are
    accepted so integrations can map their own vocabulary without a shim.
    """
    data = dict(_require_mapping(finding, "finding"))
    if "id" not in data:
        for alias in ("finding_id", "findingId", "uuid"):
            if alias in data:
                data["id"] = data[alias]
                break
    if "target" not in data:
        for alias in ("domain", "host", "target_domain", "asset"):
            if alias in data:
                data["target"] = data[alias]
                break
    if "vuln_class" not in data:
        for alias in ("class", "category", "vulnerability_class"):
            if alias in data:
                data["vuln_class"] = data[alias]
                break
    if "title" not in data:
        data["title"] = data.get("name") or data.get("summary")
    if "state" not in data:
        data["state"] = data.get("status", "candidate")
    data["id"] = _require_non_empty_str(data.get("id"), "id")
    data["target"] = validate_target(data.get("target"))
    data["vuln_class"] = _require_non_empty_str(
        data.get("vuln_class"), "vuln_class"
    ).lower()
    if not data.get("title"):
        data["title"] = data["id"]
    data["title"] = _require_non_empty_str(data.get("title"), "title")
    data["state"] = validate_state(data.get("state", "candidate"))
    data["severity"] = validate_severity(data.get("severity", "medium"))
    data["confidence"] = validate_confidence(data.get("confidence", 0.5))
    data.setdefault("root_domain", "")
    data.setdefault("evidence", "")
    data.setdefault("metadata", {})
    return data


def validate_weights(payload: Any) -> dict[str, Any]:
    """Validate ``signals.json`` weights and thresholds."""
    data = dict(_require_mapping(payload, "signals config"))
    scale = data.get("scale", {"min": 0.0, "max": 1.0})
    if not isinstance(scale, Mapping):
        raise ValidationError("scale must be an object")
    minimum = float(scale.get("min", 0.0))
    maximum = float(scale.get("max", 1.0))
    if not 0.0 <= minimum < maximum <= 1.0:
        raise ValidationError("scale must satisfy 0 <= min < max <= 1")

    weights = data.get("weights")
    if not isinstance(weights, Mapping):
        weights = data.get("signal_weights")
    if not isinstance(weights, Mapping) or not weights:
        raise ValidationError("weights must be a non-empty object")
    data["weights"] = weights
    for name, value in weights.items():
        try:
            numeric = float(value)
        except (TypeError, ValueError) as exc:
            raise ValidationError(f"weight {name!r} must be numeric") from exc
        if not minimum <= numeric <= maximum:
            raise ValidationError(
                f"weight {name!r} must be between {minimum} and {maximum}"
            )

    multipliers = data.get("class_multipliers", data.get("multipliers", {}))
    if not isinstance(multipliers, Mapping):
        raise ValidationError("class_multipliers must be an object")
    data["class_multipliers"] = multipliers
    for name, value in multipliers.items():
        try:
            numeric = float(value)
        except (TypeError, ValueError) as exc:
            raise ValidationError(
                f"class multiplier {name!r} must be numeric"
            ) from exc
        if numeric <= 0:
            raise ValidationError(f"class multiplier {name!r} must be > 0")

    thresholds = data.get("priority_thresholds", data.get("thresholds", {}))
    if not isinstance(thresholds, Mapping):
        raise ValidationError("priority_thresholds must be an object")
    data["priority_thresholds"] = thresholds
    values = [int(value) for value in thresholds.values()]
    if values != sorted(values, reverse=True):
        raise ValidationError("priority_thresholds must be descending")
    return data


# Compatibility aliases used by integrations.
validate_signals_config = validate_weights
validate_finding_state = validate_state
validate_triage_status = validate_triage_state
