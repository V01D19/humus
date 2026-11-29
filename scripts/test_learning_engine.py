"""Contract tests for the learning engine (five hooks + analytics)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

import learning_engine
from learning_engine import Engine, ValidationError
from learning_engine.core.schema import FEEDBACK_TYPES, FINDING_STATES, TRIAGE_STATES
from learning_engine.core.validation import (
    validate_feedback_type,
    validate_state,
    validate_weights,
)

HUNTING = Path(__file__).resolve().parents[1]


@pytest.fixture()
def engine(tmp_path: Path):
    instance = Engine(db_path=tmp_path / "learning.db")
    try:
        yield instance
    finally:
        instance.close()


def base_finding(**overrides):
    payload = {
        "id": "F-001",
        "target": "app.example.com",
        "vuln_class": "sqli",
        "title": "Boolean SQL injection in login",
        "state": "candidate",
        "severity": "high",
        "confidence": 0.8,
    }
    payload.update(overrides)
    return payload


def test_before_recon_documented_shape(engine: Engine) -> None:
    engine.seed_patterns()
    result = engine.before_recon(
        {
            "target": "app.example.com",
            "scope": ["example.com", "*.example.com"],
            "vuln_classes": ["sqli"],
        }
    )
    assert result["ok"] is True
    assert {
        "ok",
        "target",
        "scope",
        "vuln_classes",
        "priority",
        "skills",
        "lessons",
        "patterns",
        "recommendations",
        "generated_at",
    } <= set(result)
    assert result["target"] == "app.example.com"
    assert result["skills"][0] == "recon-methodology"
    assert result["priority"] in {"P1", "P2", "P3", "P4"}
    assert isinstance(result["lessons"], list)
    assert isinstance(result["patterns"], list)
    assert isinstance(result["recommendations"], list)


def test_before_recon_validates_input(engine: Engine) -> None:
    with pytest.raises(ValidationError):
        engine.before_recon({})
    with pytest.raises(ValidationError):
        engine.before_recon({"target": ""})
    with pytest.raises(ValidationError):
        engine.before_recon({"target": "app.example.com", "scope": "example.com"})
    with pytest.raises(ValidationError):
        engine.before_recon({"target": "https://app.example.com/path"})


def test_during_testing_scores_bounded_and_sorted(engine: Engine) -> None:
    result = engine.during_testing(
        [
            {"id": "s-low", "vuln_class": "recon", "signal": "waf_block", "confidence": 0.2},
            {"id": "s-high", "vuln_class": "auth", "signal": "auth_bypass", "confidence": 1.0},
            {"id": "s-mid", "vuln_class": "xss", "signal": "reflected_input", "confidence": 0.6},
        ]
    )
    assert result["ok"] is True
    assert result["count"] == 3
    scores = [signal["score"] for signal in result["signals"]]
    assert scores == sorted(scores, reverse=True)
    assert all(0 <= score <= 100 for score in scores)
    assert result["signals"][0]["id"] == "s-high"
    assert result["highest_priority"] == result["signals"][0]["priority"]


def test_during_testing_scores_bounded_zero_one(engine: Engine) -> None:
    result = engine.during_testing(
        [
            {"id": "s1", "vuln_class": "auth", "signal": "auth_bypass", "confidence": 1.0},
            {"id": "s2", "vuln_class": "recon", "signal": "waf_block", "confidence": 0.2},
            {"id": "s3", "vuln_class": "xss", "signal": "unknown_signal"},
        ]
    )
    for signal in result["signals"]:
        assert 0.0 <= signal["score_ratio"] <= 1.0
        assert 0.0 <= signal["normalized_score"] <= 1.0
        assert 0.0 <= signal["weight"] <= 1.0
        assert 0.0 <= signal["confidence"] <= 1.0
        assert 0 <= signal["score"] <= 100


def test_during_testing_priority_thresholds(engine: Engine) -> None:
    result = engine.during_testing(
        [
            {"id": "high", "vuln_class": "auth", "signal": "auth_bypass", "confidence": 1.0},
            {"id": "mid", "vuln_class": "idor", "signal": "idor_candidate", "confidence": 0.6},
            {"id": "low", "vuln_class": "recon", "signal": "waf_block", "confidence": 0.2},
        ]
    )
    by_id = {signal["id"]: signal for signal in result["signals"]}
    assert by_id["high"]["score"] >= 80
    assert by_id["high"]["priority"] == "P1"
    assert 40 <= by_id["mid"]["score"] < 80
    assert by_id["mid"]["priority"] in {"P2", "P3"}
    assert by_id["low"]["score"] < 40
    assert by_id["low"]["priority"] == "P4"


def test_during_testing_validates_signal_shape(engine: Engine) -> None:
    with pytest.raises(ValidationError):
        engine.during_testing("not-a-list")
    with pytest.raises(ValidationError):
        engine.during_testing([{"id": "x", "signal": "auth_bypass"}])
    with pytest.raises(ValidationError):
        engine.during_testing(
            [{"id": "x", "vuln_class": "auth", "signal": "auth_bypass", "confidence": 2}]
        )


def test_after_finding_persists_documented_shape(engine: Engine) -> None:
    result = engine.after_finding(base_finding())
    assert result["ok"] is True
    finding = result["finding"]
    assert {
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
    } <= set(finding)
    stored = engine.storage.get_finding("F-001")
    assert stored is not None
    assert stored["state"] == "candidate"
    assert stored["target"] == "app.example.com"


def test_after_finding_validates_state_enum(engine: Engine) -> None:
    with pytest.raises(ValidationError):
        engine.after_finding(base_finding(state="bogus"))
    with pytest.raises(ValidationError):
        engine.after_finding(base_finding(severity="catastrophic"))
    with pytest.raises(ValidationError):
        engine.after_finding(base_finding(confidence=1.5))


def test_after_triage_updates_status_and_persists(engine: Engine) -> None:
    engine.after_finding(base_finding())
    result = engine.after_triage(
        "F-001", "confirmed", "true-positive", note="control pair reproduced"
    )
    assert result["ok"] is True
    assert result["status"] == "confirmed"
    assert result["feedback_type"] == "true-positive"
    assert result["triage_id"] > 0
    stored = engine.storage.get_finding("F-001")
    assert stored is not None and stored["state"] == "confirmed"
    history = engine.storage.list_triage("F-001")
    assert len(history) == 1
    assert history[0]["note"] == "control pair reproduced"


def test_after_triage_unknown_finding_returns_not_found(engine: Engine) -> None:
    result = engine.after_triage("missing-id", "confirmed", "true-positive")
    assert result["ok"] is False
    assert result["error"] == "not_found"
    assert result["finding_id"] == "missing-id"
    assert engine.storage.list_triage("missing-id") == []


def test_before_summary_ranks_and_validates(engine: Engine) -> None:
    engine.after_finding(
        base_finding(id="F-critical", severity="critical", confidence=0.7)
    )
    engine.after_finding(base_finding(id="F-high", severity="high", confidence=0.9))
    engine.after_finding(base_finding(id="F-medium", severity="medium", confidence=0.95))

    summary = engine.before_summary()
    assert summary["ok"] is True
    assert summary["total"] == 3
    assert [row["severity"] for row in summary["findings"]] == [
        "critical",
        "high",
        "medium",
    ]
    assert summary["by_state"]["candidate"] == 3

    engine.storage.execute(
        "UPDATE findings SET state = 'bogus' WHERE id = 'F-medium'"
    )
    engine.storage.connection.commit()
    with pytest.raises(ValidationError):
        engine.before_summary()


def test_module_level_facade_with_default_engine(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("LEARNING_ENGINE_DB", str(tmp_path / "facade.db"))
    learning_engine.reset_default_engine()
    try:
        default = learning_engine.get_default_engine()
        default.seed_patterns()
        recall = learning_engine.before_recon(
            {"target": "app.example.com", "vuln_classes": ["xss"]}
        )
        assert recall["ok"] is True
        assert recall["skills"][0] == "recon-methodology"

        scored = learning_engine.during_testing(
            [{"id": "s1", "vuln_class": "xss", "signal": "xss_execution"}]
        )
        assert scored["signals"][0]["priority"] in {"P1", "P2", "P3", "P4"}

        persisted = learning_engine.after_finding(base_finding(id="FAC-1"))
        assert persisted["finding"]["id"] == "FAC-1"

        triaged = learning_engine.after_triage("FAC-1", "confirmed", "true-positive")
        assert triaged["ok"] is True

        summary = learning_engine.before_summary()
        assert summary["total"] == 1
        assert summary["by_state"]["confirmed"] == 1
    finally:
        learning_engine.reset_default_engine()


def test_pattern_analytics_shape(engine: Engine) -> None:
    empty = engine.patterns()
    assert empty["total"] == 0
    assert empty["patterns"] == []
    assert empty["by_class"] == {}

    engine.seed_patterns()
    shape = engine.patterns()
    assert shape["total"] > 0
    assert len(shape["patterns"]) == shape["total"]
    assert shape["top_weight"] > 0
    for pattern in shape["patterns"]:
        assert {"id", "name", "vuln_class", "weight", "occurrences"} <= set(pattern)
    assert sum(shape["by_class"].values()) == shape["total"]


def test_retrieval_returns_seeded_entries(engine: Engine) -> None:
    engine.seed_patterns()
    search = engine.search("tenant")
    assert search["query"] == "tenant"
    assert search["patterns"]
    assert any("tenant" in pattern["name"].lower() for pattern in search["patterns"])

    recall = engine.before_recon(
        {"target": "app.example.com", "vuln_classes": ["idor"]}
    )
    assert recall["patterns"]
    assert all(pattern["vuln_class"] == "idor" for pattern in recall["patterns"])


def test_pattern_seeding_idempotent(engine: Engine) -> None:
    first = engine.seed_patterns()
    second = engine.seed_patterns()
    assert first["seeded"] > 0
    assert second["seeded"] == 0
    assert first["total"] == second["total"]
    assert len(engine.patterns()["patterns"]) == first["total"]


def test_persistence_across_engine_instances(tmp_path: Path) -> None:
    db = tmp_path / "persist.db"
    first = Engine(db_path=db)
    first.seed_patterns()
    first.after_finding(base_finding(id="P-1"))
    first.after_triage("P-1", "confirmed", "true-positive", "persisted")
    first.close()

    second = Engine(db_path=db)
    try:
        summary = second.before_summary()
        assert summary["total"] == 1
        assert summary["findings"][0]["id"] == "P-1"
        assert summary["by_state"]["confirmed"] == 1
        assert len(second.storage.list_triage("P-1")) == 1
        assert second.patterns()["total"] > 0
    finally:
        second.close()


def test_signals_json_weights_validation() -> None:
    payload = json.loads(
        (HUNTING / "learning_engine" / "scoring" / "signals.json").read_text()
    )
    validated = validate_weights(payload)
    assert validated["weights"]
    assert all(0.0 <= float(weight) <= 1.0 for weight in validated["weights"].values())

    bad = json.loads(json.dumps(payload))
    bad["weights"]["auth_bypass"] = 1.5
    with pytest.raises(ValidationError):
        validate_weights(bad)

    empty = json.loads(json.dumps(payload))
    empty["weights"] = {}
    with pytest.raises(ValidationError):
        validate_weights(empty)

    bad_multiplier = json.loads(json.dumps(payload))
    bad_multiplier["class_multipliers"]["sqli"] = 0
    with pytest.raises(ValidationError):
        validate_weights(bad_multiplier)


def test_validation_states_and_feedback_types_documented() -> None:
    assert "confirmed" in FINDING_STATES
    assert "rejected" in FINDING_STATES
    assert "confirmed" in TRIAGE_STATES
    assert "true-positive" in FEEDBACK_TYPES
    assert "false-positive" in FEEDBACK_TYPES
    assert len(set(FINDING_STATES)) == len(FINDING_STATES)
    assert len(set(FEEDBACK_TYPES)) == len(FEEDBACK_TYPES)

    assert validate_state("CONFIRMED") == "confirmed"
    assert validate_feedback_type("True-Positive") == "true-positive"
    with pytest.raises(ValidationError):
        validate_state("not-a-state")
    with pytest.raises(ValidationError):
        validate_feedback_type("not-feedback")
    assert validate_state.__doc__
    assert validate_feedback_type.__doc__


def test_after_finding_candidate_high_confidence_not_p1(engine: Engine) -> None:
    result = engine.after_finding(
        base_finding(severity="critical", confidence=0.8, state="candidate")
    )
    assert result["confidence"] == 0.8
    assert result["impact_score"] == 95
    assert result["priority"] == "P2"


def test_after_finding_confirmed_can_be_p1(engine: Engine) -> None:
    result = engine.after_finding(
        base_finding(severity="critical", confidence=0.2, state="confirmed")
    )
    assert result["impact_score"] == 95
    assert result["priority"] == "P1"


def test_after_triage_partial_mapping_returns_structured_error(engine: Engine) -> None:
    engine.after_finding(base_finding())
    result = engine.after_triage({"finding_id": "F-001"})
    assert result["ok"] is False
    assert result["error"] == "invalid_status"
    assert result["finding_id"] == "F-001"
    assert engine.storage.list_triage("F-001") == []


def test_during_testing_persists_signals(engine: Engine) -> None:
    engine.during_testing(
        [
            {"id": "s1", "vuln_class": "auth", "signal": "auth_bypass", "confidence": 1.0},
            {"id": "s2", "vuln_class": "xss", "signal": "reflected_input", "confidence": 0.6},
        ]
    )
    stored = engine.storage.list_signals()
    assert len(stored) == 2
    assert engine.audit()["signals"] == 2
    assert {row["signal_id"] for row in stored} == {"s1", "s2"}


def test_pattern_seed_updates_existing_weights(engine: Engine) -> None:
    engine.seed_patterns(
        [
            {
                "id": "PAT-X",
                "name": "old",
                "vuln_class": "idor",
                "weight": 0.1,
                "description": "old",
            }
        ]
    )
    engine.seed_patterns(
        [
            {
                "id": "PAT-X",
                "name": "new",
                "vuln_class": "idor",
                "weight": 0.9,
                "description": "new",
            }
        ]
    )
    row = engine.storage.get_pattern("PAT-X")
    assert row is not None
    assert row["weight"] == 0.9
    assert row["description"] == "new"


def test_recon_priority_consistent_fresh_and_seeded(tmp_path: Path) -> None:
    fresh = Engine(db_path=tmp_path / "fresh.db")
    seeded = Engine(db_path=tmp_path / "seeded.db")
    try:
        seeded.seed_patterns()
        context = {"target": "app.example.com", "vuln_classes": ["idor"]}
        assert (
            fresh.before_recon(context)["priority"]
            == seeded.before_recon(context)["priority"]
        )
    finally:
        fresh.close()
        seeded.close()


def test_diagnostics_flags_unknown_state(engine: Engine) -> None:
    engine.after_finding(base_finding())
    engine.storage.execute(
        "UPDATE findings SET state = 'bogus' WHERE id = 'F-001'"
    )
    engine.storage.connection.commit()
    assert engine.audit()["invalid_states"] == 1


def test_graph_route_edges_use_host_nodes() -> None:
    from learning_engine.graph.builder import build_graph

    graph = build_graph(
        [],
        [
            {"host": "api.example.com", "path": "/v1/x"},
            {"host": "api.example.com", "path": "/v1/y"},
        ],
        target="example.com",
    )
    ids = {node["id"] for node in graph["nodes"]}
    assert "api.example.com" in ids
    assert graph["edges"]
    for edge in graph["edges"]:
        assert edge["source"] in ids
        assert edge["source"] == "api.example.com"
