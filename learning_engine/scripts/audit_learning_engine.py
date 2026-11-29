#!/usr/bin/env python3
"""Audit the learning engine database.

Checks SQLite integrity, orphaned triage rows, invalid states and basic counts.
Exit 0 when healthy, 1 when an anomaly is found.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

HUNTING_ROOT = Path(__file__).resolve().parents[2]
if str(HUNTING_ROOT) not in sys.path:
    sys.path.insert(0, str(HUNTING_ROOT))

from learning_engine import Engine, ValidationError  # noqa: E402


def audit(db_path: str | None = None, seed: bool = False) -> dict:
    engine = Engine(db_path=db_path)
    try:
        if seed:
            engine.seed_patterns()
        report = engine.audit()
        try:
            findings = engine.before_summary(limit=50)
        except ValidationError as exc:
            # A corrupt persisted state must fail the audit, not crash it.
            report["summary"] = {
                "total_findings": 0,
                "by_state": {},
                "by_priority": {},
                "error": str(exc),
            }
            report["ok"] = False
            return report
        report["summary"] = {
            "total_findings": findings["total"],
            "by_state": findings["by_state"],
            "by_priority": findings["by_priority"],
        }
        report["ok"] = (
            report.get("integrity") == "ok"
            and report.get("orphan_triage", 0) == 0
            and report.get("invalid_states", 0) == 0
        )
        return report
    finally:
        engine.close()


def main() -> int:
    parser = argparse.ArgumentParser(description="Audit the learning engine.")
    parser.add_argument("--db", default=None, help="SQLite database path")
    parser.add_argument("--seed", action="store_true", help="seed default patterns")
    parser.add_argument(
        "--report-only",
        action="store_true",
        help="audit without seeding (default behavior; compatibility alias)",
    )
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    args = parser.parse_args()

    report = audit(args.db, seed=args.seed and not args.report_only)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print("learning engine audit")
        for key in ("db_path", "findings", "triage", "patterns", "orphan_triage", "invalid_states", "integrity"):
            print(f"  {key}: {report.get(key)}")
        print(f"  ok: {report.get('ok')}")
    return 0 if report.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
