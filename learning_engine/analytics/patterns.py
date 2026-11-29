"""Pattern analytics and idempotent pattern seeding."""

from __future__ import annotations

from typing import Any

from ..core.storage import Storage

DEFAULT_PATTERNS: list[dict[str, Any]] = [
    {
        "id": "PAT-001",
        "name": "Tenant id trusted from client",
        "vuln_class": "idor",
        "weight": 0.9,
        "description": "A client-supplied tenant/owner field changes the data scope.",
    },
    {
        "id": "PAT-002",
        "name": "GraphQL node lookup without authorization",
        "vuln_class": "idor",
        "weight": 0.85,
        "description": "node(id:) or nested lookups bypass object-level checks.",
    },
    {
        "id": "PAT-003",
        "name": "Reset token not bound to user",
        "vuln_class": "auth",
        "weight": 0.95,
        "description": "Password-reset tokens are reusable or valid for another account.",
    },
    {
        "id": "PAT-004",
        "name": "Server fetches user-controlled URL",
        "vuln_class": "ssrf",
        "weight": 0.9,
        "description": "A backend fetch reaches internal or metadata endpoints.",
    },
    {
        "id": "PAT-005",
        "name": "Upload served inline from app origin",
        "vuln_class": "upload",
        "weight": 0.9,
        "description": "Stored content is returned with an executable content type.",
    },
    {
        "id": "PAT-006",
        "name": "Public bucket with customer exports",
        "vuln_class": "cloud",
        "weight": 0.85,
        "description": "Bucket listing or object read exposes sensitive exports.",
    },
    {
        "id": "PAT-007",
        "name": "Race on coupon or balance update",
        "vuln_class": "logic",
        "weight": 0.7,
        "description": "Concurrent requests violate a balance or usage invariant.",
    },
    {
        "id": "PAT-008",
        "name": "XML parser with DTD enabled",
        "vuln_class": "xxe",
        "weight": 0.85,
        "description": "External entities resolve files or internal URLs.",
    },
    {
        "id": "PAT-009",
        "name": "Reflected input in an executable sink",
        "vuln_class": "xss",
        "weight": 0.8,
        "description": "User input reaches HTML/JS without context-aware encoding.",
    },
    {
        "id": "PAT-010",
        "name": "Error signature with stable differential",
        "vuln_class": "sqli",
        "weight": 0.75,
        "description": "A control pair proves query interpretation, not just an error.",
    },
    {
        "id": "PAT-011",
        "name": "CORS with credentials from attacker origin",
        "vuln_class": "client",
        "weight": 0.7,
        "description": "Sensitive authenticated data is readable cross-origin.",
    },
    {
        "id": "PAT-012",
        "name": "Versioned API with weaker authorization",
        "vuln_class": "api",
        "weight": 0.65,
        "description": "An older API version exposes objects the UI protects.",
    },
]


class PatternAnalytics:
    def __init__(self, storage: Storage):
        self.storage = storage

    def seed(self, patterns: list[dict[str, Any]] | None = None) -> dict[str, Any]:
        inserted = 0
        updated = 0
        for pattern in patterns or DEFAULT_PATTERNS:
            if self.storage.upsert_pattern(pattern):
                inserted += 1
            else:
                updated += 1
        total = self.storage.count_patterns()
        return {
            "ok": True,
            "seeded": inserted,
            "inserted": inserted,
            "updated": updated,
            "total": total,
            "count": total,
        }

    def summary(self) -> dict[str, Any]:
        patterns = self.storage.list_patterns()
        by_class: dict[str, int] = {}
        for pattern in patterns:
            key = str(pattern.get("vuln_class", "unknown"))
            by_class[key] = by_class.get(key, 0) + 1
        return {
            "patterns": patterns,
            "items": patterns,
            "total": len(patterns),
            "count": len(patterns),
            "by_class": by_class,
            "top_weight": float(patterns[0]["weight"]) if patterns else 0.0,
        }
