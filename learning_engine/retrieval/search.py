"""Retrieval: recall lessons and patterns for a new target."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Iterable

from ..core.storage import Storage

LESSON_RE = re.compile(r"^-\s+\[([^\]]+)\]\s+(.+?)(?:\s+\(source:\s*(.+?)\))?\s*$")


class Retriever:
    def __init__(self, storage: Storage, memory_dir: str | Path | None = None):
        self.storage = storage
        self.memory_dir = Path(memory_dir).expanduser().resolve() if memory_dir else None

    def lessons(self) -> list[dict[str, str]]:
        path = (self.memory_dir / "report-lessons.md") if self.memory_dir else None
        if path is None or not path.is_file():
            return []
        lessons: list[dict[str, str]] = []
        for line in path.read_text(encoding="utf-8").splitlines():
            match = LESSON_RE.match(line.strip())
            if not match:
                continue
            lessons.append(
                {
                    "class": match.group(1).strip().lower(),
                    "lesson": match.group(2).strip(),
                    "source": (match.group(3) or "internal").strip(),
                }
            )
        return lessons

    def recall(
        self,
        target: str,
        vuln_classes: Iterable[str] | None = None,
        limit: int = 10,
    ) -> dict[str, Any]:
        classes = {str(item).lower() for item in (vuln_classes or [])}
        lessons = self.lessons()
        if classes:
            matching_lessons = [
                lesson
                for lesson in lessons
                if lesson["class"] in classes or lesson["class"] == "methodology"
            ]
        else:
            matching_lessons = lessons
        patterns = self.storage.list_patterns()
        if classes:
            patterns = [
                pattern
                for pattern in patterns
                if str(pattern.get("vuln_class", "")).lower() in classes
            ]
        return {
            "target": target,
            "lessons": matching_lessons[:limit],
            "patterns": patterns[:limit],
        }

    def search(self, text: str, limit: int = 10) -> dict[str, Any]:
        needle = str(text or "").strip().lower()
        lessons = [
            lesson for lesson in self.lessons() if needle in lesson["lesson"].lower()
        ]
        patterns = [
            pattern
            for pattern in self.storage.list_patterns()
            if needle in str(pattern.get("name", "")).lower()
            or needle in str(pattern.get("description", "")).lower()
        ]
        return {"query": text, "lessons": lessons[:limit], "patterns": patterns[:limit]}
