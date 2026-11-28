"""Shared helpers for the offline writeup pipeline."""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any

SCRIPT_PATH = Path(__file__).resolve()


def hunting_root() -> Path:
    """Resolve the hunting root, honouring ``HUNTING_ROOT`` for test isolation."""
    override = os.environ.get("HUNTING_ROOT")
    if override:
        return Path(override).expanduser().resolve()
    return SCRIPT_PATH.parents[1]


def slugify(value: str) -> str:
    cleaned = re.sub(r"[^a-z0-9]+", "-", value.lower()).strip("-")
    return cleaned or "untitled"


def parse_frontmatter(text: str) -> tuple[dict[str, str], str]:
    """Parse a simple YAML-like frontmatter block.

    Returns ``(metadata, body)``.  Raises ``ValueError`` when the block is
    missing or unterminated so callers can record a precise reject reason.
    """
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        raise ValueError("missing frontmatter opening delimiter")
    metadata: dict[str, str] = {}
    end = None
    for index, line in enumerate(lines[1:], start=1):
        if line.strip() == "---":
            end = index
            break
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if ":" not in line:
            raise ValueError(f"invalid frontmatter line {index + 1}: {line!r}")
        key, value = line.split(":", 1)
        key = key.strip().lower()
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
            value = value[1:-1]
        metadata[key] = value
    if end is None:
        raise ValueError("missing frontmatter closing delimiter")
    body = "\n".join(lines[end + 1 :]).strip()
    return metadata, body


def write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )


def read_processed(root: Path | None = None) -> list[dict[str, Any]]:
    root = root or hunting_root()
    entries: list[dict[str, Any]] = []
    directory = root / "writeups" / "processed"
    if not directory.is_dir():
        return entries
    for path in sorted(directory.glob("*.md")):
        text = path.read_text(encoding="utf-8")
        try:
            metadata, body = parse_frontmatter(text)
        except ValueError:
            continue
        metadata["slug"] = path.stem
        metadata["path"] = path.relative_to(root).as_posix()
        metadata["body"] = body
        entries.append(metadata)
    return entries


def extract_lessons(entries: list[dict[str, Any]]) -> list[dict[str, str]]:
    pattern = re.compile(r"^\s*(?:lesson|takeaway|key lesson)\s*:\s*(.+)$", re.I)
    lessons: list[dict[str, str]] = []
    for entry in entries:
        vuln_class = str(entry.get("vuln_class") or "general").lower()
        source = str(entry.get("source") or entry.get("slug") or "unknown")
        for line in str(entry.get("body", "")).splitlines():
            match = pattern.match(line)
            if match:
                lessons.append(
                    {
                        "class": vuln_class,
                        "lesson": match.group(1).strip(),
                        "source": source,
                    }
                )
    return lessons
