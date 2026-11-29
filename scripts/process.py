#!/usr/bin/env python3
"""Stage 2: validate raw writeups and build structured processed entries.

Malformed inputs are skipped and recorded in ``writeups/metadata/rejects.json``.
With ``--screen`` the command exits 2 when any reject is found, which makes it
usable as a CI gate.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

from pipeline_common import hunting_root, parse_frontmatter, slugify, write_json

# Core fields gate ingestion.  The remaining fields are the documented
# structured entry contract; they are always emitted so downstream memory and
# analytics can rely on a stable shape even for sparse public writeups.
REQUIRED = ("title", "source", "vuln_class")
STRUCTURED = (
    "date",
    "entry_point",
    "precondition",
    "trust_boundary",
    "bypass",
    "proof_method",
    "fp_trap",
    "chain_opportunity",
    "tags",
)


def _one_line(value: object) -> str:
    return " ".join(str(value or "").split())


def _tag_list(value: object) -> list[str]:
    if isinstance(value, (list, tuple)):
        raw = [str(item) for item in value]
    else:
        raw = str(value or "").replace(";", ",").split(",")
    tags: list[str] = []
    for item in raw:
        tag = slugify(item)
        if tag and tag not in tags:
            tags.append(tag)
    return tags


def process(root: Path | None = None, screen: bool = False) -> dict:
    root = root or hunting_root()
    raw_dir = root / "writeups" / "raw"
    processed_dir = root / "writeups" / "processed"
    metadata_dir = root / "writeups" / "metadata"
    processed_dir.mkdir(parents=True, exist_ok=True)
    metadata_dir.mkdir(parents=True, exist_ok=True)

    summary = {
        "ok": True,
        "processed": 0,
        "rejected": 0,
        "duplicates": 0,
        "entries": [],
        "rejects": [],
        "skipped": [],
        "warnings": [],
    }
    if not raw_dir.is_dir():
        raw_dir.mkdir(parents=True, exist_ok=True)
        summary["warning"] = f"raw directory was missing and was created: {raw_dir}"

    # Triple-layer deduplication: exact source URL, normalized title, and a
    # content hash of the first 300 body characters.  The first file wins.
    seen_sources: set[str] = set()
    seen_titles: set[str] = set()
    seen_hashes: set[str] = set()

    # Recurse into per-source subdirectories, but never ingest the conflict
    # quarantine directory.
    raw_files = sorted(
        path
        for path in raw_dir.rglob("*.md")
        if "conflicts" not in path.relative_to(raw_dir).parts
    )

    for path in raw_files:
        try:
            text = path.read_text(encoding="utf-8")
            metadata, body = parse_frontmatter(text)
            missing = [key for key in REQUIRED if not metadata.get(key)]
            if missing:
                raise ValueError("missing required fields: " + ", ".join(missing))
            if not body:
                raise ValueError("empty body")
        except (ValueError, OSError) as exc:
            summary["rejected"] += 1
            summary["rejects"].append({"file": path.name, "reason": str(exc)})
            continue

        source_key = _one_line(metadata.get("source", "")).lower()
        title_key = _one_line(metadata.get("title", "")).lower()
        content_hash = hashlib.sha256(body[:300].encode("utf-8")).hexdigest()
        duplicate_reason = None
        if source_key and source_key in seen_sources:
            duplicate_reason = "duplicate source URL"
        elif title_key and title_key in seen_titles:
            duplicate_reason = "duplicate normalized title"
        elif content_hash in seen_hashes:
            duplicate_reason = "duplicate content hash"
        if duplicate_reason:
            summary["duplicates"] += 1
            summary["skipped"].append(
                {"file": path.relative_to(raw_dir).as_posix(), "reason": duplicate_reason}
            )
            continue
        if source_key:
            seen_sources.add(source_key)
        if title_key:
            seen_titles.add(title_key)
        seen_hashes.add(content_hash)

        relative = path.relative_to(raw_dir).with_suffix("").as_posix()
        slug = slugify(relative.replace("/", "-"))
        date_value = _one_line(metadata.get("date") or metadata.get("published"))
        tags = _tag_list(metadata.get("tags", ""))
        structured = {
            field: _one_line(metadata.get(field, ""))
            for field in STRUCTURED
            if field != "tags"
        }
        structured["date"] = date_value
        structured["tags"] = ", ".join(tags)
        missing = [field for field in STRUCTURED if not structured.get(field)]
        if missing:
            summary["warnings"].append(
                {
                    "file": path.name,
                    "reason": "missing structured fields: " + ", ".join(missing),
                }
            )

        entry = {
            "id": slug,
            "slug": slug,
            "title": _one_line(metadata["title"]),
            "source": _one_line(metadata["source"]),
            "vuln_class": _one_line(metadata["vuln_class"]).lower(),
            "author": _one_line(metadata.get("author", "")),
            "published": _one_line(metadata.get("published", date_value)),
            **structured,
            "processed": "true",
            "raw_file": path.relative_to(raw_dir).as_posix(),
        }
        output = ["---"]
        output += [f"{key}: {value}" for key, value in entry.items()]
        output += ["---", "", body, ""]
        (processed_dir / f"{slug}.md").write_text("\n".join(output), encoding="utf-8")
        write_json(
            processed_dir / f"{slug}.json",
            {
                **entry,
                "tags": tags,
                "body": body,
                "raw_path": str(path),
            },
        )
        summary["processed"] += 1
        summary["entries"].append({**entry, "tags": tags})

    write_json(metadata_dir / "processed.json", summary)
    write_json(metadata_dir / "rejects.json", summary["rejects"])
    if screen and summary["rejects"]:
        summary["ok"] = False
        summary["screen_failed"] = True
    return summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Process raw writeups.")
    parser.add_argument("--screen", action="store_true", help="fail on malformed raw")
    parser.add_argument("--root", default=None)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    summary = process(
        root=Path(args.root) if args.root else None, screen=args.screen
    )
    if args.json:
        print(json.dumps(summary, indent=2))
    else:
        print(
            f"process: processed={summary['processed']} "
            f"rejected={summary['rejected']} duplicates={summary['duplicates']}"
        )
        for reject in summary["rejects"]:
            print(f"  skipped {reject['file']}: {reject['reason']}", file=sys.stderr)
        for skipped in summary.get("skipped", []):
            print(
                f"  duplicate {skipped['file']}: {skipped['reason']}", file=sys.stderr
            )
        for warning in summary["warnings"]:
            print(f"  warning {warning['file']}: {warning['reason']}", file=sys.stderr)
    if not summary["ok"] and summary.get("screen_failed"):
        return 2
    return 0 if summary["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
