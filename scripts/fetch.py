#!/usr/bin/env python3
"""Stage 1: pull configured write-up sources into ``writeups/raw`` safely.

Sources are declared in ``writeups/sources.json``.  A source is either:

- ``local``: a directory of markdown/text files (the offline sample corpus), or
- ``url``: a public write-up URL fetched only when live mode is enabled.

Rules
-----
- A missing destination is copied.
- An identical destination is skipped.
- A conflicting destination is **never overwritten**; the incoming copy goes to
  ``writeups/raw/conflicts/`` and the run records a conflict.
- Offline mode is the default and never touches the network.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.request
from datetime import date
from pathlib import Path
from typing import Any

from pipeline_common import hunting_root, slugify, write_json

SUFFIXES = {".md", ".markdown", ".txt"}
DEFAULT_SOURCES = [
    {
        "id": "sample-corpus",
        "type": "local",
        "path": "writeups/feeds",
        "enabled": True,
    }
]


def load_sources(root: Path, config_path: str | Path | None = None) -> dict[str, Any]:
    """Load ``writeups/sources.json`` or fall back to the local sample corpus."""
    path = (
        Path(config_path).expanduser()
        if config_path
        else root / "writeups" / "sources.json"
    )
    if not path.is_file():
        return {"version": 1, "mode": "offline", "sources": DEFAULT_SOURCES}
    payload = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        raise ValueError("sources config must be a JSON object")
    sources = payload.get("sources")
    if not isinstance(sources, list) or not sources:
        raise ValueError("sources config must contain a non-empty sources list")
    payload["sources"] = [source for source in sources if isinstance(source, dict)]
    payload.setdefault("mode", "offline")
    return payload


def _store(
    target: Path,
    payload: bytes,
    relative_name: str,
    dest: Path,
    root: Path,
    summary: dict[str, Any],
) -> None:
    """Copy one payload, never overwriting a conflicting raw file."""
    if not target.exists():
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(payload)
        summary["copied"] += 1
        summary["files"].append(relative_name)
        return
    if target.read_bytes() == payload:
        summary["skipped"] += 1
        return

    conflict = dest / "conflicts" / relative_name
    conflict.parent.mkdir(parents=True, exist_ok=True)
    if not conflict.exists() or conflict.read_bytes() != payload:
        conflict.write_bytes(payload)
    summary["conflicts"] += 1
    summary["conflict_files"].append(conflict.relative_to(root).as_posix())


def _local_files(source: dict[str, Any], root: Path) -> list[Path]:
    raw_path = Path(str(source.get("path", ""))).expanduser()
    path = raw_path if raw_path.is_absolute() else root / raw_path
    if not path.is_dir():
        path.mkdir(parents=True, exist_ok=True)
        return []
    return [
        item
        for item in sorted(path.rglob("*"))
        if item.is_file() and item.suffix.lower() in SUFFIXES
    ]


def _wrap_remote(body: str, source: dict[str, Any], url: str) -> str:
    """Give a fetched page the frontmatter the processor requires."""
    title = " ".join(str(source.get("title") or url.rsplit("/", 1)[-1] or url).split())
    vuln_class = str(source.get("vuln_class", "unknown")).strip().lower() or "unknown"
    entry_point = str(source.get("entry_point", "")).strip()
    tags = str(source.get("tags", "remote-fetch")).strip()
    fields = {
        "title": title,
        "source": url,
        "vuln_class": vuln_class,
        "date": date.today().isoformat(),
        "entry_point": entry_point,
        "tags": tags,
    }
    frontmatter = "\n".join(f"{key}: {value}" for key, value in fields.items())
    return f"---\n{frontmatter}\n---\n\n{body.strip()}\n"


def _fetch_remote(
    source: dict[str, Any], dest: Path, root: Path, summary: dict[str, Any]
) -> None:
    url = str(source.get("url", "")).strip()
    if not url:
        summary["errors"].append({"source": source.get("id"), "error": "missing url"})
        return
    request = urllib.request.Request(
        url,
        headers={"User-Agent": "hunting-learning-pipeline/1.0 (+offline-capable)"},
    )
    try:
        with urllib.request.urlopen(request, timeout=20) as response:  # noqa: S310
            body = response.read().decode("utf-8", errors="replace")
    except Exception as exc:  # noqa: BLE001 - report the source, keep other sources
        summary["errors"].append({"source": source.get("id"), "url": url, "error": str(exc)})
        return

    name = slugify(str(source.get("id") or url.rsplit("/", 1)[-1])) + ".md"
    payload = _wrap_remote(body, source, url).encode("utf-8")
    _store(dest / name, payload, name, dest, root, summary)


def fetch(
    source: Path | None = None,
    dest: Path | None = None,
    root: Path | None = None,
    config: str | Path | None = None,
    mode: str | None = None,
    live: bool = False,
) -> dict:
    root = Path(root).expanduser().resolve() if root else hunting_root()
    dest = (dest or root / "writeups" / "raw").resolve()
    dest.mkdir(parents=True, exist_ok=True)

    config = config or os.environ.get("HUNTING_FETCH_CONFIG")
    mode = mode or os.environ.get("HUNTING_FETCH_MODE")
    try:
        config_payload = load_sources(root, config)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        return {
            "ok": False,
            "error": f"invalid sources config: {exc}",
            "mode": str(mode or "offline"),
            "offline": True,
            "source": "sources.json",
            "copied": 0,
            "skipped": 0,
            "conflicts": 0,
            "files": [],
            "conflict_files": [],
            "sources": [],
            "skipped_sources": [],
            "errors": [],
        }

    configured_mode = str(config_payload.get("mode", "offline")).lower()
    active_mode = "live" if live else str(mode or configured_mode).lower()
    if active_mode not in {"offline", "sample", "live"}:
        return {
            "ok": False,
            "error": f"unsupported mode {active_mode!r}",
            "mode": active_mode,
            "offline": True,
            "source": "sources.json",
            "copied": 0,
            "skipped": 0,
            "conflicts": 0,
            "files": [],
            "conflict_files": [],
            "sources": [],
            "skipped_sources": [],
            "errors": [],
        }
    offline = active_mode in {"offline", "sample"}

    if source is not None:
        sources = [{"id": "explicit", "type": "local", "path": str(source)}]
    else:
        sources = [
            item for item in config_payload.get("sources", []) if item.get("enabled", True)
        ]

    summary: dict[str, Any] = {
        "ok": True,
        "mode": active_mode,
        "offline": offline,
        "source": str(source) if source is not None else "sources.json",
        "dest": str(dest),
        "copied": 0,
        "skipped": 0,
        "conflicts": 0,
        "files": [],
        "conflict_files": [],
        "sources": [],
        "skipped_sources": [],
        "errors": [],
    }

    for item in sources:
        source_id = str(item.get("id") or item.get("type") or "source")
        source_type = str(item.get("type", "local")).lower()
        record: dict[str, Any] = {"id": source_id, "type": source_type}
        if source_type == "local":
            files = _local_files(item, root)
            record["files"] = len(files)
            record["path"] = str(item.get("path", ""))
            for path in files:
                _store(
                    dest / path.name,
                    path.read_bytes(),
                    path.name,
                    dest,
                    root,
                    summary,
                )
        elif source_type == "url":
            record["url"] = str(item.get("url", ""))
            if offline:
                record["status"] = "skipped-offline"
                summary["skipped_sources"].append(source_id)
            else:
                _fetch_remote(item, dest, root, summary)
                record["status"] = "fetched"
        else:
            record["status"] = "skipped-unknown-type"
            summary["skipped_sources"].append(source_id)
        summary["sources"].append(record)

    if summary["errors"]:
        summary["ok"] = False

    write_json(root / "writeups" / "metadata" / "fetch.json", summary)
    write_json(
        root / "writeups" / "metadata" / "conflicts.json",
        summary["conflict_files"],
    )
    return summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Fetch configured write-up sources.")
    parser.add_argument("--source", default=None, help="explicit local source directory")
    parser.add_argument("--dest", default=None)
    parser.add_argument("--root", default=None)
    parser.add_argument("--config", default=None, help="sources.json path")
    parser.add_argument(
        "--mode",
        choices=["offline", "sample", "live"],
        default=None,
        help="offline/sample never touch the network; live fetches URL sources",
    )
    parser.add_argument("--offline", action="store_true", help="alias for --mode offline")
    parser.add_argument("--sample", action="store_true", help="alias for --mode sample")
    parser.add_argument("--live", action="store_true", help="fetch enabled URL sources")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    mode = args.mode
    if args.offline:
        mode = "offline"
    elif args.sample:
        mode = "sample"
    summary = fetch(
        Path(args.source) if args.source else None,
        Path(args.dest) if args.dest else None,
        Path(args.root) if args.root else None,
        args.config,
        mode,
        args.live,
    )
    if args.json:
        print(json.dumps(summary, indent=2))
    else:
        print(
            "fetch: mode={mode} copied={copied} skipped={skipped} "
            "conflicts={conflicts}".format(**summary)
        )
        if summary["skipped_sources"]:
            print("  offline sources: " + ", ".join(summary["skipped_sources"]))
        if not summary["ok"]:
            print(f"error: {summary.get('error')}", file=sys.stderr)
            for error in summary.get("errors", []):
                print(f"  {error}", file=sys.stderr)
    return 0 if summary["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
