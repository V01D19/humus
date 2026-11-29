"""Tests for the offline writeup pipeline (fetch/process/index/learn)."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from datetime import date
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent
HUNTING = SCRIPTS.parent

STRUCTURED_FIELDS = (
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


def make_root(tmp_path: Path) -> Path:
    root = tmp_path / "hunting"
    for relative in (
        "writeups/feeds",
        "writeups/raw",
        "writeups/processed",
        "writeups/metadata",
        "memory",
        "logs",
    ):
        (root / relative).mkdir(parents=True, exist_ok=True)
    shutil.copytree(
        SCRIPTS,
        root / "scripts",
        ignore=shutil.ignore_patterns("test_*.py", "__pycache__", "*.pyc"),
    )
    registry = HUNTING / "runtime" / "registry.json"
    if registry.is_file():
        (root / "runtime").mkdir(parents=True, exist_ok=True)
        shutil.copy2(registry, root / "runtime" / "registry.json")
    return root


def run(root: Path, *args: str) -> subprocess.CompletedProcess:
    env = {**os.environ, "HUNTING_ROOT": str(root)}
    return subprocess.run(
        ["bash", str(root / "scripts" / "update.sh"), *args],
        cwd=root,
        env=env,
        capture_output=True,
        text=True,
    )


def raw_writeup(
    title: str = "SQLi in login",
    vuln_class: str = "sqli",
    source: str = "https://example.org/writeup",
    lesson: str = "Use a control request before claiming injection.",
) -> str:
    return (
        "---\n"
        f"title: {title}\n"
        f"source: {source}\n"
        f"vuln_class: {vuln_class}\n"
        "author: Test Author\n"
        "published: 2026-01-01\n"
        "date: 2026-01-01\n"
        "entry_point: /login username parameter\n"
        "precondition: A controlled account and a baseline request.\n"
        "trust_boundary: User input reaching the database query.\n"
        "bypass: Boolean pair with identical semantics.\n"
        "proof_method: Control vs attack response differential repeated twice.\n"
        "fp_trap: A generic error or validation page is not injection.\n"
        "chain_opportunity: Authentication bypass leading to account takeover.\n"
        "tags: sqli, auth, login\n"
        "---\n\n"
        "# Summary\n\n"
        "A concise summary of the issue.\n\n"
        f"Lesson: {lesson}\n"
    )


def test_conflicting_raw_copy_is_never_overwritten(tmp_path: Path) -> None:
    root = make_root(tmp_path)
    feeds = root / "writeups" / "feeds"
    raw = root / "writeups" / "raw"
    (feeds / "conflict.md").write_text(raw_writeup(title="Incoming"))
    original = "ORIGINAL RAW CONTENT\n"
    (raw / "conflict.md").write_text(original)

    result = run(root, "fetch")
    assert result.returncode == 0, result.stderr
    assert (raw / "conflict.md").read_text() == original
    conflict = raw / "conflicts" / "conflict.md"
    assert conflict.is_file()
    assert "Incoming" in conflict.read_text()


def test_end_to_end_offline_run_via_cli(tmp_path: Path) -> None:
    root = make_root(tmp_path)
    (root / "writeups" / "feeds" / "sample.md").write_text(
        raw_writeup(title="End to end sample", lesson="Keep the pipeline offline.")
    )

    first = run(root, "all")
    assert first.returncode == 0, first.stderr
    processed = root / "writeups" / "processed" / "sample.md"
    index = root / "writeups" / "index.md"
    briefing = root / "agent-briefing.md"
    lessons = root / "memory" / "report-lessons.md"
    assert processed.is_file()
    assert index.is_file()
    assert briefing.is_file()
    assert "Keep the pipeline offline." in lessons.read_text()
    index_bytes = index.read_bytes()

    second = run(root, "all")
    assert second.returncode == 0, second.stderr
    assert index.read_bytes() == index_bytes
    text = briefing.read_text()
    assert text.startswith("# Agent Briefing - Bug Bounty Session Start")
    assert "**Knowledge base:** 1 processed write-ups" in text
    assert "## 16. SESSION REMINDER" in text
    assert "--ensure-session" in text


def test_fetch_copies_sample_corpus_once(tmp_path: Path) -> None:
    root = make_root(tmp_path)
    (root / "writeups" / "feeds" / "one.md").write_text(raw_writeup())
    first = run(root, "fetch")
    assert first.returncode == 0
    assert "copied=1" in first.stdout

    second = run(root, "fetch")
    assert second.returncode == 0
    assert "copied=0" in second.stdout
    assert "skipped=1" in second.stdout
    assert (root / "writeups" / "raw" / "one.md").is_file()
    metadata = json.loads((root / "writeups" / "metadata" / "fetch.json").read_text())
    assert metadata["skipped"] == 1


def test_index_rebuilds_deterministically(tmp_path: Path) -> None:
    root = make_root(tmp_path)
    processed = root / "writeups" / "processed"
    (processed / "beta.md").write_text(
        "---\ntitle: Beta Entry\nsource: https://example.org/b\nvuln_class: xss\n---\n\nBeta body\n"
    )
    (processed / "alpha.md").write_text(
        "---\ntitle: Alpha Entry\nsource: https://example.org/a\nvuln_class: sqli\n---\n\nAlpha body\n"
    )

    assert run(root, "index").returncode == 0
    index = root / "writeups" / "index.md"
    first = index.read_text()
    assert first.index("Alpha Entry") < first.index("Beta Entry")

    assert run(root, "index").returncode == 0
    assert index.read_text() == first
    metadata = json.loads((root / "writeups" / "metadata" / "index.json").read_text())
    assert metadata["total"] == 2


def test_learn_distills_lessons_and_regenerates_briefing(tmp_path: Path) -> None:
    root = make_root(tmp_path)
    processed = root / "writeups" / "processed"
    processed.mkdir(parents=True, exist_ok=True)
    (processed / "lesson.md").write_text(
        "---\n"
        "title: Lesson source\n"
        "source: https://example.org/lesson\n"
        "vuln_class: idor\n"
        "---\n\n"
        "Body.\n\n"
        "Lesson: New lesson from the writeup.\n"
    )
    lessons_file = root / "memory" / "report-lessons.md"
    lessons_file.write_text(
        "# Report Lessons\n\n## Distilled Lessons\n\n"
        "- [methodology] Existing lesson. (source: internal)\n"
    )

    result = run(root, "learn", "--json")
    assert result.returncode == 0, result.stderr
    first_summary = json.loads(result.stdout)
    assert first_summary["lessons_added"] == 1
    text = lessons_file.read_text()
    assert "Existing lesson." in text
    assert "New lesson from the writeup." in text
    briefing = (root / "agent-briefing.md").read_text()
    assert briefing.startswith("# Agent Briefing - Bug Bounty Session Start")
    assert "**Knowledge base:** 1 processed write-ups" in briefing
    assert "Evidence base: 1 processed write-ups (idor 1); 2" in briefing
    assert "## 3. KNOWLEDGE STATE (CURRENT LEARNED BIASES)" in briefing
    assert "1. JS intelligence wins hunts." in briefing
    before = lessons_file.read_bytes()

    second = run(root, "learn", "--json")
    assert second.returncode == 0
    assert json.loads(second.stdout)["lessons_added"] == 0
    assert lessons_file.read_bytes() == before


def test_learn_briefing_includes_memory_patterns(tmp_path: Path) -> None:
    root = make_root(tmp_path)
    (root / "memory" / "patterns.md").write_text(
        "# Patterns\n\n"
        "| Pattern | Class | Signal | Why it matters |\n"
        "| --- | --- | --- | --- |\n"
        "| Tenant id trusted from client | IDOR | `tenant_id` | Cross-tenant data access |\n",
        encoding="utf-8",
    )

    assert run(root, "learn").returncode == 0
    briefing = (root / "agent-briefing.md").read_text()
    assert (
        "Tenant id trusted from client (`IDOR`): Cross-tenant data access."
        in briefing
    )


def test_process_builds_structured_entries(tmp_path: Path) -> None:
    root = make_root(tmp_path)
    (root / "writeups" / "raw" / "entry.md").write_text(
        raw_writeup(title="SQLi in login", vuln_class="sqli")
    )
    result = run(root, "process")
    assert result.returncode == 0, result.stderr
    processed = root / "writeups" / "processed" / "entry.md"
    assert processed.is_file()
    text = processed.read_text()
    assert "title: SQLi in login" in text
    assert "vuln_class: sqli" in text
    assert "processed: true" in text
    for field in STRUCTURED_FIELDS:
        assert f"{field}:" in text, field
    assert "entry_point: /login username parameter" in text
    metadata = json.loads(
        (root / "writeups" / "metadata" / "processed.json").read_text()
    )
    assert metadata["processed"] == 1
    assert metadata["entries"][0]["slug"] == "entry"
    assert metadata["entries"][0]["tags"] == ["sqli", "auth", "login"]
    assert metadata["warnings"] == []


def test_process_validates_and_skips_malformed_raw(tmp_path: Path) -> None:
    root = make_root(tmp_path)
    raw = root / "writeups" / "raw"
    (raw / "good.md").write_text(raw_writeup())
    (raw / "bad.md").write_text("This file has no frontmatter at all.\n")
    (raw / "unterminated.md").write_text("---\ntitle: Broken\n")

    result = run(root, "process")
    assert result.returncode == 0, result.stderr
    assert (root / "writeups" / "processed" / "good.md").is_file()
    assert not (root / "writeups" / "processed" / "bad.md").exists()
    rejects = json.loads(
        (root / "writeups" / "metadata" / "rejects.json").read_text()
    )
    rejected = {entry["file"] for entry in rejects}
    assert {"bad.md", "unterminated.md"} <= rejected
    assert all(entry["reason"] for entry in rejects)


def test_screening_exit_codes(tmp_path: Path) -> None:
    root = make_root(tmp_path)
    raw = root / "writeups" / "raw"
    (raw / "good.md").write_text(raw_writeup())

    clean = run(root, "process", "--screen")
    assert clean.returncode == 0, clean.stderr

    (raw / "bad.md").write_text("no frontmatter\n")
    malformed = run(root, "process", "--screen")
    assert malformed.returncode == 2

    (raw / "bad.md").unlink()
    recovered = run(root, "process", "--screen")
    assert recovered.returncode == 0, recovered.stderr


def test_fetch_reads_sources_config_and_skips_urls_offline(tmp_path: Path) -> None:
    root = make_root(tmp_path)
    feeds = root / "writeups" / "feeds"
    (feeds / "offline.md").write_text(raw_writeup(title="Offline sample"))
    (root / "writeups" / "sources.json").write_text(
        json.dumps(
            {
                "version": 1,
                "mode": "offline",
                "sources": [
                    {
                        "id": "local-sample",
                        "type": "local",
                        "path": "writeups/feeds",
                        "enabled": True,
                    },
                    {
                        "id": "remote-todo",
                        "type": "url",
                        "url": "https://example.invalid/TODO",
                        "enabled": True,
                    },
                ],
            }
        )
    )

    result = run(root, "fetch", "--offline")
    assert result.returncode == 0, result.stderr
    assert "mode=offline" in result.stdout
    assert (root / "writeups" / "raw" / "offline.md").is_file()
    metadata = json.loads((root / "writeups" / "metadata" / "fetch.json").read_text())
    assert metadata["mode"] == "offline"
    assert metadata["offline"] is True
    assert metadata["copied"] == 1
    assert metadata["skipped_sources"] == ["remote-todo"]
    assert all(source["type"] != "url" or source["status"] == "skipped-offline" for source in metadata["sources"])


def test_fetch_live_mode_wraps_url_source(tmp_path: Path) -> None:
    root = make_root(tmp_path)
    remote = tmp_path / "remote-writeup.md"
    remote.write_text("# Remote writeup\n\nLesson: Live fetch keeps provenance.\n")
    (root / "writeups" / "sources.json").write_text(
        json.dumps(
            {
                "version": 1,
                "mode": "offline",
                "sources": [
                    {
                        "id": "remote-source",
                        "type": "url",
                        "url": remote.as_uri(),
                        "title": "Remote source sample",
                        "vuln_class": "ssrf",
                        "entry_point": "URL fetch field",
                        "tags": "ssrf, remote",
                        "enabled": True,
                    }
                ],
            }
        )
    )

    result = run(root, "fetch", "--live")
    assert result.returncode == 0, result.stderr
    assert "mode=live" in result.stdout
    fetched = root / "writeups" / "raw" / "remote-source.md"
    assert fetched.is_file()
    text = fetched.read_text()
    assert "title: Remote source sample" in text
    assert f"source: {remote.as_uri()}" in text
    assert "vuln_class: ssrf" in text
    assert "entry_point: URL fetch field" in text
    assert "Lesson: Live fetch keeps provenance." in text


def test_learn_updates_patterns_and_methodology_idempotently(tmp_path: Path) -> None:
    root = make_root(tmp_path)
    (root / "memory" / "patterns.md").write_text(
        "# Patterns\n\nHuman-owned pattern text.\n", encoding="utf-8"
    )
    (root / "memory" / "methodology.md").write_text(
        "# Methodology\n\nHuman-owned methodology text.\n", encoding="utf-8"
    )
    (root / "writeups" / "raw" / "entry.md").write_text(
        raw_writeup(title="IDOR in invoices", vuln_class="idor")
    )
    assert run(root, "process").returncode == 0

    first = run(root, "learn", "--json")
    assert first.returncode == 0, first.stderr
    summary = json.loads(first.stdout)
    assert summary["patterns_updated"] is True
    assert summary["methodology_updated"] is True
    patterns = (root / "memory" / "patterns.md").read_text()
    methodology = (root / "memory" / "methodology.md").read_text()
    assert "Human-owned pattern text." in patterns
    assert "Human-owned methodology text." in methodology
    assert "<!-- BEGIN GENERATED: writeup-patterns -->" in patterns
    assert "/login username parameter" in patterns
    assert "<!-- BEGIN GENERATED: writeup-lessons -->" in methodology
    assert "Use a control request before claiming injection." in methodology
    patterns_before = patterns
    methodology_before = methodology

    second = run(root, "learn", "--json")
    assert second.returncode == 0
    summary = json.loads(second.stdout)
    assert summary["patterns_updated"] is False
    assert summary["methodology_updated"] is False
    assert (root / "memory" / "patterns.md").read_text() == patterns_before
    assert (root / "memory" / "methodology.md").read_text() == methodology_before


def test_end_to_end_seeded_sample_corpus_is_idempotent(tmp_path: Path) -> None:
    root = make_root(tmp_path)
    raw = root / "writeups" / "raw"
    seeded = sorted((HUNTING / "writeups" / "raw").glob("*.md"))
    assert 3 <= len(seeded) <= 5
    for source in seeded:
        shutil.copy2(source, raw / source.name)
    # Mirror the real human-readable pattern table so the briefing includes it.
    shutil.copy2(HUNTING / "memory" / "patterns.md", root / "memory" / "patterns.md")

    first = run(root, "all")
    assert first.returncode == 0, first.stderr
    index = (root / "writeups" / "index.md").read_text()
    briefing = (root / "agent-briefing.md").read_text()
    lessons = (root / "memory" / "report-lessons.md").read_text()
    patterns = (root / "memory" / "patterns.md").read_text()
    methodology = (root / "memory" / "methodology.md").read_text()
    assert f"Total: {len(seeded)}" in index
    assert f"**Knowledge base:** {len(seeded)} processed write-ups" in briefing
    assert f"**Last updated:** {date.today().isoformat()}" in briefing
    assert "## 3. KNOWLEDGE STATE (CURRENT LEARNED BIASES)" in briefing
    assert "Tenant id trusted from client (`IDOR`)" in briefing
    assert "<!-- BEGIN GENERATED: writeup-patterns -->" in patterns
    assert "<!-- BEGIN GENERATED: writeup-lessons -->" in methodology
    assert lessons.count("## Distilled Lessons") == 1

    for source in seeded:
        processed = root / "writeups" / "processed" / source.name
        assert processed.is_file()
        text = processed.read_text()
        for field in STRUCTURED_FIELDS:
            assert f"{field}:" in text, (source.name, field)

    snapshot = {
        "index": index,
        "briefing": briefing,
        "lessons": lessons,
        "patterns": patterns,
        "methodology": methodology,
    }
    second = run(root, "all")
    assert second.returncode == 0, second.stderr
    assert (root / "writeups" / "index.md").read_text() == snapshot["index"]
    assert (root / "agent-briefing.md").read_text() == snapshot["briefing"]
    assert (root / "memory" / "report-lessons.md").read_text() == snapshot["lessons"]
    assert (root / "memory" / "patterns.md").read_text() == snapshot["patterns"]
    assert (root / "memory" / "methodology.md").read_text() == snapshot["methodology"]


def test_skill_source_runtime_parity() -> None:
    registry = json.loads((HUNTING / "runtime" / "registry.json").read_text())
    for skill in registry["skills"]:
        source = (HUNTING / skill["path"]).read_bytes()
        runtime = (HUNTING / skill["runtime_path"]).read_bytes()
        assert source == runtime, skill["id"]

    for source, runtime in (
        (
            "skills/master-bugbounty-rules.md",
            ".agents/skills/master-bugbounty-rules/SKILL.md",
        ),
        (
            "skills/learning-engine-integration.md",
            ".agents/skills/learning-engine-integration/SKILL.md",
        ),
    ):
        assert (HUNTING / source).read_bytes() == (HUNTING / runtime).read_bytes(), source


def test_process_recurses_and_deduplicates(tmp_path: Path) -> None:
    root = make_root(tmp_path)
    raw = root / "writeups" / "raw"
    nested = raw / "nested"
    nested.mkdir()
    (raw / "one.md").write_text(
        raw_writeup(title="Same title", source="https://x/1", lesson="A")
    )
    (nested / "two.md").write_text(
        raw_writeup(title="Same title", source="https://x/2", lesson="B")
    )
    (raw / "three.md").write_text(
        raw_writeup(title="Other title", source="https://x/2", lesson="C")
    )

    result = run(root, "process")
    assert result.returncode == 0, result.stderr
    metadata = json.loads(
        (root / "writeups" / "metadata" / "processed.json").read_text()
    )
    assert metadata["processed"] == 1
    assert metadata["duplicates"] == 2
    assert len(metadata["skipped"]) == 2
    processed = list((root / "writeups" / "processed").glob("*.md"))
    assert len(processed) == 1
    assert processed[0].stem.startswith("nested-")


def test_learn_keeps_date_when_content_unchanged(tmp_path: Path) -> None:
    root = make_root(tmp_path)
    (root / "writeups" / "raw" / "entry.md").write_text(raw_writeup())
    assert run(root, "process").returncode == 0
    assert run(root, "learn").returncode == 0

    briefing = root / "agent-briefing.md"
    original = briefing.read_text()
    old_date = "2000-01-01"
    briefing.write_text(original.replace(date.today().isoformat(), old_date, 1))

    assert run(root, "learn").returncode == 0
    assert f"**Last updated:** {old_date}" in briefing.read_text()
