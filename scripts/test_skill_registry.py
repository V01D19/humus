"""Contract tests for the deterministic skill registry."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

import skill_registry as sr

HUNTING = Path(__file__).resolve().parents[1]
SCRIPT = HUNTING / "scripts" / "skill_registry.py"

COPY_IGNORE = shutil.ignore_patterns(
    ".git",
    "node_modules",
    "__pycache__",
    "*.pyc",
    ".pytest_cache",
    "testing",
    "logs",
    "*.db",
    "*.db-wal",
    "*.db-shm",
)


def _run(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(SCRIPT), *args],
        cwd=HUNTING,
        capture_output=True,
        text=True,
    )


def _copy_repo(tmp_path: Path) -> Path:
    target = tmp_path / "hunting"
    shutil.copytree(HUNTING, target, ignore=COPY_IGNORE)
    return target


def test_check_passes_on_real_registry() -> None:
    result = _run("check")
    assert result.returncode == 0, result.stderr
    assert "OK: registry contract valid" in result.stdout


def test_generate_scaffold_and_conflict(tmp_path: Path) -> None:
    registry = {
        "version": 1,
        "foundation": "recon-methodology",
        "skills": [
            {
                "id": "recon-methodology",
                "name": "Recon Methodology",
                "path": "skills/recon-methodology.md",
                "runtime_path": ".agents/skills/recon-methodology/SKILL.md",
                "aliases": ["recon"],
                "triggers": ["recon"],
                "route": "foundation",
                "summary": "foundation",
            }
        ],
        "aliases": {},
        "routes": {},
        "trigger_map": {},
        "agents": [],
        "commands": [],
    }
    (tmp_path / "runtime").mkdir()
    (tmp_path / "runtime" / "registry.json").write_text(json.dumps(registry))
    (tmp_path / "runtime" / "opencode").mkdir()
    (tmp_path / "skills").mkdir()
    (tmp_path / ".agents" / "skills").mkdir(parents=True)

    first = subprocess.run(
        [sys.executable, str(SCRIPT), "--root", str(tmp_path), "generate", "my-new-skill"],
        capture_output=True,
        text=True,
    )
    assert first.returncode == 0, first.stderr
    skill_file = tmp_path / "skills" / "my-new-skill.md"
    runtime_file = tmp_path / ".agents" / "skills" / "my-new-skill" / "SKILL.md"
    assert skill_file.is_file()
    assert runtime_file.is_file()
    assert "my-new-skill" in skill_file.read_text()

    updated = json.loads((tmp_path / "runtime" / "registry.json").read_text())
    assert "my-new-skill" in sr.skill_ids(updated)
    assert (tmp_path / "runtime" / "opencode" / "manifest.md").is_file()

    second = subprocess.run(
        [sys.executable, str(SCRIPT), "--root", str(tmp_path), "generate", "my-new-skill"],
        capture_output=True,
        text=True,
    )
    assert second.returncode == 2
    assert "conflict" in second.stderr.lower()
    # The original scaffold is never overwritten.
    assert "my-new-skill" in skill_file.read_text()


def test_registry_paths_all_resolve() -> None:
    registry = sr.load_registry()
    for skill in registry["skills"]:
        assert (HUNTING / skill["path"]).is_file(), skill["path"]
        assert (HUNTING / skill["runtime_path"]).is_file(), skill["runtime_path"]
    for agent in registry["agents"]:
        assert (HUNTING / agent["path"]).is_file(), agent["path"]
    for command in registry["commands"]:
        assert (HUNTING / command["path"]).is_file(), command["path"]


def test_resolve_foundation_always_first_and_paths_exist() -> None:
    registry = sr.load_registry()
    foundation = registry["foundation"]
    scenarios = [
        "blind sql injection in the login form",
        "stored xss in the support console",
        "idor on invoice objects",
        "totally unknown scenario zzz",
        "",
    ]
    for scenario in scenarios:
        result = sr.resolve_scenario(scenario)
        assert result["skills"][0] == foundation
        assert result["foundation"] == foundation
        assert len(result["skills"]) == len(set(result["skills"]))
        for relative in result["paths"]:
            assert (HUNTING / relative).is_file(), relative


def test_resolve_paths_only_outputs_existing_files() -> None:
    result = _run(
        "resolve",
        "--scenario",
        "blind sql injection in the login form",
        "--mode",
        "test",
        "--paths-only",
    )
    assert result.returncode == 0, result.stderr
    paths = [line for line in result.stdout.splitlines() if line.strip()]
    assert paths
    assert paths[0] == "skills/recon-methodology.md"
    for relative in paths:
        assert (HUNTING / relative).is_file(), relative


def test_resolve_known_scenario_includes_expected_skills() -> None:
    result = sr.resolve_scenario("blind sql injection in the login form")
    assert result["skills"][0] == "recon-methodology"
    assert "sql-injection" in result["skills"]
    assert "web-app-mapping" in result["skills"]
    assert "false-positive-analysis" in result["skills"]


def test_resolve_scenario_keywords_map_to_trigger_map() -> None:
    registry = sr.load_registry()
    for phrase, targets in registry["trigger_map"].items():
        result = sr.resolve_scenario(phrase)
        assert targets[0] in result["skills"], (phrase, targets, result["skills"])


def test_resolve_unknown_scenario_degrades_gracefully() -> None:
    result = sr.resolve_scenario("qwertyuiop unrelated gibberish 12345")
    assert result["skills"] == [sr.load_registry()["foundation"]]
    assert any("foundation" in note.lower() for note in result["notes"])


def test_resolver_token_boundary_rejects_substrings() -> None:
    foundation = sr.load_registry()["foundation"]
    # "api" inside "rapid" and "s3" inside "css3" must not match.
    assert sr.resolve_scenario("rapid response testing")["skills"] == [foundation]
    assert sr.resolve_scenario("css3 animation")["skills"] == [foundation]


def test_resolver_sql_injection_and_sqli_consistent() -> None:
    phrase = sr.resolve_scenario("sql injection")["skills"]
    token = sr.resolve_scenario("sqli")["skills"]
    assert phrase == token
    assert phrase[0] == sr.load_registry()["foundation"]
    assert "sql-injection" in phrase


def test_resolve_ctf_and_privesc_scenarios() -> None:
    foundation = sr.load_registry()["foundation"]
    htb = sr.resolve_scenario("htb machine")
    assert htb["skills"][0] == foundation
    assert "ctf-methodology" in htb["skills"]
    assert "privilege-escalation" in htb["skills"]

    lpe = sr.resolve_scenario("linux privilege escalation")
    assert lpe["skills"][0] == foundation
    assert "privilege-escalation" in lpe["skills"]


def test_ctf_skill_source_runtime_parity() -> None:
    registry = sr.load_registry()
    for sid in ("ctf-methodology", "privilege-escalation"):
        entry = sr.skill_index(registry)[sid]
        source = (HUNTING / entry["path"]).read_bytes()
        runtime = (HUNTING / entry["runtime_path"]).read_bytes()
        assert source == runtime, sid


def test_generate_then_check_passes(tmp_path: Path) -> None:
    target = _copy_repo(tmp_path)
    script = target / "scripts" / "skill_registry.py"
    generated = subprocess.run(
        [sys.executable, str(script), "--root", str(target), "generate", "regression-skill"],
        capture_output=True,
        text=True,
    )
    assert generated.returncode == 0, generated.stderr

    checked = subprocess.run(
        [sys.executable, str(script), "--root", str(target), "check"],
        capture_output=True,
        text=True,
    )
    assert checked.returncode == 0, checked.stderr
    assert "OK: registry contract valid" in checked.stdout
    manifest = (target / "runtime" / "opencode" / "manifest.md").read_text()
    assert "`regression-skill`" in manifest


def test_sync_pairs_cover_registered_and_support_skills() -> None:
    registry = sr.load_registry()
    sources = {source.as_posix() for source, _ in sr.skill_sync_pairs(registry)}
    assert len(sources) == 34
    assert "skills/recon-methodology.md" in sources
    assert "skills/master-bugbounty-rules.md" in sources
    assert "skills/learning-engine-integration.md" in sources
    assert "skills/reset-password.md" in sources
    assert "skills/subdomain-takeover.md" in sources
    assert "skills/path-traversal-lfi.md" in sources
    assert "skills/jwt.md" in sources
    assert "skills/Oauth-2.0.md" in sources
    assert "skills/open-redirect.md" in sources
    assert "skills/access-admin-panel.md" in sources


def test_sync_copies_only_drifted_files(tmp_path: Path) -> None:
    target = _copy_repo(tmp_path)
    source = target / "skills" / "sql-injection.md"
    runtime = target / ".agents" / "skills" / "sql-injection" / "SKILL.md"
    assert runtime.read_bytes() == source.read_bytes()

    mtimes = {
        path: path.stat().st_mtime_ns
        for path in (target / ".agents" / "skills").glob("*/SKILL.md")
    }

    source.write_bytes(source.read_bytes() + b"\n\n<!-- sync-drift -->\n")
    first = _run("--root", str(target), "sync")
    assert first.returncode == 0, first.stderr
    assert "synced .agents/skills/sql-injection/SKILL.md" in first.stdout
    assert runtime.read_bytes() == source.read_bytes()

    # Unchanged runtime copies are never rewritten.
    for path, mtime in mtimes.items():
        if path == runtime:
            continue
        assert path.stat().st_mtime_ns == mtime, path

    # A second sync is a byte-exact no-op.
    before = runtime.stat().st_mtime_ns
    second = _run("--root", str(target), "sync")
    assert second.returncode == 0, second.stderr
    assert "already in sync" in second.stdout
    assert runtime.stat().st_mtime_ns == before


def test_sync_recreates_missing_runtime_copy(tmp_path: Path) -> None:
    target = _copy_repo(tmp_path)
    source = target / "skills" / "xxe.md"
    runtime = target / ".agents" / "skills" / "xxe" / "SKILL.md"

    shutil.rmtree(runtime.parent)
    result = _run("--root", str(target), "sync")
    assert result.returncode == 0, result.stderr
    assert "synced .agents/skills/xxe/SKILL.md" in result.stdout
    assert runtime.is_file()
    assert runtime.read_bytes() == source.read_bytes()


def test_check_fails_on_support_skill_drift_then_passes_after_sync(
    tmp_path: Path,
) -> None:
    target = _copy_repo(tmp_path)
    source = target / "skills" / "master-bugbounty-rules.md"
    runtime = (
        target / ".agents" / "skills" / "master-bugbounty-rules" / "SKILL.md"
    )
    source.write_bytes(source.read_bytes() + b"\n<!-- drift -->\n")

    drifted = _run("--root", str(target), "check")
    assert drifted.returncode == 1
    assert "out of sync" in drifted.stderr
    assert "master-bugbounty-rules" in drifted.stderr

    synced = _run("--root", str(target), "sync")
    assert synced.returncode == 0, synced.stderr
    assert runtime.read_bytes() == source.read_bytes()

    clean = _run("--root", str(target), "check")
    assert clean.returncode == 0, clean.stderr
    assert "OK: registry contract valid" in clean.stdout
