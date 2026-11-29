"""Runtime contract tests: loader, manifest and preflight gates."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

import runtime_preflight as rp
import skill_registry as sr

HUNTING = Path(__file__).resolve().parents[1]
PREFLIGHT = HUNTING / "scripts" / "runtime_preflight.py"


def make_workspace(root: Path) -> Path:
    for relative in rp.REQUIRED_MEMORY_FILES:
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(f"# {path.stem}\n", encoding="utf-8")
    return root


def codes(result: dict) -> set[str]:
    return {error["code"] for error in result["errors"]}


def test_agent_role_files_are_registered() -> None:
    registry = sr.load_registry()
    assert registry["agents"]
    for agent in registry["agents"]:
        path = HUNTING / agent["path"]
        assert path.is_file(), agent["path"]
        text = path.read_text(encoding="utf-8")
        assert "**Role:**" in text
        assert agent["role"]


def test_loader_references_orchestration_and_manifest() -> None:
    loader = (HUNTING / "runtime" / "opencode" / "loader.md").read_text()
    assert "ORCHESTRATION.md" in loader
    assert "manifest.md" in loader
    assert "runtime_preflight.py" in loader
    assert "skill_registry.py" in loader


def test_manifest_matches_registry_contract() -> None:
    registry = sr.load_registry()
    manifest = (HUNTING / "runtime" / "opencode" / "manifest.md").read_text()
    for skill in registry["skills"]:
        assert f"`{skill['id']}`" in manifest
    for agent in registry["agents"]:
        assert f"`{agent['id']}`" in manifest
    for command in registry["commands"]:
        assert f"`{command['name']}`" in manifest


def test_preflight_blocks_invalid_mode(tmp_path: Path) -> None:
    workspace = make_workspace(tmp_path)
    result = rp.preflight(
        "bogus-mode",
        "app.example.com",
        root_domain="example.com",
        scope=["example.com"],
        workspace=workspace,
    )
    assert result["ok"] is False
    assert "invalid_mode" in codes(result)


def test_preflight_blocks_mismatched_subdomain(tmp_path: Path) -> None:
    workspace = make_workspace(tmp_path)
    result = rp.preflight(
        "hunt",
        "app.example.com",
        root_domain="evil.example",
        scope=["evil.example"],
        workspace=workspace,
    )
    assert result["ok"] is False
    assert "subdomain_mismatch" in codes(result)


def test_preflight_blocks_missing_memory_infrastructure(tmp_path: Path) -> None:
    result = rp.preflight(
        "recon",
        "app.example.com",
        root_domain="example.com",
        scope=["example.com"],
        workspace=tmp_path,
    )
    assert result["ok"] is False
    assert "missing_memory_infrastructure" in codes(result)


def test_preflight_blocks_out_of_scope_target(tmp_path: Path) -> None:
    workspace = make_workspace(tmp_path)
    result = rp.preflight(
        "hunt",
        "app.example.com",
        root_domain="example.com",
        scope=["other.example"],
        workspace=workspace,
    )
    assert result["ok"] is False
    assert "out_of_scope" in codes(result)


def test_preflight_cli_blocks_invalid_scope_with_message(tmp_path: Path) -> None:
    workspace = make_workspace(tmp_path)
    result = subprocess.run(
        [
            sys.executable,
            str(PREFLIGHT),
            "--mode",
            "hunt",
            "--target",
            "app.example.com",
            "--root-domain",
            "example.com",
            "--scope",
            "other.example",
            "--workspace",
            str(workspace),
        ],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 2
    assert "BLOCKED" in result.stderr
    assert "out_of_scope" in result.stderr


def test_preflight_blocks_workspace_escape(tmp_path: Path) -> None:
    workspace = make_workspace(tmp_path)
    result = rp.preflight(
        "hunt",
        "../../etc/passwd",
        root_domain="example.com",
        scope=["example.com"],
        workspace=workspace,
    )
    assert result["ok"] is False
    assert "workspace_escape" in codes(result)


def test_preflight_creates_bootstrap_and_tree(tmp_path: Path) -> None:
    workspace = make_workspace(tmp_path)
    result = rp.preflight(
        "recon",
        "app.example.com",
        root_domain="example.com",
        scope=["example.com", "*.example.com"],
        workspace=workspace,
        session_id="ses-test",
    )
    assert result["ok"] is True, result["errors"]
    testing_dir = Path(result["testing_dir"])
    assert testing_dir == workspace / "testing" / "example.com" / "app.example.com"
    for relative in rp.TREE_DIRS:
        assert (testing_dir / relative).is_dir(), relative
    bootstrap = Path(result["bootstrap"])
    assert bootstrap.is_file()
    text = bootstrap.read_text()
    assert "app.example.com" in text
    assert "recon" in text
    assert result["created"]
    assert result["skills"][0] == "recon-methodology"


def test_preflight_idempotent_re_run(tmp_path: Path) -> None:
    workspace = make_workspace(tmp_path)
    kwargs = dict(
        mode="hunt",
        target="app.example.com",
        root_domain="example.com",
        scope=["example.com", "*.example.com"],
        workspace=workspace,
    )
    first = rp.preflight(**kwargs)
    assert first["ok"] is True
    bootstrap = Path(first["bootstrap"])
    original = bootstrap.read_text()

    second = rp.preflight(**kwargs)
    assert second["ok"] is True
    assert bootstrap.read_text() == original
    assert original.count("# Session Bootstrap") == 1
    assert second["created"] == []
    assert any("bootstrap" in warning for warning in second["warnings"])


def test_preflight_accepts_testing_subdir_and_ensure_session(tmp_path: Path) -> None:
    workspace = make_workspace(tmp_path)
    target_dir = workspace / "testing" / "example.com" / "app.example.com"
    target_dir.mkdir(parents=True)
    result = rp.preflight(
        "hunt",
        "app.example.com",
        root_domain="example.com",
        scope=["example.com", "*.example.com"],
        workspace=target_dir,
        ensure_session=True,
    )
    assert result["ok"] is True, result["errors"]
    assert Path(result["workspace"]) == workspace.resolve()
    assert Path(result["testing_dir"]) == target_dir.resolve()
    assert result["ensure_session"] is True
    assert Path(result["bootstrap"]).is_file()
    assert any("normalized" in warning for warning in result["warnings"])


def test_preflight_in_process_unit_contract(tmp_path: Path) -> None:
    workspace = make_workspace(tmp_path)
    result = rp.preflight(
        "dorking",
        "app.example.com",
        root_domain="example.com",
        scope="example.com,*.example.com",
        workspace=workspace,
    )
    expected = {
        "ok",
        "mode",
        "target",
        "root_domain",
        "scope",
        "workspace",
        "testing_dir",
        "bootstrap",
        "session_id",
        "created",
        "errors",
        "warnings",
    }
    assert expected <= set(result)
    assert result["ok"] is True
    assert result["scope"] == ["example.com", "*.example.com"]
    assert isinstance(result["errors"], list)
    assert isinstance(result["created"], list)


def test_derive_root_handles_multi_label_public_suffix() -> None:
    assert rp._derive_root("app.example.co.uk") == "example.co.uk"
    assert rp._derive_root("shop.example.com.au") == "example.com.au"
    assert rp._derive_root("api.example.co.jp") == "example.co.jp"
    assert rp._derive_root("app.example.com") == "example.com"
    assert rp._derive_root("user.github.io") == "user.github.io"


def test_normalize_scope_keeps_wildcard_and_apex_distinct() -> None:
    patterns = rp._normalize_scope("example.com,*.example.com", "example.com")
    assert patterns == ["example.com", "*.example.com"]
    assert rp._in_scope("example.com", patterns)
    assert rp._in_scope("app.example.com", patterns)

    wildcard_only = rp._normalize_scope(["*.example.com"], "example.com")
    assert wildcard_only == ["*.example.com"]
    assert not rp._in_scope("example.com", wildcard_only)
    assert rp._in_scope("app.example.com", wildcard_only)

    apex_only = rp._normalize_scope(["example.com"], "example.com")
    assert rp._in_scope("example.com", apex_only)
    assert not rp._in_scope("app.example.com", apex_only)


def test_preflight_derives_multi_label_root(tmp_path: Path) -> None:
    workspace = make_workspace(tmp_path)
    result = rp.preflight(
        "hunt",
        "app.example.co.uk",
        scope=["example.co.uk", "*.example.co.uk"],
        workspace=workspace,
    )
    assert result["ok"] is True, result["errors"]
    assert result["root_domain"] == "example.co.uk"
    assert Path(result["testing_dir"]) == (
        workspace / "testing" / "example.co.uk" / "app.example.co.uk"
    )


def test_preflight_wildcard_only_scope_excludes_apex(tmp_path: Path) -> None:
    workspace = make_workspace(tmp_path)
    blocked = rp.preflight(
        "hunt",
        "example.com",
        root_domain="example.com",
        scope=["*.example.com"],
        workspace=workspace,
    )
    assert blocked["ok"] is False
    assert "out_of_scope" in codes(blocked)

    allowed = rp.preflight(
        "hunt",
        "app.example.com",
        root_domain="example.com",
        scope=["*.example.com"],
        workspace=workspace,
    )
    assert allowed["ok"] is True, allowed["errors"]


def test_preflight_requires_explicit_scope(tmp_path: Path) -> None:
    workspace = make_workspace(tmp_path)
    result = rp.preflight(
        "hunt",
        "app.example.com",
        root_domain="example.com",
        workspace=workspace,
    )
    assert result["ok"] is False
    assert "missing_scope" in codes(result)


def test_preflight_invalid_target_does_not_cascade(tmp_path: Path) -> None:
    workspace = make_workspace(tmp_path)
    result = rp.preflight(
        "hunt",
        "app.example.com:8443",
        root_domain="example.com",
        scope=["example.com"],
        workspace=workspace,
    )
    assert result["ok"] is False
    assert codes(result) == {"invalid_target"}


def test_preflight_usage_error_exits_three(tmp_path: Path) -> None:
    result = subprocess.run(
        [
            sys.executable,
            str(PREFLIGHT),
            "--mode",
            "hunt",
            "--workspace",
            str(tmp_path),
        ],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 3


def test_preflight_workspace_only_creates_no_tree(tmp_path: Path) -> None:
    workspace = make_workspace(tmp_path)
    result = rp.preflight("update", workspace=workspace, workspace_only=True)
    assert result["ok"] is True, result["errors"]
    assert result["testing_dir"] == ""
    assert not (workspace / "testing").exists()


def test_preflight_ctf_accepts_host_port_and_bare_ip(tmp_path: Path) -> None:
    workspace = make_workspace(tmp_path)

    host_port = rp.preflight(
        "ctf",
        "10.10.10.245:80",
        root_domain="10.10.10.245",
        scope=["10.10.10.245"],
        workspace=workspace,
    )
    assert host_port["ok"] is True, host_port["errors"]
    assert host_port["port"] == 80
    assert host_port["target"] == "10.10.10.245"
    assert Path(host_port["testing_dir"]) == (
        workspace / "testing" / "10.10.10.245" / "_root"
    )

    bare_ip = rp.preflight(
        "ctf",
        "10.10.10.245",
        scope=["10.10.10.245"],
        workspace=workspace,
    )
    assert bare_ip["ok"] is True, bare_ip["errors"]
    assert bare_ip["port"] is None
    assert bare_ip["root_domain"] == "10.10.10.245"

    hostname_port = rp.preflight(
        "ctf",
        "cap.htb:8080",
        root_domain="cap.htb",
        scope=["cap.htb"],
        workspace=workspace,
    )
    assert hostname_port["ok"] is True, hostname_port["errors"]
    assert hostname_port["port"] == 8080
    assert hostname_port["target"] == "cap.htb"


def test_preflight_hunt_still_rejects_host_port(tmp_path: Path) -> None:
    workspace = make_workspace(tmp_path)
    result = rp.preflight(
        "hunt",
        "app.example.com:8443",
        root_domain="example.com",
        scope=["example.com"],
        workspace=workspace,
    )
    assert result["ok"] is False
    assert codes(result) == {"invalid_target"}


def test_ctf_skill_source_runtime_parity() -> None:
    registry = sr.load_registry()
    for sid in ("ctf-methodology", "privilege-escalation"):
        skill = next(item for item in registry["skills"] if item["id"] == sid)
        source = (HUNTING / skill["path"]).read_bytes()
        runtime = (HUNTING / skill["runtime_path"]).read_bytes()
        assert source == runtime, sid

