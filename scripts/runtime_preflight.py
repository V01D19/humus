#!/usr/bin/env python3
"""Runtime preflight: the boot gate and session bootstrap creator.

Every hunting session must pass this gate before a skill is loaded.  The gate
fails closed: an invalid mode, an out-of-scope target, a workspace escape, a
root/subdomain mismatch or missing memory infrastructure all block the session.

CLI
---
    runtime_preflight.py --mode hunt --target app.example.com \
        --root-domain example.com --scope example.com,*.example.com

Exit codes: 0 = ok, 2 = blocked, 3 = usage error.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

SCRIPT_PATH = Path(__file__).resolve()
HUNTING_ROOT = SCRIPT_PATH.parents[1]

VALID_MODES = {
    "recon",
    "hunt",
    "scan",
    "dorking",
    "understand",
    "report",
    "update",
    "mindmap",
    "ctf",
}

TREE_DIRS = [
    "notes",
    "requests",
    "responses",
    "screenshots",
    "scripts",
    "scans",
    "wordlists",
    "urls",
    "subdomains",
    "evidence",
    "reports",
]

REQUIRED_MEMORY_FILES = [
    "memory/report-lessons.md",
    "memory/patterns.md",
    "memory/methodology.md",
    "memory/FALSE_POSITIVE_DB.md",
    "memory/CONTEXT_LEDGER.md",
]

DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$",
    re.IGNORECASE,
)


def _is_ip_address(value: str) -> bool:
    """Return True when ``value`` is a bare IPv4/IPv6 literal."""
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def _split_host_port(value: str) -> tuple[str, int | None, bool]:
    """Split an optional ``:port`` suffix for CTF-mode targets.

    Returns ``(host, port, valid)``.  A value without a colon is returned
    unchanged with ``port=None``.  A malformed or out-of-range port marks the
    result invalid so the caller can fail closed with ``invalid_target``.
    """
    if ":" not in value:
        return value, None, True
    host, _, port_text = value.rpartition(":")
    if not host or not port_text.isdigit():
        return value, None, False
    port = int(port_text)
    if not 1 <= port <= 65535:
        return value, None, False
    return host, port, True


# Common multi-label public suffixes (and private suffixes) so ``_derive_root``
# does not mistake the suffix for the registrable domain.  This is intentionally a
# conservative allow-list: unknown suffixes fall back to the last two labels.
PUBLIC_SUFFIXES = {
    # United Kingdom
    "ac.uk", "co.uk", "gov.uk", "ltd.uk", "me.uk", "net.uk", "nhs.uk",
    "org.uk", "plc.uk", "police.uk", "sch.uk",
    # Oceania
    "com.au", "edu.au", "gov.au", "id.au", "net.au", "org.au",
    "ac.nz", "co.nz", "govt.nz", "net.nz", "org.nz", "school.nz",
    # Asia
    "ac.jp", "co.jp", "go.jp", "ne.jp", "or.jp",
    "com.cn", "edu.cn", "gov.cn", "net.cn", "org.cn",
    "co.in", "firm.in", "gen.in", "ind.in", "net.in", "org.in",
    "co.kr", "ne.kr", "or.kr", "re.kr",
    "com.hk", "com.my", "com.ph", "com.sg", "com.tw", "com.vn",
    "co.id", "or.id", "web.id",
    "co.th", "ac.th", "go.th", "in.th",
    "com.pk", "com.sa", "com.eg",
    # Americas
    "com.br", "gov.br", "net.br", "org.br",
    "com.ar", "com.bo", "com.co", "com.ec", "com.mx", "com.pe",
    "com.py", "com.uy", "com.ve",
    # Europe / Africa / Middle East
    "com.es", "com.gr", "com.pl", "com.pt", "com.ru", "com.tr", "com.ua",
    "co.il", "ac.il", "gov.il", "org.il",
    "co.za", "gov.za", "net.za", "org.za",
    # Common private suffixes (registrable boundary is one label deeper)
    "appspot.com", "azurewebsites.net", "blogspot.com", "cloudfront.net",
    "github.io", "gitlab.io", "herokuapp.com", "netlify.app", "pages.dev",
    "vercel.app", "workers.dev", "wordpress.com",
}


def _error(code: str, message: str) -> dict[str, str]:
    return {"code": code, "message": message}


def _as_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [part.strip() for part in value.split(",") if part.strip()]
    return [str(part).strip() for part in value if str(part).strip()]


def _normalize_scope(scope: Any, root_domain: str) -> list[str]:
    """Normalize scope patterns while preserving wildcard semantics.

    ``example.com`` and ``*.example.com`` are kept as distinct patterns: the
    bare domain matches only the apex, and the wildcard matches only subdomains.
    Stripping ``*.`` (the previous behavior) silently widened a wildcard-only
    scope to include the apex and collapsed the two patterns into one.

    An omitted scope returns an empty list.  Preflight treats that as a hard
    ``missing_scope`` failure rather than defaulting to ``[root, *.root]``.
    """
    patterns = _as_list(scope)
    if not patterns:
        return []
    normalized: list[str] = []
    for pattern in patterns:
        value = pattern.lower().strip()
        if value.startswith("http://") or value.startswith("https://"):
            value = value.split("://", 1)[1]
        value = value.split("/", 1)[0].split(":", 1)[0]
        wildcard = value.startswith("*.")
        if wildcard:
            value = value[2:]
        value = value.rstrip(".")
        if not value:
            continue
        normalized_value = f"*.{value}" if wildcard else value
        if normalized_value not in normalized:
            normalized.append(normalized_value)
    return normalized


def _in_scope(target: str, patterns: list[str]) -> bool:
    target = target.lower().rstrip(".")
    for pattern in patterns:
        pattern = pattern.lower().rstrip(".")
        if pattern.startswith("*."):
            base = pattern[2:]
            # A wildcard covers subdomains only, never the apex.
            if base and target.endswith("." + base):
                return True
        elif target == pattern:
            # A bare pattern is apex-only.
            return True
    return False


def _derive_root(target: str) -> str:
    """Return the registrable domain, respecting multi-label public suffixes.

    ``app.example.co.uk`` must derive ``example.co.uk`` rather than ``co.uk``.
    Unknown suffixes fall back to the last two labels.
    """
    labels = [label for label in target.lower().strip(".").split(".") if label]
    if len(labels) <= 2:
        return ".".join(labels)
    for index in range(1, len(labels)):
        if ".".join(labels[index:]) in PUBLIC_SUFFIXES:
            return ".".join(labels[index - 1:])
    return ".".join(labels[-2:])


def _normalize_workspace(path: Path) -> Path:
    """Accept either the repo root or a ``testing/<root>/<subdomain>`` path.

    The documented boot command may pass the per-target testing directory. Walk
    up to the nearest ancestor that owns both ``memory/`` and ``testing/`` so the
    gate still validates the real workspace. Paths outside such a tree are left
    untouched and therefore still fail closed on missing memory infrastructure.
    """
    if (path / "memory").is_dir():
        return path
    for ancestor in path.parents:
        if not (ancestor / "memory").is_dir():
            continue
        testing_root = ancestor / "testing"
        if not testing_root.is_dir():
            continue
        try:
            path.relative_to(testing_root)
        except ValueError:
            continue
        return ancestor
    return path


def _bootstrap_text(
    mode: str,
    target: str,
    root_domain: str,
    scope: list[str],
    session_id: str,
    skills: list[str],
) -> str:
    lines = [
        "# Session Bootstrap",
        "",
        "> Generated by `scripts/runtime_preflight.py`. Do not edit the header;",
        "> append working notes below it.",
        "",
        "## Session",
        "",
        f"- Mode: `{mode}`",
        f"- Target: `{target}`",
        f"- Root domain: `{root_domain}`",
        f"- Session id: `{session_id}`",
        f"- Scope: {', '.join(f'`{item}`' for item in scope)}",
        f"- Created: `{datetime.now(timezone.utc).strftime('%Y-%m-%d')}`",
        "",
        "## Resolved skills",
        "",
    ]
    if skills:
        lines += [f"- `{sid}`" for sid in skills]
    else:
        lines.append("- `recon-methodology` (foundation fallback)")
    lines += [
        "",
        "## Working notes",
        "",
        "- [ ] Read AGENTS.md and prioritization.md.",
        "- [ ] Capture a baseline request/response.",
        "- [ ] Record hypotheses as candidate findings.",
        "",
    ]
    return "\n".join(lines)


def _resolve_skills(workspace: Path, scenario: str) -> list[str]:
    """Best-effort skill resolution; preflight must not depend on the registry."""
    try:
        import skill_registry  # type: ignore

        registry = None
        local = workspace / "runtime/registry.json"
        if local.is_file():
            registry = skill_registry.load_registry(workspace)
        else:
            registry = skill_registry.load_registry(HUNTING_ROOT)
        return list(
            skill_registry.resolve_scenario(scenario, registry=registry)["skills"]
        )
    except Exception:  # noqa: BLE001 - resolution is advisory at boot
        return ["recon-methodology"]


def preflight(
    mode: str,
    target: str | None = None,
    root_domain: str | None = None,
    scope: Any = None,
    workspace: str | Path | None = None,
    session_id: str | None = None,
    scenario: str | None = None,
    root: str | None = None,
    subdomain: str | None = None,
    ensure_session: bool = False,
    workspace_only: bool = False,
    **aliases: Any,
) -> dict[str, Any]:
    """Validate a session request and create its testing tree.

    Returns a documented dictionary.  ``ok`` is false if any hard gate fails;
    ``errors`` contains machine-readable codes.  The function is idempotent.
    """
    target = target or subdomain or aliases.pop("host", None)
    root_domain = root_domain or root or aliases.pop("domain", None)
    workspace = (
        workspace
        or aliases.pop("base_dir", None)
        or aliases.pop("workspace_root", None)
    )
    if aliases:
        raise TypeError(f"unexpected preflight arguments: {sorted(aliases)}")

    workspace_arg = str(workspace) if workspace is not None else ""
    workspace_path = Path(workspace or Path.cwd()).expanduser().resolve()
    mode_value = str(mode or "").strip().lower()
    target_value = str(target or "").strip().lower().rstrip(".")
    root_value = str(root_domain or "").strip().lower().rstrip(".")
    errors: list[dict[str, str]] = []
    warnings: list[str] = []
    created: list[str] = []

    normalized_workspace = _normalize_workspace(workspace_path)
    if normalized_workspace != workspace_path:
        warnings.append(
            f"workspace normalized to {normalized_workspace} from {workspace_path}"
        )
        workspace_path = normalized_workspace

    if ".." in workspace_arg:
        errors.append(
            _error(
                "workspace_escape",
                f"workspace {workspace_arg!r} contains a parent-directory segment",
            )
        )

    if mode_value not in VALID_MODES:
        errors.append(
            _error(
                "invalid_mode",
                f"mode {mode_value!r} is not one of {sorted(VALID_MODES)}",
            )
        )

    patterns = _normalize_scope(scope, root_value)
    target_host = target_value
    target_port: int | None = None
    target_split_ok = True
    if mode_value == "ctf" and target_value:
        # CTF labs are reached by bare IP or ``host:port``. Split the optional
        # port here and validate only the host with DOMAIN_RE. Bug-bounty modes
        # keep the strict, port-free domain check below.
        target_host, target_port, target_split_ok = _split_host_port(target_value)
    if not workspace_only:
        # Workspace escapes are checked before domain validation so path-like
        # targets are reported with the precise gate that rejected them.
        unsafe = (
            not target_host
            or "/" in target_host
            or "\\" in target_host
            or ".." in target_host
            or target_host.startswith(".")
        )
        target_valid = False
        if unsafe:
            errors.append(
                _error(
                    "workspace_escape",
                    f"target {target!r} would escape the testing workspace",
                )
            )
        elif not target_split_ok or not DOMAIN_RE.match(target_host):
            # Structural target errors short-circuit the remaining target gates
            # so one bad hostname does not cascade into
            # subdomain_mismatch/out_of_scope.
            errors.append(
                _error("invalid_target", f"target {target!r} is not a domain")
            )
        else:
            target_valid = True

        root_valid = False
        if not root_value:
            if target_valid:
                if mode_value == "ctf" and _is_ip_address(target_host):
                    root_value = target_host
                else:
                    root_value = _derive_root(target_host)
                if DOMAIN_RE.match(root_value):
                    root_valid = True
                else:
                    errors.append(
                        _error(
                            "invalid_root_domain",
                            f"root domain {root_value!r} is not a domain",
                        )
                    )
        elif "/" in root_value or "\\" in root_value or ".." in root_value:
            errors.append(
                _error(
                    "workspace_escape",
                    f"root domain {root_domain!r} would escape the testing workspace",
                )
            )
        elif not DOMAIN_RE.match(root_value):
            errors.append(
                _error(
                    "invalid_root_domain",
                    f"root domain {root_value!r} is not a domain",
                )
            )
        else:
            root_valid = True

        patterns = _normalize_scope(scope, root_value)
        if target_valid and root_valid:
            if not (
                target_host == root_value
                or target_host.endswith("." + root_value)
            ):
                errors.append(
                    _error(
                        "subdomain_mismatch",
                        f"target {target_host!r} is not {root_value!r} or a subdomain of it",
                    )
                )
            if not patterns:
                errors.append(
                    _error(
                        "missing_scope",
                        "an explicit --scope is required; it is never inferred",
                    )
                )
            elif not _in_scope(target_host, patterns):
                errors.append(
                    _error(
                        "out_of_scope",
                        f"target {target_host!r} does not match scope {patterns}",
                    )
                )

    missing_memory = [
        rel for rel in REQUIRED_MEMORY_FILES if not (workspace_path / rel).is_file()
    ]
    if missing_memory:
        errors.append(
            _error(
                "missing_memory_infrastructure",
                "missing required memory files: " + ", ".join(missing_memory),
            )
        )

    testing_root = (workspace_path / "testing").resolve()
    if workspace_only:
        # Offline modes such as /update have no live target.  Validate the
        # workspace and memory infrastructure, but never create a fake target
        # tree under testing/.
        result: dict[str, Any] = {
            "ok": False,
            "allowed": False,
            "status": "blocked",
            "mode": mode_value,
            "target": "",
            "root_domain": "",
            "scope": patterns,
            "port": None,
            "workspace": str(workspace_path),
            "testing_dir": "",
            "testing_root": str(testing_root),
            "bootstrap": "",
            "bootstrap_path": "",
            "session_id": session_id or f"{mode_value}:workspace",
            "session": session_id or f"{mode_value}:workspace",
            "ensure_session": bool(ensure_session),
            "workspace_only": True,
            "created": created,
            "errors": errors,
            "error_codes": [error["code"] for error in errors],
            "warnings": warnings,
            "tree": [],
            "paths": [],
        }
        if errors:
            return result
        result["ok"] = True
        result["allowed"] = True
        result["status"] = "ok"
        result["error_codes"] = []
        return result

    subdomain = "_root" if target_host == root_value else target_host
    testing_dir = (
        workspace_path / "testing" / (root_value or "_invalid") / (subdomain or "_root")
    ).resolve()
    try:
        testing_dir.relative_to(testing_root)
    except ValueError:
        errors.append(
            _error(
                "workspace_escape",
                f"testing path {testing_dir} escapes {testing_root}",
            )
        )

    bootstrap_path = testing_dir / "notes" / "session-bootstrap.md"
    result: dict[str, Any] = {
        "ok": False,
        "allowed": False,
        "status": "blocked",
        "mode": mode_value,
        "target": target_host,
        "root_domain": root_value,
        "scope": patterns,
        "port": target_port,
        "workspace": str(workspace_path),
        "testing_dir": str(testing_dir),
        "testing_root": str(testing_root),
        "bootstrap": str(bootstrap_path),
        "bootstrap_path": str(bootstrap_path),
        "session_id": session_id or f"{mode_value}:{target_host}",
        "session": session_id or f"{mode_value}:{target_host}",
        "ensure_session": bool(ensure_session),
        "created": created,
        "errors": errors,
        "error_codes": [error["code"] for error in errors],
        "warnings": warnings,
        "tree": [str(testing_dir / rel) for rel in TREE_DIRS],
        "paths": [str(testing_dir / rel) for rel in TREE_DIRS],
    }

    if errors:
        return result

    # ---- create the tree (idempotent) -----------------------------------
    for rel in TREE_DIRS:
        directory = testing_dir / rel
        if not directory.exists():
            directory.mkdir(parents=True, exist_ok=True)
            created.append(str(directory.relative_to(workspace_path)))

    logs_dir = workspace_path / "logs"
    if not logs_dir.exists():
        logs_dir.mkdir(parents=True, exist_ok=True)
        created.append(str(logs_dir.relative_to(workspace_path)))

    skills = _resolve_skills(workspace_path, scenario or f"{mode_value} {target_host}")
    if not bootstrap_path.exists():
        bootstrap_path.parent.mkdir(parents=True, exist_ok=True)
        bootstrap_path.write_text(
            _bootstrap_text(
                mode_value, target_host, root_value, patterns, result["session_id"], skills
            ),
            encoding="utf-8",
        )
        created.append(str(bootstrap_path.relative_to(workspace_path)))
    else:
        warnings.append("bootstrap already exists; left unchanged")

    result["skills"] = skills
    result["ok"] = True
    result["allowed"] = True
    result["status"] = "ok"
    result["error_codes"] = []
    return result


class _ArgumentParser(argparse.ArgumentParser):
    """Argparse variant that uses exit code 3 for usage errors.

    ``0`` means success and ``2`` means a blocked gate, so callers need a
    distinct code for malformed CLI usage.
    """

    def error(self, message: str) -> None:  # type: ignore[override]
        self.print_usage(sys.stderr)
        print(f"{self.prog}: error: {message}", file=sys.stderr)
        raise SystemExit(3)


def main(argv: Iterable[str] | None = None) -> int:
    parser = _ArgumentParser(
        prog="runtime_preflight.py",
        description="Boot gate and session bootstrap creator.",
    )
    parser.add_argument("--mode", required=True, help="session mode")
    parser.add_argument("--target", default=None, help="target hostname")
    parser.add_argument(
        "--subdomain",
        default=None,
        help="alias for --target (a subdomain of --root-domain)",
    )
    parser.add_argument(
        "--root-domain",
        "--domain",
        dest="root_domain",
        default=None,
        help="approved root domain",
    )
    parser.add_argument(
        "--scope",
        action="append",
        default=None,
        help="allowed scope pattern(s); comma separated or repeated",
    )
    parser.add_argument(
        "--workspace",
        "--base-dir",
        dest="workspace",
        default=None,
        help="workspace root (default cwd)",
    )
    parser.add_argument("--session-id", "--session", dest="session_id", default=None)
    parser.add_argument("--scenario", default=None, help="free-form scenario for routing")
    parser.add_argument(
        "--ensure-session",
        action="store_true",
        help="ensure the session bootstrap exists (idempotent)",
    )
    parser.add_argument(
        "--workspace-only",
        action="store_true",
        help="validate the workspace and memory only; create no target tree (offline modes)",
    )
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    args = parser.parse_args(list(argv) if argv is not None else None)

    target = args.target or args.subdomain
    if not target and not args.workspace_only:
        parser.error("one of --target or --subdomain is required")

    result = preflight(
        mode=args.mode,
        target=target,
        root_domain=args.root_domain,
        scope=args.scope,
        workspace=args.workspace,
        session_id=args.session_id,
        scenario=args.scenario,
        ensure_session=args.ensure_session,
        workspace_only=args.workspace_only,
    )

    if args.json:
        print(json.dumps(result, indent=2))
    elif result["ok"]:
        print(f"OK: {result['mode']} session for {result['target']}")
        print(f"testing: {result['testing_dir']}")
        print(f"bootstrap: {result['bootstrap']}")
        print(f"skills: {', '.join(result.get('skills', []))}")
        if result["created"]:
            print(f"created {len(result['created'])} path(s)")
    else:
        print("BLOCKED: preflight failed", file=sys.stderr)
        for error in result["errors"]:
            print(f"  - {error['code']}: {error['message']}", file=sys.stderr)

    return 0 if result["ok"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
