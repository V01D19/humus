#!/usr/bin/env python3
"""Deterministic scenario -> skill resolver for the hunting runtime.

The registry at ``runtime/registry.json`` is the single source of truth
for skills, aliases, routes, agents and commands.  This module deliberately has
no third-party dependencies so it can run as the first gate in CI.

Commands
--------
    skill_registry.py check
    skill_registry.py sync [--root DIR] [--json]
    skill_registry.py resolve "<scenario text>" [--json]
    skill_registry.py resolve --scenario "<scenario text>" [--mode MODE] [--paths-only]
    skill_registry.py generate <skill-id> [--root DIR]
    skill_registry.py manifest [--root DIR]

The source of truth for every skill is ``skills/<id>.md``.  The runtime copy
under ``.agents/skills/<id>/SKILL.md`` is generated from it; ``sync`` writes a
runtime copy only when its bytes differ, and ``check`` fails when any pair
drifts.

Exit codes
----------
    0  success
    1  contract/validation failure
    2  conflict (generate target already exists)
    3  usage error
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any, Iterable

SCRIPT_PATH = Path(__file__).resolve()
HUNTING_ROOT = SCRIPT_PATH.parents[1]
REGISTRY_REL = Path("runtime/registry.json")
MANIFEST_REL = Path("runtime/opencode/manifest.md")
GENERATED_MANIFEST_MARKER = "# Runtime Manifest"
SKILLS_REL = Path("skills")
RUNTIME_SKILLS_REL = Path(".agents/skills")

FOUNDATION_FALLBACK = "recon-methodology"


# ---------------------------------------------------------------------------
# Loading / validation helpers
# ---------------------------------------------------------------------------
def registry_path(root: Path | None = None) -> Path:
    return (root or HUNTING_ROOT) / REGISTRY_REL


def load_registry(root: Path | None = None) -> dict[str, Any]:
    path = registry_path(root)
    with path.open("r", encoding="utf-8") as handle:
        data = json.load(handle)
    if not isinstance(data, dict):
        raise ValueError("registry root must be a JSON object")
    return data


def _norm(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", " ", value.lower()).strip()


def _tokens(value: str) -> set[str]:
    return {token for token in _norm(value).split() if token}


def skill_ids(registry: dict[str, Any]) -> list[str]:
    return [str(skill["id"]) for skill in registry.get("skills", [])]


def skill_index(registry: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {str(skill["id"]): skill for skill in registry.get("skills", [])}


def alias_index(registry: dict[str, Any]) -> dict[str, str]:
    aliases: dict[str, str] = {}
    for skill in registry.get("skills", []):
        sid = str(skill["id"])
        aliases[_norm(sid)] = sid
        aliases[_norm(str(skill.get("name", sid)))] = sid
        for alias in skill.get("aliases", []):
            aliases[_norm(str(alias))] = sid
    for alias, target in registry.get("aliases", {}).items():
        aliases[_norm(alias)] = str(target)
    return aliases


def _resolve_path(root: Path, rel: str) -> Path:
    return (root / rel).resolve()


# ---------------------------------------------------------------------------
# sync
# ---------------------------------------------------------------------------
def skill_sync_pairs(
    registry: dict[str, Any], root: Path | None = None
) -> list[tuple[Path, Path]]:
    """Return the ordered ``(source, runtime)`` pairs to keep in sync.

    Registry entries define their own paths.  Every other ``skills/*.md`` file
    (the support skills that are not registered as routing skills) follows the
    ``skills/<id>.md -> .agents/skills/<id>/SKILL.md`` convention.
    """
    root = (root or HUNTING_ROOT).resolve()
    pairs: list[tuple[Path, Path]] = []
    seen: set[Path] = set()

    for skill in registry.get("skills", []):
        source_rel = str(skill.get("path", "")).strip()
        runtime_rel = str(skill.get("runtime_path", "")).strip()
        if not source_rel or not runtime_rel:
            continue
        source = Path(source_rel)
        if source in seen:
            continue
        seen.add(source)
        pairs.append((source, Path(runtime_rel)))

    skills_dir = root / SKILLS_REL
    if skills_dir.is_dir():
        for source in sorted(skills_dir.glob("*.md")):
            source_rel = source.relative_to(root)
            if source_rel in seen:
                continue
            seen.add(source_rel)
            pairs.append(
                (source_rel, RUNTIME_SKILLS_REL / source.stem / "SKILL.md")
            )

    return pairs


def sync_skills(
    root: Path | None = None, registry: dict[str, Any] | None = None
) -> dict[str, Any]:
    """Copy every drifted ``skills/<id>.md`` to its runtime ``SKILL.md``.

    The operation is strictly per-file: a runtime copy is written only when its
    bytes differ from the source.  Unchanged files are never opened for writing,
    which keeps mtimes stable and avoids noisy churn.
    """
    root = (root or HUNTING_ROOT).resolve()
    registry = registry or load_registry(root)
    synced: list[str] = []
    pairs = skill_sync_pairs(registry, root)

    for source_rel, runtime_rel in pairs:
        source = root / source_rel
        if not source.is_file():
            continue
        runtime = root / runtime_rel
        source_bytes = source.read_bytes()
        if runtime.is_file() and runtime.read_bytes() == source_bytes:
            continue
        runtime.parent.mkdir(parents=True, exist_ok=True)
        runtime.write_bytes(source_bytes)
        synced.append(runtime_rel.as_posix())

    return {"ok": True, "synced": synced, "pairs": len(pairs)}


def skill_sync_errors(
    registry: dict[str, Any], root: Path | None = None
) -> list[str]:
    """Return drift errors between skill sources and runtime copies."""
    root = (root or HUNTING_ROOT).resolve()
    errors: list[str] = []

    for source_rel, runtime_rel in skill_sync_pairs(registry, root):
        source = root / source_rel
        if not source.is_file():
            # Missing registry sources are reported by validate_registry.
            continue
        runtime = root / runtime_rel
        if not runtime.is_file():
            errors.append(
                f"skill {source.stem}: runtime copy missing: {runtime_rel.as_posix()}"
            )
            continue
        if runtime.read_bytes() != source.read_bytes():
            errors.append(
                f"skill {source.stem}: runtime copy out of sync with "
                f"{source_rel.as_posix()}"
            )

    return errors


# ---------------------------------------------------------------------------
# check
# ---------------------------------------------------------------------------
def validate_registry(registry: dict[str, Any], root: Path | None = None) -> list[str]:
    """Return a list of human readable contract violations (empty == valid)."""
    root = (root or HUNTING_ROOT).resolve()
    errors: list[str] = []

    skills = registry.get("skills")
    if not isinstance(skills, list) or not skills:
        return ["registry.skills must be a non-empty list"]

    ids = [str(skill.get("id", "")) for skill in skills]
    if "" in ids:
        errors.append("every skill requires a non-empty id")
    duplicates = sorted({sid for sid in ids if ids.count(sid) > 1})
    if duplicates:
        errors.append(f"duplicate skill ids: {', '.join(duplicates)}")

    known = set(ids)
    foundation = str(registry.get("foundation", ""))
    if foundation not in known:
        errors.append(f"foundation skill {foundation!r} is not registered")

    for skill in skills:
        sid = str(skill.get("id", "<missing>"))
        for field in ("name", "path", "runtime_path", "summary"):
            if not str(skill.get(field, "")).strip():
                errors.append(f"skill {sid}: missing {field}")
        for field in ("path", "runtime_path"):
            rel = str(skill.get(field, ""))
            if rel and not _resolve_path(root, rel).is_file():
                errors.append(f"skill {sid}: {field} does not exist: {rel}")
        if not isinstance(skill.get("aliases", []), list):
            errors.append(f"skill {sid}: aliases must be a list")

    aliases = alias_index(registry)
    for alias, target in aliases.items():
        if target not in known:
            errors.append(f"alias {alias!r} points at unknown skill {target!r}")

    for route, payload in registry.get("routes", {}).items():
        if not isinstance(payload, dict):
            errors.append(f"route {route!r} must be an object")
            continue
        for sid in payload.get("skills", []):
            if sid not in known:
                errors.append(f"route {route!r} references unknown skill {sid!r}")

    for phrase, targets in registry.get("trigger_map", {}).items():
        if not isinstance(targets, list):
            errors.append(f"trigger_map {phrase!r} must map to a list")
            continue
        for sid in targets:
            if sid not in known:
                errors.append(
                    f"trigger_map {phrase!r} references unknown skill {sid!r}"
                )

    for agent in registry.get("agents", []):
        aid = str(agent.get("id", "<missing>"))
        rel = str(agent.get("path", ""))
        if not rel:
            errors.append(f"agent {aid}: missing path")
        elif not _resolve_path(root, rel).is_file():
            errors.append(f"agent {aid}: path does not exist: {rel}")

    for command in registry.get("commands", []):
        name = str(command.get("name", "<missing>"))
        rel = str(command.get("path", ""))
        if not rel:
            errors.append(f"command {name}: missing path")
        elif not _resolve_path(root, rel).is_file():
            errors.append(f"command {name}: path does not exist: {rel}")

    manifest = root / MANIFEST_REL
    if not manifest.is_file():
        errors.append(f"manifest missing: {MANIFEST_REL}")
    else:
        text = manifest.read_text(encoding="utf-8")
        for sid in ids:
            if f"`{sid}`" not in text:
                errors.append(f"manifest is missing skill {sid!r}")
        for agent in registry.get("agents", []):
            if f"`{agent.get('id')}`" not in text:
                errors.append(f"manifest is missing agent {agent.get('id')!r}")
        for command in registry.get("commands", []):
            if f"`{command.get('name')}`" not in text:
                errors.append(f"manifest is missing command {command.get('name')!r}")

    errors.extend(skill_sync_errors(registry, root))

    return errors


def _phrase_pattern(phrase: str) -> re.Pattern[str] | None:
    """Compile a normalized phrase into a token-boundary regex.

    Matching on token boundaries prevents accidental substring hits such as
    ``api`` inside ``rapid`` or ``s3`` inside ``css3``.  Phrases are normalized
    the same way as the scenario text, so punctuation and hyphenation collapse
    to single spaces.
    """
    normalized = _norm(phrase)
    if not normalized:
        return None
    parts = [re.escape(part) for part in normalized.split()]
    return re.compile(r"(?<![a-z0-9])" + r"\s+".join(parts) + r"(?![a-z0-9])")


def _contains_phrase(normalized_text: str, phrase: str) -> bool:
    pattern = _phrase_pattern(phrase)
    return bool(pattern and pattern.search(normalized_text))


# ---------------------------------------------------------------------------
# resolve
# ---------------------------------------------------------------------------
def resolve_scenario(
    scenario: str,
    registry: dict[str, Any] | None = None,
    root: Path | None = None,
) -> dict[str, Any]:
    """Resolve free-form scenario text to an ordered, deduplicated skill list.

    The foundation skill is always first.  Unknown scenarios degrade gracefully
    to the foundation-only playbook rather than raising.

    Matching is token-boundary aware.  All direct matches are collected first,
    then routes are expanded once each to a deterministic fixed point, so
    equivalent scenarios such as ``"sql injection"`` and ``"sqli"`` resolve to
    the same ordered skill set.
    """
    root = (root or HUNTING_ROOT).resolve()
    registry = registry or load_registry(root)
    scenario_text = str(scenario or "").strip()
    normalized = _norm(scenario_text)
    scenario_tokens = _tokens(scenario_text)

    by_id = skill_index(registry)
    aliases = alias_index(registry)
    foundation = str(registry.get("foundation") or FOUNDATION_FALLBACK)
    if foundation not in by_id:
        raise ValueError(f"foundation skill {foundation!r} is missing from registry")

    ordered: list[str] = []
    matched_terms: list[str] = []

    def add(sid: str, term: str) -> bool:
        if sid in by_id and sid not in ordered:
            ordered.append(sid)
            if term not in matched_terms:
                matched_terms.append(term)
            return True
        return False

    # 1. Explicit alias / skill-name mentions (token boundaries).
    for alias, sid in sorted(aliases.items()):
        if _contains_phrase(normalized, alias):
            add(sid, alias)

    # 2. Trigger phrases (token boundaries).
    for phrase, targets in sorted(registry.get("trigger_map", {}).items()):
        if _contains_phrase(normalized, phrase):
            for sid in targets:
                add(str(sid), str(phrase))

    # 3. Route keys (e.g. "sqli", "idor") on token boundaries.
    for route, payload in sorted(registry.get("routes", {}).items()):
        if _contains_phrase(normalized, route):
            for sid in payload.get("skills", []):
                add(str(sid), str(route))

    # 4. Per-skill trigger tokens (fallback for partial matches).
    for skill in registry.get("skills", []):
        sid = str(skill["id"])
        triggers = {_norm(str(t)) for t in skill.get("triggers", []) if str(t).strip()}
        if triggers & scenario_tokens or normalized in triggers:
            add(sid, sid)

    # 5. Expand the route that owns each matched skill once, to a fixed point.
    # The queue is seeded from direct matches only, so the expansion order is
    # deterministic and independent of how the scenario was phrased.
    routes = registry.get("routes", {})
    queue: list[str] = list(ordered)
    expanded_routes: set[str] = set()
    while queue:
        sid = queue.pop(0)
        route = str(by_id[sid].get("route", ""))
        if not route or route in expanded_routes:
            continue
        expanded_routes.add(route)
        payload = routes.get(route, {})
        for routed in payload.get("skills", []):
            if add(str(routed), f"route:{route}"):
                queue.append(str(routed))

    if foundation in ordered:
        ordered.remove(foundation)
    result_ids = [foundation, *ordered]
    result_ids = list(dict.fromkeys(result_ids))

    notes: list[str] = []
    if len(result_ids) == 1:
        notes.append(
            "No scenario keywords matched; returning the foundation playbook only."
        )
    else:
        notes.append(f"Matched {len(result_ids) - 1} specialist skill(s).")

    return {
        "scenario": scenario_text,
        "foundation": foundation,
        "matched_terms": matched_terms,
        "skills": result_ids,
        "paths": [str(by_id[sid].get("path", "")) for sid in result_ids],
        "notes": notes,
    }


# ---------------------------------------------------------------------------
# generate / manifest
# ---------------------------------------------------------------------------
SKILL_TEMPLATE = """---
id: {sid}
name: {name}
aliases: [{sid}]
triggers: [{sid}]
route: generated
status: scaffold
---

# {name}

> Scaffolded by `skill_registry.py generate`. Replace this placeholder with a
> concrete, evidence-driven playbook before using it in an authorized test.

## Scope & preconditions

- Confirm written authorization and the program's scope before testing.
- Record the exact target, account tier and time window in `notes/`.

## Checklist

- [ ] Map the attack surface relevant to this skill.
- [ ] Capture a baseline request/response.
- [ ] Test the smallest safe payload that can prove impact.
- [ ] Save evidence under `evidence/` and a reproducible request under `requests/`.
- [ ] Classify as confirmed / rejected / needs-more-info in the learning engine.

## Signals

Describe the signals that should raise priority (see `signals.json`).

## False positives

Describe how to rule out the most common false positives.

## Reporting

State the minimum evidence required for a submission.
"""


def generate_skill(
    skill_id: str,
    root: Path | None = None,
    registry: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Scaffold a skill file, runtime copy, registry entry and manifest.

    Returns ``{"ok": bool, "error": str | None, "created": [...]}``.  Never
    overwrites an existing file or registry entry.
    """
    root = (root or HUNTING_ROOT).resolve()
    registry = registry or load_registry(root)
    sid = _norm(skill_id).replace(" ", "-")
    if not sid:
        return {"ok": False, "error": "invalid_skill_id", "created": []}

    existing = skill_index(registry)
    if sid in existing:
        return {"ok": False, "error": "conflict: skill already registered", "created": []}

    skill_rel = Path("skills") / f"{sid}.md"
    runtime_rel = Path(".agents/skills") / sid / "SKILL.md"
    skill_abs = root / skill_rel
    runtime_abs = root / runtime_rel
    if skill_abs.exists() or runtime_abs.exists():
        return {"ok": False, "error": "conflict: skill file already exists", "created": []}

    name = " ".join(part.capitalize() for part in sid.split("-"))
    body = SKILL_TEMPLATE.format(sid=sid, name=name)

    skill_abs.parent.mkdir(parents=True, exist_ok=True)
    runtime_abs.parent.mkdir(parents=True, exist_ok=True)
    skill_abs.write_text(body, encoding="utf-8")
    # ``skills/<id>.md`` is the single source of truth; the runtime copy is a
    # symlink so the two can never drift.
    runtime_abs.symlink_to(Path("..") / ".." / ".." / skill_rel)

    registry.setdefault("skills", []).append(
        {
            "id": sid,
            "name": name,
            "path": skill_rel.as_posix(),
            "runtime_path": runtime_rel.as_posix(),
            "aliases": [sid],
            "triggers": [sid],
            "route": "generated",
            "summary": f"Scaffolded playbook for {name}.",
        }
    )
    registry_path(root).write_text(
        json.dumps(registry, indent=2, sort_keys=False) + "\n", encoding="utf-8"
    )
    append_manifest_skill_row(registry["skills"][-1], root)
    write_manifest(registry, root)
    return {"ok": True, "error": None, "created": [str(skill_rel), str(runtime_rel)]}


MANIFEST_SKILL_TABLE_HEADER = "| Skill ID | Route | Source | Runtime | Summary |"


def _manifest_skill_row(skill: dict[str, Any]) -> str:
    return "| `{id}` | `{route}` | `{path}` | `{runtime_path}` | {summary} |".format(
        id=skill.get("id", ""),
        route=skill.get("route", ""),
        path=skill.get("path", ""),
        runtime_path=skill.get("runtime_path", ""),
        summary=str(skill.get("summary", "")).replace("|", "\\|"),
    )


def append_manifest_skill_row(
    skill: dict[str, Any], root: Path | None = None
) -> bool:
    """Append one skill row to the hand-maintained manifest Skills table.

    The OpenCode manifest is deliberately hand-maintained, so ``generate`` must
    not rewrite it.  This targeted append keeps the rest of the document intact
    and makes ``generate`` immediately followed by ``check`` pass.

    Returns ``True`` when a row was written.
    """
    root = (root or HUNTING_ROOT).resolve()
    target = root / MANIFEST_REL
    sid = str(skill.get("id", ""))
    if not sid:
        return False

    header = MANIFEST_SKILL_TABLE_HEADER
    separator = "| --- | --- | --- | --- | --- |"
    row = _manifest_skill_row(skill)

    if not target.is_file():
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(
            "# OpenCode Runtime Manifest\n\n## Skills\n\n"
            f"{header}\n{separator}\n{row}\n",
            encoding="utf-8",
        )
        return True

    text = target.read_text(encoding="utf-8")
    if f"`{sid}`" in text:
        return False

    lines = text.splitlines()
    try:
        header_index = next(
            index for index, line in enumerate(lines) if line.strip() == header
        )
    except StopIteration:
        text = (
            text.rstrip()
            + "\n\n## Skills\n\n"
            + f"{header}\n{separator}\n{row}\n"
        )
        target.write_text(text, encoding="utf-8")
        return True

    insert_at = header_index + 2
    while insert_at < len(lines) and lines[insert_at].lstrip().startswith("|"):
        insert_at += 1
    lines.insert(insert_at, row)
    trailing = "\n" if text.endswith("\n") else ""
    target.write_text("\n".join(lines) + trailing, encoding="utf-8")
    return True


def render_manifest(registry: dict[str, Any]) -> str:
    lines: list[str] = [
        "# Runtime Manifest",
        "",
        "> Reference view generated from `runtime/registry.json` by `skill_registry.py`.",
        "",
        f"Registry version: `{registry.get('version', 0)}`  ",
        f"Foundation: `{registry.get('foundation', '')}`",
        "",
        "## Skills",
        "",
        "| id | route | path | summary |",
        "| --- | --- | --- | --- |",
    ]
    for skill in registry.get("skills", []):
        lines.append(
            "| `{id}` | `{route}` | `{path}` | {summary} |".format(
                id=skill.get("id", ""),
                route=skill.get("route", ""),
                path=skill.get("path", ""),
                summary=str(skill.get("summary", "")).replace("|", "\\|"),
            )
        )

    lines += ["", "## Aliases", ""]
    for alias, target in sorted(registry.get("aliases", {}).items()):
        lines.append(f"- `{alias}` -> `{target}`")

    lines += ["", "## Routes", ""]
    for route, payload in sorted(registry.get("routes", {}).items()):
        skills = ", ".join(f"`{sid}`" for sid in payload.get("skills", []))
        lines.append(f"- `{route}`: {skills}")

    lines += ["", "## Agents", "", "| id | path | role |", "| --- | --- | --- |"]
    for agent in registry.get("agents", []):
        lines.append(
            "| `{id}` | `{path}` | {role} |".format(
                id=agent.get("id", ""),
                path=agent.get("path", ""),
                role=str(agent.get("role", "")).replace("|", "\\|"),
            )
        )

    lines += ["", "## Commands", ""]
    for command in registry.get("commands", []):
        lines.append(
            "- `{name}` -> `{path}` — {desc}".format(
                name=command.get("name", ""),
                path=command.get("path", ""),
                desc=command.get("description", ""),
            )
        )
    lines.append("")
    return "\n".join(lines)


def write_manifest(registry: dict[str, Any] | None = None, root: Path | None = None) -> Path:
    root = (root or HUNTING_ROOT).resolve()
    registry = registry or load_registry(root)
    rendered = render_manifest(registry)
    target = root / MANIFEST_REL
    target.parent.mkdir(parents=True, exist_ok=True)

    # Preserve the hand-maintained OpenCode compatibility manifest. Only create or
    # replace a file that is absent or was itself generated by this module.
    existing = target.read_text(encoding="utf-8") if target.is_file() else ""
    if not existing.strip() or existing.lstrip().startswith(GENERATED_MANIFEST_MARKER):
        target.write_text(rendered, encoding="utf-8")

    # Keep the thinner Antigravity view in sync with the same registry.
    antigravity = root / "runtime" / "antigravity" / "manifest.md"
    antigravity.parent.mkdir(parents=True, exist_ok=True)
    antigravity.write_text(
        rendered.replace("# Runtime Manifest", "# Antigravity Runtime Manifest", 1),
        encoding="utf-8",
    )
    return target


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def _cmd_check(args: argparse.Namespace) -> int:
    root = Path(args.root).resolve() if args.root else HUNTING_ROOT
    try:
        registry = load_registry(root)
    except Exception as exc:  # noqa: BLE001 - surface a clean CLI error
        print(f"FAIL: cannot load registry: {exc}", file=sys.stderr)
        return 1
    errors = validate_registry(registry, root)
    if errors:
        print(f"FAIL: {len(errors)} contract violation(s):", file=sys.stderr)
        for error in errors:
            print(f"  - {error}", file=sys.stderr)
        return 1
    print(
        "OK: registry contract valid "
        f"({len(registry.get('skills', []))} skills, "
        f"{len(registry.get('agents', []))} agents, "
        f"{len(registry.get('commands', []))} commands)"
    )
    return 0


def _cmd_resolve(args: argparse.Namespace) -> int:
    root = Path(args.root).resolve() if args.root else HUNTING_ROOT
    scenario = args.scenario_opt or args.scenario
    if not scenario or not str(scenario).strip():
        print(
            "FAIL: provide a scenario positionally or with --scenario",
            file=sys.stderr,
        )
        return 3
    try:
        result = resolve_scenario(scenario, root=root)
    except Exception as exc:  # noqa: BLE001
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1
    if args.mode:
        result["mode"] = str(args.mode).strip().lower()
    if args.paths_only:
        for path in result["paths"]:
            print(path)
        return 0
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(f"Scenario: {result['scenario']}")
        if result.get("mode"):
            print(f"Mode: {result['mode']}")
        print(f"Foundation: {result['foundation']}")
        print("Skills (in order):")
        for sid in result["skills"]:
            print(f"  - {sid}")
        for note in result["notes"]:
            print(f"Note: {note}")
    return 0


def _cmd_generate(args: argparse.Namespace) -> int:
    root = Path(args.root).resolve() if args.root else HUNTING_ROOT
    result = generate_skill(args.skill_id, root=root)
    if not result["ok"]:
        print(f"FAIL: {result['error']}", file=sys.stderr)
        return 2
    for created in result["created"]:
        print(f"created {created}")
    print("OK: skill scaffolded and registry updated")
    return 0


def _cmd_manifest(args: argparse.Namespace) -> int:
    root = Path(args.root).resolve() if args.root else HUNTING_ROOT
    path = write_manifest(root=root)
    if path.read_text(encoding="utf-8").lstrip().startswith(GENERATED_MANIFEST_MARKER):
        print(f"wrote {path}")
    else:
        print(f"preserved hand-maintained {path} (not overwritten)")
    return 0


def _cmd_sync(args: argparse.Namespace) -> int:
    root = Path(args.root).resolve() if args.root else HUNTING_ROOT
    try:
        result = sync_skills(root=root)
    except Exception as exc:  # noqa: BLE001 - surface a clean CLI error
        print(f"FAIL: cannot sync skills: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(result, indent=2))
        return 0

    for path in result["synced"]:
        print(f"synced {path}")
    if result["synced"]:
        print(f"OK: {len(result['synced'])} skill file(s) synced")
    else:
        print(f"OK: all {result['pairs']} skill file(s) already in sync")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="skill_registry.py",
        description="Deterministic scenario -> skill resolver.",
    )
    parser.add_argument(
        "--root",
        default=None,
        help="repository root containing runtime/registry.json (default: auto)",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    check = sub.add_parser("check", help="validate the registry contract")
    check.set_defaults(func=_cmd_check)

    sync = sub.add_parser(
        "sync", help="sync skills/ sources to .agents/skills/ runtime copies"
    )
    sync.add_argument("--json", action="store_true")
    sync.set_defaults(func=_cmd_sync)

    resolve = sub.add_parser("resolve", help="resolve a scenario to ordered skills")
    resolve.add_argument(
        "scenario",
        nargs="?",
        default=None,
        help="free-form scenario text (positional form)",
    )
    resolve.add_argument(
        "--scenario",
        dest="scenario_opt",
        default=None,
        help="free-form scenario text (flag form)",
    )
    resolve.add_argument(
        "--mode",
        default=None,
        help="optional gate mode label, for example test or hunt",
    )
    resolve.add_argument(
        "--paths-only",
        action="store_true",
        help="print only the resolved skill paths, one per line",
    )
    resolve.add_argument("--json", action="store_true")
    resolve.set_defaults(func=_cmd_resolve)

    generate = sub.add_parser("generate", help="scaffold a new skill")
    generate.add_argument("skill_id")
    generate.set_defaults(func=_cmd_generate)

    manifest = sub.add_parser("manifest", help="regenerate the runtime manifest")
    manifest.set_defaults(func=_cmd_manifest)

    return parser


def main(argv: Iterable[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
