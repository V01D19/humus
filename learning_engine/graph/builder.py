"""Build a deterministic attack-surface / finding graph."""

from __future__ import annotations

from typing import Any, Iterable


def build_graph(
    findings: Iterable[dict[str, Any]],
    routes: Iterable[dict[str, Any]] | None = None,
    target: str = "target",
) -> dict[str, Any]:
    nodes: list[dict[str, Any]] = [{"id": target, "label": target, "type": "target"}]
    edges: list[dict[str, str]] = []
    seen = {target}
    host_nodes = {target}

    for route in routes or []:
        host = str(route.get("host") or target)
        path = str(route.get("path") or "/")
        # Track host nodes explicitly so a route edge originates from its own
        # host instead of silently falling back to the target node.
        if host not in host_nodes:
            host_nodes.add(host)
            if host not in seen:
                seen.add(host)
                nodes.append({"id": host, "label": host, "type": "host"})
        node_id = f"{host}{path}"
        if node_id not in seen:
            seen.add(node_id)
            nodes.append({"id": node_id, "label": node_id, "type": "route"})
            edges.append({"source": host, "target": node_id})

    for finding in findings:
        fid = str(finding.get("id") or "finding")
        label = str(finding.get("title") or fid)
        if fid not in seen:
            seen.add(fid)
            nodes.append(
                {
                    "id": fid,
                    "label": label,
                    "type": "finding",
                    "state": finding.get("state", ""),
                    "priority": finding.get("priority", ""),
                }
            )
            edges.append(
                {"source": str(finding.get("target") or target), "target": fid}
            )

    return {"target": target, "nodes": nodes, "edges": edges}


def to_mermaid(graph: dict[str, Any]) -> str:
    lines = ["graph TD"]
    for node in graph.get("nodes", []):
        node_id = _safe_id(str(node["id"]))
        label = str(node.get("label", node["id"])).replace('"', "'")
        shape = "([" + label + "])" if node.get("type") == "target" else "[" + label + "]"
        lines.append(f"  {node_id}{shape}")
    for edge in graph.get("edges", []):
        lines.append(f"  {_safe_id(edge['source'])} --> {_safe_id(edge['target'])}")
    return "\n".join(lines)


def _safe_id(value: str) -> str:
    cleaned = "".join(char if char.isalnum() else "_" for char in value)
    return f"n_{cleaned}" if cleaned[:1].isdigit() else cleaned
