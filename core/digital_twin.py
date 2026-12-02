"""Read-only asset relationship graph from supplied inventory records."""
from __future__ import annotations
from typing import Any, Iterable

def build_asset_model(assets: Iterable[dict[str, Any]]) -> dict[str, Any]:
    rows = [dict(a) for a in assets if isinstance(a, dict)]
    nodes, edges, seen, edge_seen = [], [], set(), set()
    for row in rows:
        aid = str(row.get("id") or row.get("asset_id") or row.get("name") or row.get("hostname") or "unknown")
        if aid in seen: continue
        seen.add(aid)
        nodes.append({"id": aid, "label": row.get("name") or row.get("hostname") or row.get("domain") or aid, "type": row.get("type") or row.get("category") or "unknown", "criticality": row.get("criticality") or "unknown", "owner": row.get("owner") or row.get("asset_owner")})
    node_ids = {n["id"] for n in nodes}
    for row in rows:
        aid = str(row.get("id") or row.get("asset_id") or row.get("name") or row.get("hostname") or "unknown")
        parent = row.get("parent_id") or row.get("depends_on")
        parents = parent if isinstance(parent, list) else ([parent] if parent else [])
        for pid in parents:
            if str(pid) in node_ids and str(pid) != aid:
                edge = (str(pid), aid)
                if edge not in edge_seen:
                    edge_seen.add(edge)
                    edges.append({"source": str(pid), "target": aid, "relation": "owner_supplied_dependency"})
    return {"nodes": nodes, "edges": edges, "summary": {"nodes": len(nodes), "edges": len(edges)}, "limitations": ["Relationships are owner-supplied; no network discovery is performed.", "This graph is an inventory visualization, not a validated attack-path model."]}
