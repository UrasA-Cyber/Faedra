"""Offline, defensive relationship graph for assets, findings, evidence and cases.

This module consumes supplied records only; it performs no network discovery.
"""
from __future__ import annotations
from collections import defaultdict, deque
from typing import Any, Iterable

_ALLOWED_TYPES = {"asset", "finding", "evidence", "assessment", "case", "team", "control", "remediation"}
_ALLOWED_RELATIONS = {"has_finding", "supported_by", "belongs_to", "included_in", "assigned_to", "covers", "remediates", "related_to"}


class KnowledgeGraph:
    def __init__(self):
        self.nodes: dict[str, dict[str, Any]] = {}
        self.edges: set[tuple[str, str, str]] = set()

    def add_node(self, node_id: str, node_type: str, **attributes: Any) -> None:
        if not node_id or node_type not in _ALLOWED_TYPES:
            raise ValueError("Node ID is required and node_type must be an allowed type")
        self.nodes[node_id] = {"id": node_id, "type": node_type, **attributes}

    def add_edge(self, source: str, relation: str, target: str) -> None:
        if source not in self.nodes or target not in self.nodes:
            raise KeyError("Both edge endpoints must exist")
        if relation not in _ALLOWED_RELATIONS:
            raise ValueError("Unsupported relation type")
        self.edges.add((source, relation, target))

    def build_from_records(self, *, assets: Iterable[dict] = (), findings: Iterable[dict] = (),
                        evidence: Iterable[dict] = (), cases: Iterable[dict] = ()) -> "KnowledgeGraph":
        asset_aliases: dict[str, str] = {}
        for asset in assets:
            aid = str(asset.get("id") or asset.get("value") or "")
            if not aid:
                continue
            self.add_node(aid, "asset", label=str(asset.get("value", aid)), **{k: v for k, v in asset.items() if k not in {"id", "value"}})
            asset_aliases[aid] = aid
            if asset.get("value"):
                asset_aliases[str(asset["value"])] = aid
        for finding in findings:
            fid = str(finding.get("id") or "")
            aid = asset_aliases.get(str(finding.get("asset_id") or finding.get("asset") or ""), "")
            if fid:
                self.add_node(fid, "finding", label=str(finding.get("title", fid)), severity=str(finding.get("severity", "unknown")))
                if aid in self.nodes and self.nodes[aid]["type"] == "asset":
                    self.add_edge(aid, "has_finding", fid)
        for item in evidence:
            eid = str(item.get("id") or "")
            fid = str(item.get("finding_id") or "")
            if eid:
                self.add_node(eid, "evidence", label=str(item.get("label", eid)))
                if fid in self.nodes and self.nodes[fid]["type"] == "finding":
                    self.add_edge(fid, "supported_by", eid)
        for case in cases:
            cid = str(case.get("id") or "")
            if cid:
                self.add_node(cid, "case", label=str(case.get("title", cid)))
                for fid in case.get("finding_ids", []):
                    if str(fid) in self.nodes and self.nodes[str(fid)]["type"] == "finding":
                        self.add_edge(cid, "related_to", str(fid))
        return self


    def neighbors(self, node_id: str, *, max_depth: int = 1) -> list[dict[str, Any]]:
        if max_depth < 0 or max_depth > 5:
            raise ValueError("max_depth must be between 0 and 5")
        seen = {node_id}; queue = deque([(node_id, 0)]); results = []
        while queue:
            current, depth = queue.popleft()
            if depth >= max_depth: continue
            for src, rel, dst in sorted(self.edges):
                nxt = dst if src == current else src if dst == current else None
                if nxt is not None and nxt not in seen:
                    seen.add(nxt); queue.append((nxt, depth + 1))
                    results.append({"node": self.nodes[nxt], "relation": rel, "depth": depth + 1})
        return results

    def export(self) -> dict[str, Any]:
        return {"nodes": list(self.nodes.values()), "edges": [{"source": s, "relation": r, "target": t} for s, r, t in sorted(self.edges)]}
