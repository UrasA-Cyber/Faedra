"""Evidence-backed attack-path prioritization from operator-supplied graph data.

This is a defensive graph-analysis engine. It does not discover identities,
probe targets, exploit vulnerabilities, or invent missing relationships.
"""
from __future__ import annotations
from collections import defaultdict, deque
from typing import Any, Iterable

NODE_TYPES = {"external_exposure", "asset", "identity", "privilege", "vulnerability", "crown_jewel"}
EDGE_TYPES = {"exposes", "can_access", "has_privilege", "affected_by", "trusts", "hosts"}


def analyze_attack_paths(nodes: Iterable[dict[str, Any]], edges: Iterable[dict[str, Any]], *, max_depth: int = 6,
                         max_paths: int = 250) -> dict[str, Any]:
    max_depth = min(max(int(max_depth), 1), 10)
    max_paths = min(max(int(max_paths), 1), 1000)
    node_map: dict[str, dict[str, Any]] = {}
    node_input_count = 0
    for node in nodes:
        node_input_count += 1
        if node_input_count > 5000:
            break
        if not isinstance(node, dict):
            continue
        node_id, kind = str(node.get("id", "")), str(node.get("type", ""))
        if not node_id or kind not in NODE_TYPES:
            continue
        node_map[node_id] = dict(node)
    graph: dict[str, list[tuple[str, str]]] = defaultdict(list)
    accepted_edges = 0
    rejected_edges = 0
    edge_input_count = 0
    for edge in edges:
        edge_input_count += 1
        if edge_input_count > 20000:
            rejected_edges += 1
            break
        if not isinstance(edge, dict):
            rejected_edges += 1
            continue
        source, target, relation = str(edge.get("source", "")), str(edge.get("target", "")), str(edge.get("relation", ""))
        if source not in node_map or target not in node_map or relation not in EDGE_TYPES:
            rejected_edges += 1
            continue
        graph[source].append((target, relation))
        accepted_edges += 1
    starts = sorted(key for key, value in node_map.items() if value["type"] == "external_exposure")
    goals = {key for key, value in node_map.items() if value["type"] == "crown_jewel"}
    paths = []
    for start in starts:
        queue = deque([(start, [start], [])])
        while queue and len(paths) < max_paths:
            current, path, relations = queue.popleft()
            if len(relations) >= max_depth:
                continue
            for nxt, relation in sorted(graph.get(current, [])):
                if nxt in path:
                    continue
                next_path, next_relations = path + [nxt], relations + [relation]
                if nxt in goals:
                    evidence_complete = all(bool(node_map[item].get("evidence_ref")) for item in next_path)
                    confidence_values = []
                    for item in next_path:
                        try:
                            confidence_values.append(float(node_map[item].get("confidence", 0.5)))
                        except (TypeError, ValueError):
                            confidence_values.append(0.5)
                    confidence = min(max(0.0, min(1.0, x)) for x in confidence_values)
                    paths.append({"node_ids": next_path, "relations": next_relations,
                                  "labels": [str(node_map[item].get("label", item)) for item in next_path],
                                  "path_length": len(next_relations), "confidence": round(confidence, 3),
                                  "evidence_complete": evidence_complete,
                                  "status": "evidence_backed" if evidence_complete else "requires_validation"})
                else:
                    queue.append((nxt, next_path, next_relations))
    paths.sort(key=lambda row: (not row["evidence_complete"], row["path_length"], -row["confidence"], row["node_ids"]))
    return {"engine": "Faedra Attack Path Analyzer", "status": "completed", "node_count": len(node_map),
            "input_limits": {"max_nodes": 5000, "max_edges": 20000, "max_depth": 10, "max_paths": 1000},
            "input_truncated": node_input_count > 5000 or edge_input_count > 20000,
            "accepted_edges": accepted_edges, "rejected_edges": rejected_edges, "path_count": len(paths),
            "paths": paths[:max_paths], "truncated": len(paths) >= max_paths,
            "critical_assets_without_path": sorted(goals - {p["node_ids"][-1] for p in paths}),
            "limitations": ["Only supplied graph relationships are analyzed.",
                            "A graph path is a prioritization hypothesis, not proof that the chain is exploitable.",
                            "Missing edges and evidence can hide or overstate paths."]}
