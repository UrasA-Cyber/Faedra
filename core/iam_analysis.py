"""Offline least-privilege checks for supplied AWS/Azure/GCP IAM documents.

No cloud APIs are called and no policy is changed. Findings are review
candidates; effective permissions require provider-specific evaluation.
"""
from __future__ import annotations
import json
from pathlib import Path
from typing import Any


def _load(value: str | Path | dict[str, Any] | list[Any]) -> Any:
    if isinstance(value, (dict, list)):
        return value
    path = Path(value)
    return json.loads(path.read_text(encoding="utf-8"))


def analyze_iam_documents(*, aws: Any = None, azure: Any = None, gcp: Any = None) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    sources = []
    if aws is not None:
        document = _load(aws)
        policies = document if isinstance(document, list) else [document]
        for index, policy in enumerate(policies):
            statements = policy.get("Statement", []) if isinstance(policy, dict) else []
            if isinstance(statements, dict): statements = [statements]
            for statement in statements if isinstance(statements, list) else []:
                if not isinstance(statement, dict) or str(statement.get("Effect", "")).lower() != "allow": continue
                actions = statement.get("Action", [])
                resources = statement.get("Resource", [])
                actions = actions if isinstance(actions, list) else [actions]
                resources = resources if isinstance(resources, list) else [resources]
                if "*" in actions or "*" in resources:
                    findings.append({"provider": "aws", "rule_id": "AWS-IAM-001", "severity": "high",
                                     "title": "Broad IAM allow statement", "statement_index": index,
                                     "reason": "Allow statement contains wildcard action or resource", "status": "review_required"})
                if any(str(action).lower() == "iam:passrole" for action in actions):
                    findings.append({"provider": "aws", "rule_id": "AWS-IAM-002", "severity": "medium",
                                     "title": "iam:PassRole permission present", "statement_index": index,
                                     "reason": "Review target roles and associated service permissions", "status": "review_required"})
                principal = statement.get("Principal")
                if principal == "*" or (isinstance(principal, dict) and any(v == "*" or (isinstance(v, list) and "*" in v) for v in principal.values())):
                    findings.append({"provider": "aws", "rule_id": "AWS-IAM-003", "severity": "critical",
                                     "title": "Wildcard trust principal", "statement_index": index,
                                     "reason": "Trust policy may allow broad external assumption", "status": "review_required"})
        sources.append("aws")
    if azure is not None:
        document = _load(azure)
        rows = document if isinstance(document, list) else document.get("value", document.get("assignments", [])) if isinstance(document, dict) else []
        for row in rows if isinstance(rows, list) else []:
            if not isinstance(row, dict): continue
            role = str(row.get("roleDefinitionName") or row.get("role") or "").casefold()
            if role in {"owner", "user access administrator"}:
                findings.append({"provider": "azure", "rule_id": "AZURE-IAM-001", "severity": "high",
                                 "title": f"Privileged Azure role assignment: {role}",
                                 "principal": row.get("principalId") or row.get("principal"), "status": "review_required"})
        sources.append("azure")
    if gcp is not None:
        document = _load(gcp)
        bindings = document.get("bindings", []) if isinstance(document, dict) else []
        for binding in bindings if isinstance(bindings, list) else []:
            if not isinstance(binding, dict): continue
            role = str(binding.get("role", ""))
            members = binding.get("members", [])
            if role in {"roles/owner", "roles/editor"}:
                findings.append({"provider": "gcp", "rule_id": "GCP-IAM-001", "severity": "high",
                                 "title": f"Broad GCP role binding: {role}", "members": members, "status": "review_required"})
            if any(member in {"allUsers", "allAuthenticatedUsers"} for member in members if isinstance(member, str)):
                findings.append({"provider": "gcp", "rule_id": "GCP-IAM-002", "severity": "critical",
                                 "title": "Public GCP IAM principal", "role": role, "status": "review_required"})
        sources.append("gcp")
    return {"engine": "Faedra Offline IAM Analyzer", "status": "completed", "providers_analyzed": sources,
            "finding_count": len(findings), "findings": findings,
            "limitations": ["Only supplied policy and assignment documents are analyzed.",
                            "Effective permissions, inheritance, conditions and organization policy are not fully evaluated.",
                            "No cloud control-plane APIs are called and no policy is changed."]}
