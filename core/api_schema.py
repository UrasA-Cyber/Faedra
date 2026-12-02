"""OpenAPI-vs-observed API surface comparison (offline, read-only)."""
from __future__ import annotations
import json
import re
from pathlib import Path
from typing import Any, Iterable

HTTP_METHODS = {"get", "post", "put", "patch", "delete", "options", "head", "trace"}


def _load_schema(source: str | Path | dict[str, Any]) -> dict[str, Any]:
    if isinstance(source, dict):
        return source
    path = Path(source)
    text = path.read_text(encoding="utf-8")
    if path.suffix.lower() == ".json":
        data = json.loads(text)
    else:
        import yaml
        data = yaml.safe_load(text)
    if not isinstance(data, dict) or not isinstance(data.get("paths"), dict):
        raise ValueError("OpenAPI document must contain a paths mapping")
    return data


def _template(path: str) -> str:
    path = re.sub(r"\{[^}/]+\}", "{}", path)
    return re.sub(r"//+", "/", path).rstrip("/") or "/"


def compare_api_surface(schema: str | Path | dict[str, Any], observed: Iterable[dict[str, Any]]) -> dict[str, Any]:
    document = _load_schema(schema)
    declared = set()
    for path, item in document.get("paths", {}).items():
        if not isinstance(item, dict):
            continue
        for method in item:
            if str(method).lower() in HTTP_METHODS:
                declared.add((str(method).upper(), _template(str(path))))
    seen = set()
    invalid = 0
    for item in observed:
        if not isinstance(item, dict) or not item.get("method") or not item.get("path"):
            invalid += 1
            continue
        method = str(item["method"]).upper()
        path = str(item["path"]).split("?", 1)[0]
        if method not in {m.upper() for m in HTTP_METHODS} or not path.startswith("/"):
            invalid += 1
            continue
        seen.add((method, _template(path)))
    def matches_template(observed_path: str, template: str) -> bool:
        expression = "^" + re.escape(template).replace(r"\{\}", r"[^/]+") + "$"
        return bool(re.fullmatch(expression, observed_path))
    undeclared = []
    covered_declared = set()
    for method, path in sorted(seen):
        matches = [entry for entry in declared if entry[0] == method and matches_template(path, entry[1])]
        if matches:
            covered_declared.update(matches)
        else:
            undeclared.append((method, path))
    unobserved = sorted(declared - covered_declared)
    return {"engine": "Faedra API Schema Intelligence", "status": "completed",
            "declared_operation_count": len(declared), "observed_operation_count": len(seen),
            "observed_undeclared": [{"method": m, "path": p, "classification": "unmodeled_observation"} for m, p in undeclared],
            "declared_not_observed": [{"method": m, "path": p, "classification": "not_seen_in_supplied_observations"} for m, p in unobserved],
            "invalid_observations": invalid,
            "limitations": ["Observed endpoints are only as complete as the supplied capture or crawl.",
                            "A missing observation does not prove an endpoint is unreachable.",
                            "Undeclared endpoints are not automatically vulnerabilities."]}
