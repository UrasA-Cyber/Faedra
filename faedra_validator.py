#!/usr/bin/env python3
"""Faedra Pro - Bug Bounty Evidence Validator.

Passive / low-impact HTTP metadata validation of a *single, explicitly chosen*
target. Nothing is hard-coded: you must name the target, it must be inside the
scope policy, and you must confirm that you are authorized to test it.

    python faedra_validator.py --target https://app.example.com --confirm-authorized
    python faedra_validator.py --target https://app.example.com \
        --scope-file config/scope.yaml --confirm-authorized

Sensitive paths are only checked with HEAD (metadata only, no body is read).
"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional
from urllib.parse import urljoin

import httpx

from core.config import load_config
from core.evidence import classify_http_observation
from core.scope import ScopeError, ScopePolicy
from utils.http import make_scoped_client

PUBLIC_PATHS = ["/robots.txt", "/.well-known/security.txt", "/favicon.ico"]
RESTRICTED_PATHS = ["/.env", "/backup"]


def build_url(target: str, path: str) -> str:
    base = target if "://" in target else f"https://{target}"
    return urljoin(base.rstrip("/") + "/", path.lstrip("/"))


async def check(client: httpx.AsyncClient, target: str, path: str, method: str) -> dict[str, Any]:
    url = build_url(target, path)
    record: dict[str, Any] = {
        "path": path,
        "method": method,
        "url": url,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }
    try:
        response = await client.request(method, url)
        decision = classify_http_observation(path, method, response.status_code)
        record.update({
            "status_code": response.status_code,
            "content_type": response.headers.get("content-type"),
            "content_length": response.headers.get("content-length"),
            "location": response.headers.get("location"),
            "server": response.headers.get("server"),
            "result": "RESPONSE_RECEIVED",
            "classification": decision["status"],
            "reportable": decision["reportable"],
            "reason": decision["reason"],
        })
    except httpx.HTTPError as error:
        record.update({"result": "REQUEST_ERROR", "error": str(error)[:300]})
    return record


async def validate(target: str, scope: ScopePolicy, config=None,
                   client: Optional[httpx.AsyncClient] = None) -> list[dict[str, Any]]:
    """Validate ``target`` and return one record per probed path."""
    scope.assert_target(target)
    config = config or load_config()
    owns_client = client is None
    if client is None:
        client = make_scoped_client(config, scope, timeout=10.0)
    results: list[dict[str, Any]] = []
    try:
        for path in PUBLIC_PATHS:
            results.append(await check(client, target, path, "GET"))
        for path in RESTRICTED_PATHS:
            results.append(await check(client, target, path, "HEAD"))
    finally:
        if owns_client:
            await client.aclose()
    return results


def save(results: list[dict[str, Any]], target: str, output_dir: str | Path = "data/reports") -> Path:
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    safe = "".join(c if c.isalnum() or c in "-_." else "_" for c in target)[:60]
    path = output_dir / f"faedra_validation_{safe}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
    path.write_text(json.dumps(results, indent=2, ensure_ascii=False), encoding="utf-8")
    return path


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Faedra evidence validator (metadata-only, scope-enforced)")
    parser.add_argument("--target", required=True, help="Single target host or URL you are authorized to test")
    parser.add_argument("--scope-file", help="YAML scope allowlist (default: exact target host only)")
    parser.add_argument("--confirm-authorized", action="store_true", help="Confirm you have explicit authorization")
    parser.add_argument("--output-dir", default="data/reports")
    args = parser.parse_args(argv)

    if not args.confirm_authorized:
        print("Refusing to run: pass --confirm-authorized to confirm written authorization.", file=sys.stderr)
        return 2
    try:
        scope = ScopePolicy.from_file(args.scope_file) if args.scope_file else ScopePolicy.for_target(args.target)
        scope.assert_target(args.target)
    except ScopeError as exc:
        print(f"Scope error: {exc}", file=sys.stderr)
        return 2

    import asyncio
    print("=" * 55)
    print("FAEDRA PRO - EVIDENCE VALIDATOR")
    print(f"Target: {args.target}   Scope: {scope.name}")
    print("=" * 55)
    results = asyncio.run(validate(args.target, scope))
    for r in results:
        print(f"[{r['result']}] {r['method']} {r['path']} -> {r.get('status_code', 'ERROR')}"
              + (f"  ({r['classification']})" if "classification" in r else ""))
    out = save(results, args.target, args.output_dir)
    print(f"\nValidation completed.\nResults saved: {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
