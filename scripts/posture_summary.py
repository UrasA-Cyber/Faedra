#!/usr/bin/env python3
"""Create offline Faedra posture summaries from a JSON findings file."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.posture_analytics import compare_posture_snapshots, summarize_posture


def _load(path: Path) -> list[dict]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(data, dict):
        data = data.get("findings", data.get("items", []))
    if not isinstance(data, list):
        raise ValueError("Input JSON must be a list or an object containing 'findings' or 'items' list")
    return data


def main() -> int:
    parser = argparse.ArgumentParser(description="Offline, read-only summary of locally exported findings.")
    parser.add_argument("input", type=Path, help="Local JSON file containing finding records")
    parser.add_argument("--compare", type=Path, help="Optional second snapshot JSON for delta comparison")
    parser.add_argument("--output", type=Path, help="Optional output path for the generated JSON report")
    args = parser.parse_args()
    current = _load(args.input)
    report = {"posture": summarize_posture(current)}
    if args.compare:
        report["snapshot_comparison"] = compare_posture_snapshots(_load(args.compare), current)
    rendered = json.dumps(report, indent=2, ensure_ascii=False)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered + "\n", encoding="utf-8")
    else:
        print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
