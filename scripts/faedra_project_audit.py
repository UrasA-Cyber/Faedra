"""Run Faedra's offline project audit against a local source directory."""
from __future__ import annotations
import argparse
import json
import sys
from pathlib import Path

# Allow direct execution as `python scripts/faedra_project_audit.py`.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from core.project_audit import audit_files, _TEXT_SUFFIXES

SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__", "dist", "build"}

def main() -> int:
    parser = argparse.ArgumentParser(description="Faedra 10.0 offline source/configuration audit")
    parser.add_argument("directory", type=Path, help="Project directory you own or are authorized to review")
    parser.add_argument("--output", type=Path, help="Optional JSON report path")
    args = parser.parse_args()
    root = args.directory.resolve(strict=True)
    if not root.is_dir():
        parser.error("directory must be a directory")
    files = []
    for path in root.rglob("*"):
        if any(part in SKIP_DIRS for part in path.relative_to(root).parts):
            continue
        if path.is_symlink() or not path.is_file() or (path.suffix.lower() not in _TEXT_SUFFIXES and path.name != ".env"):
            continue
        try:
            if path.stat().st_size > 512_000:
                continue
            content = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        files.append({"path": path.relative_to(root).as_posix(), "content": content})
        if len(files) >= 500:
            break
    report = audit_files(files)
    rendered = json.dumps(report, indent=2, ensure_ascii=False)
    if args.output:
        args.output.write_text(rendered, encoding="utf-8")
    print(rendered)
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
