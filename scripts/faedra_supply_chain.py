"""Generate an offline dependency inventory, advisory match and SBOM."""
from __future__ import annotations
import argparse, json, sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from core.supply_chain import inventory_files, match_advisories, generate_sbom, SUPPORTED
SKIP={".git",".venv","venv","node_modules","__pycache__","dist","build"}

def main() -> int:
    p=argparse.ArgumentParser(description="Faedra 10.0 offline supply-chain inventory and SBOM")
    p.add_argument("directory",type=Path); p.add_argument("--format",choices=("cyclonedx","spdx"),default="cyclonedx")
    p.add_argument("--output",type=Path,required=True); p.add_argument("--advisories",type=Path)
    a=p.parse_args(); root=a.directory.resolve(strict=True)
    if not root.is_dir(): p.error("directory must be a directory")
    files=[]
    for path in root.rglob("*"):
        if any(part in SKIP for part in path.relative_to(root).parts) or path.is_symlink() or not path.is_file() or path.name not in SUPPORTED: continue
        try:
            if path.stat().st_size>512_000: continue
            files.append({"path":path.relative_to(root).as_posix(),"content":path.read_text(encoding="utf-8",errors="replace")})
        except OSError: continue
        if len(files)>=500: break
    inventory=inventory_files(files)
    result={"inventory":inventory,"sbom":generate_sbom(inventory,a.format)}
    if a.advisories:
        feed=json.loads(a.advisories.read_text(encoding="utf-8"))
        if not isinstance(feed,list): p.error("advisory feed must be a JSON array")
        result["advisory_analysis"]=match_advisories(inventory,feed)
    a.output.parent.mkdir(parents=True,exist_ok=True); a.output.write_text(json.dumps(result,indent=2,ensure_ascii=False),encoding="utf-8")
    print(json.dumps({"components":inventory["component_count"],"sbom_format":a.format,"output":str(a.output)},ensure_ascii=False))
    return 0
if __name__=="__main__": raise SystemExit(main())
