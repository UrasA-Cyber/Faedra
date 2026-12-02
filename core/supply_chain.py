"""Offline dependency inventory, SBOM generation and supplied-advisory matching.

No network access, package installation, or project-code execution occurs here.
"""
from __future__ import annotations
import hashlib, json, re, tomllib
from urllib.parse import quote
from datetime import datetime, timezone
from pathlib import PurePosixPath
from typing import Any, Iterable
try:
    from packaging.specifiers import SpecifierSet
    from packaging.version import Version
except ImportError:  # conservative fallback: exact versions only
    SpecifierSet = Version = None

MAX_FILES, MAX_FILE_BYTES, MAX_TOTAL_BYTES = 500, 512_000, 8_000_000
SUPPORTED = {"requirements.txt", "requirements-dev.txt", "Pipfile.lock", "package.json", "package-lock.json", "npm-shrinkwrap.json", "poetry.lock", "uv.lock", "Cargo.lock", "go.sum", "go.mod"}

def _norm(value: str) -> str:
    return re.sub(r"[-_.]+", "-", value).lower().strip()

def _purl(name: str, version: str | None, ecosystem: str) -> str | None:
    kind = {"pypi":"pypi", "npm":"npm", "cargo":"cargo", "golang":"golang"}.get(ecosystem)
    if not kind: return None
    raw_name = str(name).strip()
    if kind == "npm" and raw_name.startswith("@") and "/" in raw_name:
        namespace, package = raw_name[1:].split("/", 1)
        path = f"{quote(chr(64) + namespace, safe='')}/{quote(package, safe='')}"
    elif kind == "golang":
        path = "/".join(quote(part, safe='') for part in raw_name.split("/") if part)
    else:
        path = quote(raw_name, safe="")
    value = f"pkg:{kind}/{path}"
    return value + (f"@{quote(str(version), safe='.+-_')}" if version else "")

def _item(name: str, version: str | None, ecosystem: str, source: str, **extra: Any) -> dict[str, Any]:
    return {"name":name, "version":version, "ecosystem":ecosystem, "source_file":source,
            "purl":_purl(name, version, ecosystem), "version_status":"pinned" if version else "unresolved", **extra}

def _requirements(text: str, source: str) -> list[dict[str, Any]]:
    out=[]
    for raw in text.splitlines():
        line=raw.strip()
        if not line or line.startswith("#"): continue
        if line.startswith(("-e ", "--editable ")):
            line = line.split(None, 1)[1] if " " in line else line
        if line.startswith("git+"):
            from urllib.parse import urlsplit, parse_qs
            safe_url = line.split("#", 1)[0]
            parsed = urlsplit(safe_url[4:])
            repo = parsed.path.rstrip("/").rsplit("/", 1)[-1].removesuffix(".git")
            egg = parse_qs(urlsplit(line).fragment).get("egg", [None])[0]
            name = egg or repo
            if name:
                revision = parsed.path.rsplit("@", 1)[1] if "@" in parsed.path else None
                if revision and not re.fullmatch(r"[0-9a-fA-F]{7,40}", revision): revision = None
                out.append(_item(name, None, "pypi", source, purl=None, source_type="git", revision=revision,
                                 declared_constraint="git dependency; revision may be unresolved"))
            continue
        if line.startswith(("-", "http:", "https:")): continue
        line=line.split(" #",1)[0].strip()
        m=re.match(r"^([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*(===|==|~=|!=|<=|>=|<|>)?\s*([A-Za-z0-9_.!+*-]+)?",line)
        if m:
            name,op,version=m.groups(); pinned=version if op in ("==","===") else None
            out.append(_item(name,pinned,"pypi",source,declared_constraint=(op or "")+(version or "")))
    return out

def inventory_files(files: Iterable[dict[str, Any]]) -> dict[str, Any]:
    records=list(files)
    if len(records)>MAX_FILES: raise ValueError(f"At most {MAX_FILES} files can be processed")
    total=0; components=[]; skipped=[]; seen=set(); processed=0
    for record in records:
        path=str(record.get("path","unnamed")).replace("\\","/")
        if ".." in PurePosixPath(path).parts: skipped.append({"path":path,"reason":"unsafe path label"}); continue
        base=PurePosixPath(path).name
        if base not in SUPPORTED: continue
        content=record.get("content")
        if not isinstance(content,str): skipped.append({"path":path,"reason":"content must be text"}); continue
        size=len(content.encode("utf-8",errors="replace"))
        if size>MAX_FILE_BYTES: skipped.append({"path":path,"reason":"file exceeds size limit"}); continue
        total+=size
        if total>MAX_TOTAL_BYTES: raise ValueError("Total input exceeds 8 MB limit")
        try:
            parsed=[]
            if base.startswith("requirements"):
                parsed=_requirements(content,path)
            elif base == "Pipfile.lock":
                data=json.loads(content)
                for section in ("default", "develop"):
                    for name, spec in (data.get(section, {}) or {}).items():
                        if not isinstance(spec, dict): continue
                        version = spec.get("version")
                        pinned = str(version).lstrip("=") if version and str(version).startswith("==") else None
                        if spec.get("git"):
                            parsed.append(_item(name, None, "pypi", path, purl=None, source_type="git",
                                                revision=str(spec.get("ref") or "") or None, dependency_type=section))
                        else:
                            parsed.append(_item(name, pinned, "pypi", path, declared_constraint=str(version or ""), dependency_type=section))
            elif base=="package.json":
                data=json.loads(content)
                for section in ("dependencies","devDependencies","optionalDependencies","peerDependencies"):
                    for name,constraint in (data.get(section,{}) or {}).items():
                        constraint=str(constraint); pinned=constraint.lstrip("=v") if re.fullmatch(r"[=v]?\d+\.\d+\.\d+(?:[-+][\w.-]+)?",constraint) else None
                        if constraint.startswith(("git+", "github:", "gitlab:", "bitbucket:")):
                            parsed.append(_item(name, None, "npm", path, purl=None, source_type="git", declared_constraint="git source", dependency_type=section))
                        else:
                            parsed.append(_item(name,pinned,"npm",path,declared_constraint=constraint,dependency_type=section))
            elif base in ("package-lock.json","npm-shrinkwrap.json"):
                data=json.loads(content)
                def walk(deps):
                    for name,obj in (deps or {}).items():
                        if not isinstance(obj,dict): continue
                        resolved = str(obj.get("resolved", ""))
                        if resolved.startswith(("git+", "git://", "github:")):
                            parsed.append(_item(name, None, "npm", path, purl=None, source_type="git"))
                        else:
                            parsed.append(_item(name,obj.get("version"),"npm",path))
                        walk(obj.get("dependencies",{}))
                walk(data.get("dependencies",{}))
                for loc,obj in (data.get("packages",{}) or {}).items():
                    if not loc or not isinstance(obj,dict): continue
                    name=loc.rsplit("node_modules/",1)[-1]
                    resolved = str(obj.get("resolved", ""))
                    if resolved.startswith(("git+", "git://", "github:")):
                        parsed.append(_item(name, None, "npm", path, purl=None, source_type="git"))
                    elif obj.get("version"):
                        parsed.append(_item(name,obj["version"],"npm",path))
            elif base in ("poetry.lock","uv.lock","Cargo.lock"):
                data=tomllib.loads(content)
                ecosystem="cargo" if base=="Cargo.lock" else "pypi"
                for pkg in data.get("package",[]):
                    if not pkg.get("name"):
                        continue
                    source = pkg.get("source") or {}
                    git_source = (isinstance(source, dict) and source.get("type") == "git") or str(source).startswith("git+")
                    if git_source:
                        revision = source.get("resolved_reference") if isinstance(source, dict) else None
                        parsed.append(_item(pkg["name"], None, ecosystem, path, purl=None, source_type="git", revision=revision))
                    else:
                        parsed.append(_item(pkg["name"],pkg.get("version"),ecosystem,path))
            elif base=="go.sum":
                for line in content.splitlines():
                    parts=line.split()
                    if len(parts)>=2:
                        name,version=parts[:2]; version=version.removesuffix("/go.mod").lstrip("v")
                        parsed.append(_item(name,version,"golang",path))
            elif base=="go.mod":
                in_block=False
                for raw in content.splitlines():
                    line=raw.strip()
                    if not line or line.startswith("//"): continue
                    if line.startswith("require ("): in_block=True; continue
                    if in_block and line == ")": in_block=False; continue
                    if line.startswith("require "): line=line[len("require "):]
                    if in_block or not line.startswith(("module ", "go ", "toolchain ", "replace ", "exclude ", "retract ")):
                        parts=line.split()
                        if len(parts)>=2 and not parts[0].startswith("//"):
                            parsed.append(_item(parts[0],parts[1].lstrip("v"),"golang",path))
            for component in parsed:
                key=(_norm(component["name"]),component.get("version"),component["ecosystem"])
                if key not in seen: seen.add(key); components.append(component)
            processed+=1
        except (ValueError,TypeError,KeyError,tomllib.TOMLDecodeError,json.JSONDecodeError) as exc:
            skipped.append({"path":path,"reason":f"parse error: {type(exc).__name__}"})
    components.sort(key=lambda x:(x["ecosystem"],_norm(x["name"]),x.get("version") or ""))
    return {"engine":"Faedra Supply Chain Inventory","mode":"offline","manifest_files_processed":processed,
            "component_count":len(components),"components":components,"skipped":skipped,
            "limitations":["Unpinned declarations cannot be resolved to installed versions.","No network requests, package installation, or package-manager execution occurs.","An inventory is not proof that a component is present in a deployed artifact."]}

def match_advisories(inventory: dict[str,Any], advisories: Iterable[dict[str,Any]]) -> dict[str,Any]:
    records=list(advisories); matches=[]; unresolved=[]; invalid=[]
    for index, adv in enumerate(records):
        if (not isinstance(adv, dict) or not isinstance(adv.get("package"), str) or not adv.get("package")
                or not (adv.get("id") or adv.get("exact_versions") or adv.get("affected_versions"))
                or not isinstance(adv.get("exact_versions", []), list)
                or not isinstance(adv.get("affected_versions", []), list)
                or not isinstance(adv.get("references", []), list)):
            invalid.append({"index": index, "reason": "invalid advisory schema; package, identifier/range and array fields are required"})
    records = [adv for adv in records if isinstance(adv, dict) and isinstance(adv.get("package"), str)
               and isinstance(adv.get("exact_versions", []), list) and isinstance(adv.get("affected_versions", []), list)
               and isinstance(adv.get("references", []), list)]
    for component in inventory.get("components",[]):
        version=component.get("version"); hits=[]
        for adv in records:
            if _norm(str(adv.get("package","")))!=_norm(component["name"]): continue
            if adv.get("ecosystem") and adv["ecosystem"]!=component["ecosystem"]: continue
            affected=version in adv.get("exact_versions",[]) if version else False
            specs=adv.get("affected_versions",[])
            if version and specs and SpecifierSet and Version:
                try: affected=any(Version(version) in SpecifierSet(spec) for spec in specs)
                except Exception: pass
            if affected:
                hits.append({"advisory_id":str(adv.get("id","UNSPECIFIED")),"severity":str(adv.get("severity","unknown")).lower(),
                             "summary":str(adv.get("summary","No summary supplied")),"references":list(adv.get("references",[])),
                             "source":str(adv.get("source","operator-supplied-feed"))})
        if hits: matches.append({"component":component,"advisories":hits})
        elif not version: unresolved.append({"component":component,"reason":"version unresolved"})
    return {"engine":"Faedra Offline Advisory Matcher","feed_records":len(records),"matched_components":len(matches),
            "matches":matches,"unresolved_components":unresolved,"invalid_advisories":invalid,
            "limitations":["Only operator-supplied advisory records are checked; there is no live CVE/OSV/NVD lookup.",
                           "Unsupported or invalid version constraints are not treated as a match.","A non-match does not establish that a component is vulnerability-free."]}

def generate_sbom(inventory: dict[str,Any], fmt: str="cyclonedx") -> dict[str,Any]:
    components=inventory.get("components",[])
    namespace="urn:uuid:"+hashlib.sha256(json.dumps(components,sort_keys=True).encode()).hexdigest()[:32]
    if fmt.lower()=="cyclonedx":
        entries=[]
        for i,c in enumerate(components,1):
            item={"type":"library","bom-ref":c["purl"] or f"urn:faedra:component:{i}","name":c["name"],
                  "properties":[{"name":"faedra:ecosystem","value":c["ecosystem"]},{"name":"faedra:source-file","value":c["source_file"]}]}
            if c.get("version"): item["version"]=c["version"]
            if c.get("purl"): item["purl"]=c["purl"]
            entries.append(item)
        return {"bomFormat":"CycloneDX","specVersion":"1.5","serialNumber":namespace,"version":1,
                "metadata":{"timestamp":datetime.now(timezone.utc).isoformat(),"tools":[{"vendor":"Faedra","name":"Supply Chain Inventory","version":"10.0.0"}]},"components":entries}
    if fmt.lower()=="spdx":
        packages=[]
        for i,c in enumerate(components,1):
            p={"name":c["name"],"SPDXID":f"SPDXRef-Package-{i}","downloadLocation":"NOASSERTION","filesAnalyzed":False,
               "licenseConcluded":"NOASSERTION","licenseDeclared":"NOASSERTION","copyrightText":"NOASSERTION"}
            if c.get("version"): p["versionInfo"]=c["version"]
            if c.get("purl"): p["externalRefs"]=[{"referenceCategory":"PACKAGE-MANAGER","referenceType":"purl","referenceLocator":c["purl"]}]
            packages.append(p)
        return {"spdxVersion":"SPDX-2.3","dataLicense":"CC0-1.0","SPDXID":"SPDXRef-DOCUMENT","name":"Faedra generated SBOM",
                "documentNamespace":namespace,"creationInfo":{"creators":["Tool: Faedra-10.0.0"],"created":datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")},"packages":packages,"relationships":[]}
    raise ValueError("format must be 'cyclonedx' or 'spdx'")
