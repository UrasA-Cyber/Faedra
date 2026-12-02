# Uras AKAS | urasakas.com
"""OAST correlation primitives and event ingestion; no unsolicited payload injection."""
from __future__ import annotations
import hashlib, json, secrets
from pathlib import Path
from typing import Optional
from datetime import datetime, timezone
from core.plugin_base import BaseModule

class OASTRegistry:
    def __init__(self,path:str|Path):
        self.path=Path(path); self.path.parent.mkdir(parents=True,exist_ok=True)
    def create_token(self,scan_id:str,finding_id:str)->str:
        nonce=secrets.token_urlsafe(12); token=hashlib.sha256(f"{scan_id}:{finding_id}:{nonce}".encode()).hexdigest()[:24]
        with self.path.open("a",encoding="utf-8") as f: f.write(json.dumps({"token":token,"scan_id":scan_id,"finding_id":finding_id,"created_at":datetime.now(timezone.utc).isoformat()})+"\n")
        return token
    def ingest(self,event:dict)->dict|None:
        token=str(event.get("token", ""))
        if not token:return None
        try: records=[json.loads(line) for line in self.path.read_text(encoding="utf-8").splitlines() if line.strip()]
        except FileNotFoundError:return None
        match=next((r for r in records if r.get("token") and secrets.compare_digest(r["token"],token)),None)
        if not match:return None
        safe={"token":token,"scan_id":match["scan_id"],"finding_id":match["finding_id"],"protocol":str(event.get("protocol","unknown"))[:16],"source":str(event.get("source",""))[:255],"observed_at":datetime.now(timezone.utc).isoformat(),"interaction_confirmed":True}
        with self.path.open("a",encoding="utf-8") as f:f.write(json.dumps({"event":safe})+"\n")
        return safe

class OASTListenerModule(BaseModule):
    name="oast_listener"; description="Out-of-band interaction correlation registry"; version="1.0.0"
    categories=["verification","oast"]; is_active=False
    def self_test(self) -> dict:
        import tempfile
        try:
            with tempfile.TemporaryDirectory(prefix="faedra-oast-test-") as directory:
                registry = OASTRegistry(Path(directory) / "test.jsonl")
                token = registry.create_token("self-test", "finding-test")
                assert registry.ingest({"token": "invalid-token"}) is None
                event = registry.ingest({
                    "token": token, "protocol": "dns", "source": "self-test"
                })
                assert event is not None
                assert event["finding_id"] == "finding-test"
                assert event["interaction_confirmed"] is True
            return {"status": "pass", "reason": "OAST token creation and correlation checks passed"}
        except Exception as exc:
            return {"status": "fail", "reason": f"{type(exc).__name__}: {exc}"}

    async def run(self,target:str,context:Optional[dict]=None):
        result=self.create_result(target); context=context or {}; registry=OASTRegistry(Path(self.config.paths.data_dir)/"oast"/"registry.jsonl")
        findings=context.get("oast_findings")
        if findings is None:
            findings=[f.id for f in context.get("findings",[]) if any(tag in {"oast", "blind", "ssrf", "blind-xss", "blind-ssrf"} for tag in (f.tags or []))]
        tokens=[]
        for finding_id in findings[:100]:tokens.append({"finding_id":str(finding_id),"token":registry.create_token(str(context.get("scan_id",context.get("job_id","adhoc"))),str(finding_id))})
        result.raw["oast"]={"provider":"local-correlation-registry","tokens":tokens,"external_listener_configured":False,"note":"Tokens are correlation identifiers only. Configure an authorized Interactsh-compatible event collector to deliver events; an interaction alone does not prove impact."}
        result.stats={"tokens_created":len(tokens),"events_ingested":0}
        return result
