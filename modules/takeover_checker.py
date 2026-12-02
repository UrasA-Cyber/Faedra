# Uras AKAS | urasakas.com
"""Conservative DNS dangling-CNAME and provider fingerprint review."""
from __future__ import annotations
from typing import Optional
from core.plugin_base import BaseModule
from core.models import Finding, Severity

PROVIDERS={"github.io":"GitHub Pages", "herokuapp.com":"Heroku", "amazonaws.com":"AWS", "cloudfront.net":"CloudFront", "azurewebsites.net":"Azure App Service", "myshopify.com":"Shopify"}

def classify_cname(cname: str) -> list[str]:
    value=(cname or "").rstrip(".").casefold()
    return [name for suffix,name in PROVIDERS.items() if value==suffix or value.endswith("."+suffix)]

class TakeoverCheckerModule(BaseModule):
    name="takeover_checker"; description="Passive dangling CNAME and service fingerprint review"; version="1.0.0"
    categories=["dns", "recon", "passive"]; is_active=False
    def self_test(self) -> dict:
        try:
            assert classify_cname("tenant.github.io.") == ["GitHub Pages"]
            assert classify_cname("app.herokuapp.com") == ["Heroku"]
            assert classify_cname("unrelated.example.invalid") == []
            return {"status": "pass", "reason": "Known and unknown CNAME classification passed"}
        except Exception as exc:
            return {"status": "fail", "reason": f"{type(exc).__name__}: {exc}"}

    async def run(self,target:str,context:Optional[dict]=None):
        result=self.create_result(target); context=context or {}; hosts=set(context.get("hosts",[]))|{target}
        try: import dns.resolver
        except ImportError:
            result.success=False; result.errors.append("Optional dependency missing: dnspython"); return result
        for host in sorted(h for h in hosts if self.is_in_scope(h))[:100]:
            try:
                answers=dns.resolver.resolve(host,"CNAME",lifetime=3)
                for answer in answers:
                    cname=str(answer.target).rstrip("."); providers=classify_cname(cname)
                    if providers:
                        result.findings.append(Finding(title="Third-party CNAME requires ownership review",description=f"{host} points to {cname} ({', '.join(providers)}). A provider match is not proof of takeover; confirm provider-side unclaimed-resource evidence manually.",severity=Severity.INFO,confidence=.45,module=self.name,asset=host,tags=["dns","takeover-review","unverified"],raw={"cname":cname,"providers":providers,"verified":False}))
            except Exception: continue
        result.stats={"hosts_checked":min(len(hosts),100),"review_candidates":len(result.findings)}
        return result
