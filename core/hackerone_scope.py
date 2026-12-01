# Uras AKAS | urasakas.com
# core/hackerone_scope.py
import os, requests, fnmatch
from dataclasses import dataclass, field
from typing import List, Optional
from urllib.parse import urlparse


@dataclass
class ScopeAsset:
    identifier: str
    asset_type: str
    eligible_for_bounty: bool
    max_severity: Optional[str] = None


@dataclass
class HackerOneScope:
    handle: str
    name: str
    in_scope: List[ScopeAsset] = field(default_factory=list)
    out_of_scope: List[str] = field(default_factory=list)
    policy_url: str = ""

    def is_in_scope(self, target: str) -> bool:
        if target in self.out_of_scope:
            return False
        for asset in self.in_scope:
            if fnmatch.fnmatch(target, asset.identifier):
                return True
        return False


class HackerOneScopeFetcher:
    """HackerOne API'sinden structured_scopes çeker ve normalize eder."""

    BASE = "https://api.hackerone.com/v1"

    def __init__(self, username: str = None, token: str = None):
        self.auth = (username or os.getenv("HACKERONE_USERNAME"),
                     token    or os.getenv("HACKERONE_API_TOKEN"))
        if not all(self.auth):
            raise ValueError("HackerOne kimlik bilgileri eksik (.env)")

    def from_url(self, url: str) -> HackerOneScope:
        handle = self._extract_handle(url)
        return self._fetch(handle)

    def _extract_handle(self, url: str) -> str:
        path = urlparse(url).path.strip("/")
        parts = path.split("/")
        if not parts or not parts[0]:
            raise ValueError(f"Geçersiz HackerOne URL: {url}")

        # YENİ: /organizations/<handle>/... formatını yakala
        if parts[0] == "organizations" and len(parts) > 1:
            return parts[1]

        # Eski format: hackerone.com/<handle>
        return parts[0]

    def _fetch(self, handle: str) -> HackerOneScope:
        h = {"Accept": "application/json"}
        prog = requests.get(f"{self.BASE}/hackers/programs/{handle}",
                            auth=self.auth, headers=h, timeout=20)
        prog.raise_for_status()
        prog_json = prog.json()

        # 1) Response şeklini normalize et: sarmalı veya flat
        if isinstance(prog_json, dict) and "data" in prog_json and isinstance(prog_json["data"], dict):
            pdata = prog_json["data"]
        else:
            pdata = prog_json

        if not isinstance(pdata, dict) or "attributes" not in pdata:
            raise RuntimeError(
                f"HackerOne API '{handle}' beklenmeyen yanıt yapısı. "
                f"Üst anahtarlar: {list(prog_json.keys()) if isinstance(prog_json, dict) else type(prog_json).__name__}"
            )

        attrs = pdata.get("attributes", {})
        scope = HackerOneScope(
            handle=attrs.get("handle", handle),
            name=attrs.get("name", ""),
            # policy TEXT'tir (URL değil) — 2000 karakterde kes, dosya şişmesin
            policy_url=(attrs.get("policy") or "")[:2000],
        )

        # 2) Scope'lar zaten relationships içinde mi?
        raw_scopes = []
        rel = pdata.get("relationships") or {}
        embedded = (rel.get("structured_scopes") or {}).get("data") or []
        if embedded:
            raw_scopes = embedded
        else:
            # 3) Fallback: ayrı endpoint (embedded boşsa)
            scopes_resp = requests.get(
                f"{self.BASE}/hackers/programs/{handle}/structured_scopes",
                auth=self.auth, headers=h, timeout=20,
                params={"page[size]": 100},
            )
            scopes_resp.raise_for_status()
            sj = scopes_resp.json()
            raw_scopes = sj.get("data", []) if isinstance(sj, dict) else sj

        for s in raw_scopes:
            a = s.get("attributes", {})
            identifier = a.get("asset_identifier") or ""
            if not identifier:
                continue
            asset = ScopeAsset(
                identifier=identifier,
                asset_type=a.get("asset_type", ""),
                eligible_for_bounty=bool(a.get("eligible_for_bounty", False)),
                max_severity=a.get("max_severity"),
            )
            if (not a.get("eligible_for_submission", True)) or a.get("archived_at"):
                scope.out_of_scope.append(identifier)
            else:
                scope.in_scope.append(asset)

        if not scope.in_scope:
            raise RuntimeError(
                f"'{handle}' programı için in-scope varlık bulunamadı. "
                f"Toplam scope: {len(raw_scopes)}, out-of-scope: {len(scope.out_of_scope)}."
            )

        return scope