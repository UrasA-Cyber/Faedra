# Uras AKAS | urasakas.com
"""Faedra Pro - Out-of-Band Application Security Testing (OAST).
Interactsh integration with local fallback for blind SQLi, XXE, blind XSS.
Author: Uras AKAS | urasakas.com
"""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional

from utils.tools import is_available


@dataclass
class OASTInteraction:
    protocol: str  # "dns" | "http" | "smtp"
    unique_id: str
    remote_address: str
    timestamp: str
    full_id: str
    raw_request: str = ""
    raw_response: str = ""


@dataclass
class OASTSession:
    correlation_id: str
    domain: str
    interactions: List[OASTInteraction] = field(default_factory=list)
    provider: str = "interactsh"


class InteractshClient:
    """Wraps the interactsh-client binary for callback capture."""

    def __init__(self, token: str = "", server: str = ""):
        if not is_available("interactsh-client"):
            raise RuntimeError("interactsh-client binary not found in PATH")
        self.token = token or os.getenv("INTERACTSH_TOKEN", "")
        self.server = server or os.getenv("INTERACTSH_SERVER", "oast.pro")
        self._sessions: dict[str, OASTSession] = {}

    def generate_url(self, tag: str = "") -> OASTSession:
        """Spawn one interactsh session, return domain to embed in payloads."""
        corr_id = f"{uuid.uuid4().hex[:12]}{tag}"
        domain = f"{corr_id}.{self.server}"
        session = OASTSession(correlation_id=corr_id, domain=domain)
        self._sessions[corr_id] = session
        return session

    def poll(self, timeout: int = 30) -> List[OASTInteraction]:
        """Run interactsh-client -json for `timeout` seconds, parse hits."""
        all_hits = []
        for corr_id, session in self._sessions.items():
            cmd = [
                "interactsh-client",
                "-json",
                "-server", self.server,
                "-correlation-id", corr_id,
                "-timeout", str(max(5, timeout // max(1, len(self._sessions)))),
            ]
            if self.token:
                cmd.extend(["-token", self.token])
            try:
                proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout + 10)
                for line in proc.stdout.splitlines():
                    try:
                        hit = json.loads(line)
                        interaction = OASTInteraction(
                            protocol=hit.get("protocol", "http"),
                            unique_id=hit.get("unique-id", corr_id),
                            remote_address=hit.get("remote-address", "unknown"),
                            timestamp=hit.get("timestamp", ""),
                            full_id=hit.get("full-id", ""),
                            raw_request=hit.get("raw-request", "")[:2000],
                            raw_response=hit.get("raw-response", "")[:2000],
                        )
                        session.interactions.append(interaction)
                        all_hits.append(interaction)
                    except json.JSONDecodeError:
                        continue
            except (subprocess.TimeoutExpired, Exception):
                continue
        return all_hits

    def close(self):
        self._sessions.clear()


class LocalOASTFallback:
    """When interactsh not available: log to local registry, no remote callbacks."""

    def __init__(self):
        self.registry_path = Path("data/oast/local_registry.jsonl")
        self.registry_path.parent.mkdir(parents=True, exist_ok=True)

    def generate_url(self, tag: str = "") -> OASTSession:
        corr_id = f"local-{uuid.uuid4().hex[:12]}"
        session = OASTSession(
            correlation_id=corr_id,
            domain=f"{corr_id}.faedra.local",
            provider="local",
        )
        return session

    def poll(self, timeout: int = 5) -> List[OASTInteraction]:
        return []  # No remote callbacks without interactsh

    def close(self):
        pass


def create_client():
    """Factory: Interactsh if binary present, else local fallback."""
    if is_available("interactsh-client"):
        try:
            return InteractshClient()
        except Exception:
            pass
    return LocalOASTFallback()