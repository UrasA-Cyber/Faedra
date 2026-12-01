"""
Faedra Pro - External tool detection helpers
Author: Uras AKAS | urasakas.com
"""

from __future__ import annotations
import shutil
import subprocess
from functools import lru_cache
from typing import Dict, Optional


TOOLS = {
    "nmap": "Network port scanner",
    "nuclei": "Template-based vulnerability scanner",
    "gitleaks": "Secrets scanner",
    "ffuf": "Web fuzzer / directory discovery",
    "subfinder": "Passive subdomain enumeration",
    "amass": "In-depth subdomain enumeration",
    "httpx": "HTTP probe (ProjectDiscovery)",
    "wafw00f": "WAF fingerprinting",
    "nikto": "Web server scanner",
    "whatweb": "Web technology identifier",
    "naabu": "Port scanner (ProjectDiscovery)",
}


def which(name: str) -> Optional[str]:
    return shutil.which(name)


@lru_cache(maxsize=1)
def _is_projectdiscovery_httpx() -> bool:
    """`httpx` is also the name of the Python httpx CLI; only accept ProjectDiscovery's binary."""
    if not which("httpx"):
        return False
    try:
        proc = subprocess.run(["httpx", "-version"], capture_output=True, text=True, timeout=8)
    except (OSError, subprocess.SubprocessError):
        return False
    return "projectdiscovery" in (proc.stdout + proc.stderr).lower()


def is_available(name: str) -> bool:
    if name == "httpx":
        return _is_projectdiscovery_httpx()
    return which(name) is not None


def detect_all() -> Dict[str, bool]:
    return {name: is_available(name) for name in TOOLS}


def status_table() -> str:
    lines = []
    for name, desc in TOOLS.items():
        ok = is_available(name)
        mark = "OK" if ok else "—"
        lines.append(f"  [{mark}] {name:12} {desc}")
    return "\n".join(lines)
