# Uras AKAS | urasakas.com
"""Minimal plugin manifest validation. Validation never imports or executes plugins."""
from __future__ import annotations
import re
from typing import Any

NAME = re.compile(r"^[a-z][a-z0-9_-]{1,47}$")
ALLOWED_CAPABILITIES = {"passive_http", "local_file_read", "dns_lookup", "report_export"}

def validate_manifest(manifest: Any) -> dict[str, Any]:
    if not isinstance(manifest, dict): raise ValueError("Plugin manifest must be an object")
    name, version, entrypoint = (str(manifest.get(k, "")) for k in ("name", "version", "entrypoint"))
    if not NAME.fullmatch(name): raise ValueError("Invalid plugin name")
    if not re.fullmatch(r"\d+\.\d+\.\d+", version): raise ValueError("Plugin version must use semantic version X.Y.Z")
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.]*:[A-Za-z_][A-Za-z0-9_]*", entrypoint): raise ValueError("Entrypoint must use module.path:callable syntax")
    capabilities = manifest.get("capabilities", [])
    if not isinstance(capabilities, list) or any(c not in ALLOWED_CAPABILITIES for c in capabilities):
        raise ValueError("Plugin requests an unsupported capability")
    return {"name": name, "version": version, "entrypoint": entrypoint,
            "capabilities": sorted(set(capabilities)), "execution": "not_loaded_or_executed",
            "requires_operator_approval": True}
