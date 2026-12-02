"""Simple deterministic redaction utility for reports and text exports."""
from __future__ import annotations
import re

_PATTERNS = [
    (re.compile(r"(?i)(api[_-]?key|token|secret|password)\s*[:=]\s*['\"]?[^\s,;\"']+"), r"\1=[REDACTED]"),
    (re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.I), "[EMAIL REDACTED]"),
    (re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"), "[IP REDACTED]"),
]

def redact_text(text: str) -> dict:
    output = text
    changed = False
    for pattern, replacement in _PATTERNS:
        new = pattern.sub(replacement, output)
        changed = changed or new != output
        output = new
    return {"text": output, "redacted": changed, "note": "Pattern-based redaction may miss sensitive data; review exports before sharing."}
