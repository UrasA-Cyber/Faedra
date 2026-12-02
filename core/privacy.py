"""Small local export redaction helpers. No telemetry or external calls."""
from __future__ import annotations
import re
from typing import Any

_PATTERNS = [
    (re.compile(r"(?i)(api[_-]?key|access[_-]?token|secret|password)\s*[:=]\s*['\"]?([A-Za-z0-9_./+=-]{8,})"), r"\1=[REDACTED]"),
    (re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.I), "[EMAIL REDACTED]"),
    (re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"), "[IP REDACTED]"),
]
def redact_text(text: str) -> str:
    out = str(text)
    for pattern, replacement in _PATTERNS:
        out = pattern.sub(replacement, out)
    return out

def redact_value(value: Any) -> Any:
    if isinstance(value, str): return redact_text(value)
    if isinstance(value, list): return [redact_value(x) for x in value]
    if isinstance(value, tuple): return [redact_value(x) for x in value]
    if isinstance(value, dict): return {str(k): redact_value(v) for k, v in value.items()}
    return value
