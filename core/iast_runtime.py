"""Opt-in Python runtime IAST primitives.

The engine deliberately instruments explicit source/sink boundaries rather
than monkey-patching arbitrary application internals. Values and secrets are
never recorded; only source/sink labels and code locations are retained.
"""
from __future__ import annotations
import contextvars
import inspect
import html
from pathlib import Path
from typing import Any, Callable

_request_context: contextvars.ContextVar[dict[str, Any]] = contextvars.ContextVar("faedra_iast_context", default={})
_events: contextvars.ContextVar[list[dict[str, Any]] | None] = contextvars.ContextVar("faedra_iast_events", default=None)

class TaintedString(str):
    def __new__(cls, value: str, source: str = "untrusted_input", sources=None):
        obj = super().__new__(cls, value)
        obj.faedra_sources = tuple(sorted(set(sources or (source,))))
        return obj

    def __add__(self, other):
        other_sources = getattr(other, "faedra_sources", ())
        return TaintedString(str(self) + str(other), sources=(*self.faedra_sources, *other_sources))

    def __radd__(self, other):
        other_sources = getattr(other, "faedra_sources", ())
        return TaintedString(str(other) + str(self), sources=(*other_sources, *self.faedra_sources))

    def _derived(self, value: Any, *others: Any) -> "TaintedString":
        sources = list(self.faedra_sources)
        for other in others:
            sources.extend(getattr(other, "faedra_sources", ()))
        return TaintedString(str(value), sources=sources)

    def __getitem__(self, key):
        return self._derived(super().__getitem__(key))

    def __format__(self, spec: str) -> "TaintedString":
        return self._derived(super().__format__(spec))

    def __mod__(self, other):
        values = other if isinstance(other, tuple) else (other,)
        return self._derived(super().__mod__(other), *values)

    def __mul__(self, count):
        return self._derived(super().__mul__(count))

    __rmul__ = __mul__

    def replace(self, old, new, count=-1):
        return self._derived(super().replace(old, new, count), old, new)

    def lower(self): return self._derived(super().lower())
    def upper(self): return self._derived(super().upper())
    def casefold(self): return self._derived(super().casefold())
    def strip(self, chars=None): return self._derived(super().strip(chars))
    def lstrip(self, chars=None): return self._derived(super().lstrip(chars))
    def rstrip(self, chars=None): return self._derived(super().rstrip(chars))
    def removeprefix(self, prefix): return self._derived(super().removeprefix(prefix), prefix)
    def removesuffix(self, suffix): return self._derived(super().removesuffix(suffix), suffix)

    def format(self, *args, **kwargs):
        rendered = str(self).format(*[str(x) for x in args], **{k: str(v) for k, v in kwargs.items()})
        return self._derived(rendered, *args, *kwargs.values())

    def format_map(self, mapping):
        rendered = str(self).format_map({k: str(v) for k, v in mapping.items()})
        return self._derived(rendered, *mapping.values())

    def join(self, iterable):
        values = list(iterable)
        sources = list(self.faedra_sources)
        for value in values:
            sources.extend(getattr(value, "faedra_sources", ()))
        return TaintedString(str(self).join(str(v) for v in values), sources=sources)

def taint_source(value: Any, source: str = "untrusted_input") -> TaintedString:
    """Mark a value from an untrusted source. Never logs the value itself."""
    return TaintedString(str(value), source[:80])

def _emit(row: dict[str, Any]) -> None:
    events = _events.get()
    if events is not None and len(events) < 500:
        events.append(row)

def observe_sink(value: Any, sink: str, *, location: str | None = None) -> dict[str, Any]:
    """Call immediately before a sensitive operation (SQL, shell, path, HTML, SSRF)."""
    sources = getattr(value, "faedra_sources", ())
    frame = inspect.currentframe()
    caller = frame.f_back if frame else None
    loc = location or (f"{caller.f_code.co_filename}:{caller.f_lineno}" if caller else "unknown")
    row = {"type": "tainted_data_to_sensitive_sink" if sources else "sink_observed",
           "sink": str(sink)[:80], "sources": list(sources), "location": str(loc)[:300],
           "requires_review": bool(sources)}
    _emit(row)
    return row

def sanitize_for_sink(value: Any, sanitizer: str, *, allowed_root: str | Path | None = None) -> str:
    """Apply one real context-specific transformation; labels alone never clear taint."""
    if sanitizer == "html_escape":
        return html.escape(str(value), quote=True)
    if sanitizer == "path_allowlist":
        if allowed_root is None:
            raise ValueError("path_allowlist requires an explicit allowed_root")
        root = Path(allowed_root).resolve()
        candidate = (root / str(value)).resolve() if not Path(str(value)).is_absolute() else Path(str(value)).resolve()
        try:
            candidate.relative_to(root)
        except ValueError as exc:
            raise ValueError("Path escapes the configured allowlist root") from exc
        return str(candidate)
    raise ValueError("Use parameterized query APIs for SQL and argument arrays with shell=False for processes")

def begin_request_context(*, method: str, path: str, source_names: list[str] | None = None):
    events: list[dict[str, Any]] = []
    token_a = _request_context.set({"method": method[:12], "path": path[:300],
                                    "source_names": sorted(set(source_names or []))[:50]})
    token_b = _events.set(events)
    return token_a, token_b, events

def end_request_context(tokens):
    token_a, token_b, _ = tokens
    _request_context.reset(token_a)
    _events.reset(token_b)

class IASTASGIMiddleware:
    """FastAPI/Starlette-compatible middleware; observes request metadata only."""
    def __init__(self, app, *, enabled: bool = True, on_event: Callable[[dict[str, Any]], None] | None = None):
        self.app, self.enabled, self.on_event = app, enabled, on_event

    async def __call__(self, scope, receive, send):
        if not self.enabled or scope.get("type") != "http":
            return await self.app(scope, receive, send)
        path = scope.get("path", "/")
        method = scope.get("method", "GET")
        # Header values and bodies are intentionally excluded to avoid collecting credentials/PII.
        tokens = begin_request_context(method=method, path=path, source_names=["query", "path", "headers"])
        try:
            await self.app(scope, receive, send)
        finally:
            _, _, events = tokens
            # Export only metadata if an explicit callback is installed by the host.
            if callable(self.on_event):
                for event in events:
                    self.on_event(dict(event))
            end_request_context(tokens)

def iast_status() -> dict[str, Any]:
    return {"engine": "Faedra Python IAST runtime", "status": "instrumentation_library",
            "automatic_coverage": False,
            "supported_sources": ["operator_marked_untrusted_values", "ASGI request metadata context"],
            "supported_sinks": ["SQL", "shell", "filesystem_path", "HTML", "outbound_request"],
            "limitations": ["Application code must call taint_source and observe_sink at relevant boundaries.",
                            "This is not a JVM/.NET/Node/Go/Rust bytecode agent.",
                            "No request bodies, cookies, tokens, or raw user values are retained."]}
