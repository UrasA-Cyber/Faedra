# Uras AKAS | urasakas.com
"""Persistent, deterministic scan-to-scan asset and observation diffing."""
from __future__ import annotations
import hashlib, json, sqlite3
from pathlib import Path
from typing import Any


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)


def snapshot_fingerprint(snapshot: dict[str, Any]) -> str:
    return hashlib.sha256(_canonical(snapshot).encode()).hexdigest()


def diff_snapshots(previous: dict[str, Any] | None, current: dict[str, Any]) -> dict[str, Any]:
    """Compare normalized snapshots. No network requests are performed here."""
    previous = previous or {}
    changes: dict[str, dict[str, list[Any]]] = {}
    for key in ("assets", "ports", "endpoints", "technologies", "js_routes"):
        old = set(map(str, previous.get(key, []) or []))
        new = set(map(str, current.get(key, []) or []))
        changes[key] = {"added": sorted(new-old), "removed": sorted(old-new)}
    old_http = previous.get("http_statuses", {}) or {}
    new_http = current.get("http_statuses", {}) or {}
    changes["http_statuses"] = {"changed": [
        {"url": url, "before": old_http[url], "after": new_http[url]}
        for url in sorted(set(old_http) & set(new_http)) if old_http[url] != new_http[url]
    ], "added": sorted(set(new_http)-set(old_http)), "removed": sorted(set(old_http)-set(new_http))}
    return {"previous_fingerprint": snapshot_fingerprint(previous) if previous else None,
            "current_fingerprint": snapshot_fingerprint(current), "changes": changes,
            "has_changes": any(bool(v.get("added") or v.get("removed") or v.get("changed")) for v in changes.values())}


class SnapshotStore:
    """SQLite WAL snapshot store. One logical stream per caller-supplied key."""
    def __init__(self, database: str | Path):
        self.path = str(database); Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        with self._db() as db:
            db.execute("CREATE TABLE IF NOT EXISTS snapshots (stream TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, fingerprint TEXT NOT NULL, payload TEXT NOT NULL, PRIMARY KEY(stream, fingerprint))")
            db.execute("CREATE INDEX IF NOT EXISTS idx_snapshots_stream_time ON snapshots(stream, created_at)")

    def _db(self):
        db = sqlite3.connect(self.path, timeout=15)
        db.execute("PRAGMA journal_mode=WAL"); db.execute("PRAGMA busy_timeout=15000"); db.execute("PRAGMA synchronous=NORMAL")
        return db

    def latest(self, stream: str) -> dict[str, Any] | None:
        with self._db() as db:
            row = db.execute("SELECT payload FROM snapshots WHERE stream=? ORDER BY created_at DESC,rowid DESC LIMIT 1", (stream,)).fetchone()
        return json.loads(row[0]) if row else None

    def save(self, stream: str, snapshot: dict[str, Any]) -> str:
        fp = snapshot_fingerprint(snapshot)
        with self._db() as db:
            db.execute("INSERT OR IGNORE INTO snapshots(stream,fingerprint,payload) VALUES(?,?,?)", (stream, fp, _canonical(snapshot)))
        return fp

    def compare_and_save(self, stream: str, snapshot: dict[str, Any]) -> dict[str, Any]:
        previous = self.latest(stream); result = diff_snapshots(previous, snapshot); self.save(stream, snapshot); return result
