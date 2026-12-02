"""Small tenant-scoped SQLite case store. Uses parameterized SQL and no network."""
from __future__ import annotations
import sqlite3
import json
import uuid
from pathlib import Path
from datetime import datetime, timezone


class CaseStore:
    def __init__(self, path: str | Path = "data/faedra_cases.sqlite3"):
        self.path = str(path)
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as conn:
            conn.execute("CREATE TABLE IF NOT EXISTS cases (tenant_id TEXT NOT NULL, id TEXT NOT NULL, title TEXT NOT NULL, status TEXT NOT NULL, finding_ids TEXT NOT NULL, notes TEXT NOT NULL, updated_at TEXT NOT NULL, PRIMARY KEY(tenant_id, id))")

    def _connect(self):
        conn = sqlite3.connect(self.path)
        conn.row_factory = sqlite3.Row
        return conn


    def create_case(self, tenant_id: str, title: str, finding_ids: list[str] | None = None, notes: str = "") -> dict:
        if not tenant_id.strip() or not title.strip(): raise ValueError("tenant_id and title are required")
        case_id = str(uuid.uuid4()); now = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            conn.execute("INSERT INTO cases VALUES (?, ?, ?, ?, ?, ?, ?)", (tenant_id, case_id, title.strip(), "open", json.dumps(finding_ids or []), notes, now))
        return self.get_case(tenant_id, case_id)


    def get_case(self, tenant_id: str, case_id: str) -> dict | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM cases WHERE tenant_id=? AND id=?", (tenant_id, case_id)).fetchone()
        return self._as_dict(row) if row else None


    def list_cases(self, tenant_id: str) -> list[dict]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM cases WHERE tenant_id=? ORDER BY updated_at DESC", (tenant_id,)).fetchall()
        return [self._as_dict(row) for row in rows]


    def update_status(self, tenant_id: str, case_id: str, status: str) -> dict | None:
        if status not in {"open", "in_review", "resolved", "closed"}: raise ValueError("unsupported case status")
        with self._connect() as conn:
            conn.execute("UPDATE cases SET status=?, updated_at=? WHERE tenant_id=? AND id=?", (status, datetime.now(timezone.utc).isoformat(), tenant_id, case_id))
        return self.get_case(tenant_id, case_id)


    @staticmethod
    def _as_dict(row) -> dict:
        result = dict(row); result["finding_ids"] = json.loads(result.pop("finding_ids")); return result
