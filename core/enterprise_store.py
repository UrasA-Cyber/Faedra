"""Tenant-scoped local SQLite data store for demo/analyst records.
This is not production identity management. Membership must be provisioned out-of-band.
"""
from __future__ import annotations
import sqlite3
from pathlib import Path
from typing import Any
from .tenancy import tenant_context, current_tenant_id, TenantAccessError

SCHEMA = """
CREATE TABLE IF NOT EXISTS membership (subject TEXT NOT NULL, tenant_id TEXT NOT NULL, role TEXT NOT NULL, PRIMARY KEY(subject, tenant_id));
CREATE TABLE IF NOT EXISTS assets (id TEXT NOT NULL, tenant_id TEXT NOT NULL, payload TEXT NOT NULL, PRIMARY KEY(id, tenant_id));
CREATE TABLE IF NOT EXISTS findings (id TEXT NOT NULL, tenant_id TEXT NOT NULL, payload TEXT NOT NULL, PRIMARY KEY(id, tenant_id));
CREATE TABLE IF NOT EXISTS snapshots (id TEXT NOT NULL, tenant_id TEXT NOT NULL, payload TEXT NOT NULL, created_at TEXT NOT NULL, PRIMARY KEY(id, tenant_id));
CREATE TABLE IF NOT EXISTS audit_events (id INTEGER PRIMARY KEY AUTOINCREMENT, tenant_id TEXT NOT NULL, subject TEXT NOT NULL, action TEXT NOT NULL, resource TEXT NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP);
"""
class LocalEnterpriseStore:
    def __init__(self, path: str | Path = "data/faedra_enterprise.sqlite3"):
        self.path = str(path)
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as db: db.executescript(SCHEMA)
    def _connect(self):
        conn = sqlite3.connect(self.path, timeout=10)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys=ON")
        return conn
    def provision_membership(self, subject: str, tenant_id: str, role: str = "analyst") -> None:
        if role not in {"owner", "admin", "analyst", "viewer"}: raise ValueError("unsupported role")
        if not subject.strip() or not tenant_id.strip(): raise ValueError("subject and tenant are required")
        with self._connect() as db: db.execute("INSERT OR REPLACE INTO membership(subject,tenant_id,role) VALUES(?,?,?)", (subject, tenant_id, role))
    def context(self, subject: str, tenant_id: str):
        with self._connect() as db:
            memberships = [(r["subject"], r["tenant_id"]) for r in db.execute("SELECT subject,tenant_id FROM membership")]
        return tenant_context(tenant_id, subject=subject, memberships=memberships)
    def _role(self, subject: str, tenant_id: str) -> str:
        with self._connect() as db:
            row = db.execute("SELECT role FROM membership WHERE subject=? AND tenant_id=?", (subject, tenant_id)).fetchone()
        if not row: raise TenantAccessError("Membership required")
        return row["role"]
    def put_asset(self, subject: str, tenant_id: str, asset_id: str, payload: dict[str, Any]) -> None:
        if self._role(subject, tenant_id) not in {"owner", "admin", "analyst"}: raise TenantAccessError("Write permission denied")
        import json
        with self.context(subject, tenant_id), self._connect() as db:
            db.execute("INSERT OR REPLACE INTO assets(id,tenant_id,payload) VALUES(?,?,?)", (asset_id, current_tenant_id(), json.dumps(payload)))
            db.execute("INSERT INTO audit_events(tenant_id,subject,action,resource) VALUES(?,?,?,?)", (tenant_id, subject, "asset.upsert", asset_id))
    def get_assets(self, subject: str, tenant_id: str) -> list[dict]:
        import json
        self._role(subject, tenant_id)
        with self.context(subject, tenant_id), self._connect() as db:
            rows = db.execute("SELECT payload FROM assets WHERE tenant_id=?", (current_tenant_id(),)).fetchall()
            return [json.loads(r["payload"]) for r in rows]
    def put_finding(self, subject: str, tenant_id: str, finding_id: str, payload: dict[str, Any]) -> None:
        if self._role(subject, tenant_id) not in {"owner", "admin", "analyst"}: raise TenantAccessError("Write permission denied")
        import json
        with self.context(subject, tenant_id), self._connect() as db:
            db.execute("INSERT OR REPLACE INTO findings(id,tenant_id,payload) VALUES(?,?,?)", (finding_id, current_tenant_id(), json.dumps(payload)))
            db.execute("INSERT INTO audit_events(tenant_id,subject,action,resource) VALUES(?,?,?,?)", (tenant_id, subject, "finding.upsert", finding_id))
    def get_findings(self, subject: str, tenant_id: str) -> list[dict]:
        import json
        self._role(subject, tenant_id)
        with self.context(subject, tenant_id), self._connect() as db:
            rows = db.execute("SELECT payload FROM findings WHERE tenant_id=?", (current_tenant_id(),)).fetchall()
            return [json.loads(r["payload"]) for r in rows]
    def audit(self, subject: str, tenant_id: str) -> list[dict]:
        self._role(subject, tenant_id)
        with self._connect() as db:
            return [dict(r) for r in db.execute("SELECT id,subject,action,resource,created_at FROM audit_events WHERE tenant_id=? ORDER BY id DESC", (tenant_id,)).fetchall()]
