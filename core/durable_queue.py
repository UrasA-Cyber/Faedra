# Uras AKAS | urasakas.com
"""SQLite-backed durable job state store with atomic claims.

This is a single-node durable queue foundation. Multi-node deployments should
use PostgreSQL/Redis workers and a deployment-specific migration before use.
"""
from __future__ import annotations
import json, sqlite3, uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

VALID_STATES = {"queued", "running", "succeeded", "failed", "cancelled"}

class QueueStateError(ValueError):
    pass

class DurableJobQueue:
    def __init__(self, database: str | Path):
        self.database = str(database)
        Path(self.database).parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS jobs (
                id TEXT PRIMARY KEY, state TEXT NOT NULL, payload TEXT NOT NULL,
                result TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0, worker_id TEXT,
                idempotency_key TEXT UNIQUE
            )""")
            db.execute("CREATE INDEX IF NOT EXISTS idx_jobs_state_created ON jobs(state, created_at)")

    @contextmanager
    def _connect(self):
        db = sqlite3.connect(self.database, timeout=10, isolation_level=None)
        db.row_factory = sqlite3.Row
        try:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("PRAGMA synchronous=NORMAL")
            db.execute("PRAGMA busy_timeout=15000")
            db.execute("PRAGMA foreign_keys=ON")
            yield db
        finally:
            db.close()

    def enqueue(self, payload: dict[str, Any], idempotency_key: str | None = None, job_id: str | None = None) -> dict[str, Any]:
        now = datetime.now(timezone.utc).isoformat(); job_id = job_id or str(uuid.uuid4())
        with self._connect() as db:
            try:
                db.execute("INSERT INTO jobs(id,state,payload,created_at,updated_at,idempotency_key) VALUES(?,?,?,?,?,?)",
                           (job_id, "queued", json.dumps(payload, sort_keys=True), now, now, idempotency_key))
            except sqlite3.IntegrityError:
                if idempotency_key:
                    row = db.execute("SELECT * FROM jobs WHERE idempotency_key=?", (idempotency_key,)).fetchone()
                    if row: return self._decode(row)
                raise
            return self.get(job_id)


    def start(self, job_id: str, worker_id: str) -> dict[str, Any]:
        if not worker_id.strip(): raise ValueError("worker_id is required")
        with self._connect() as db:
            now = datetime.now(timezone.utc).isoformat()
            changed = db.execute("UPDATE jobs SET state='running',worker_id=?,attempts=attempts+1,updated_at=? WHERE id=? AND state='queued'",
                                 (worker_id, now, job_id)).rowcount
            if not changed:
                row = db.execute("SELECT state FROM jobs WHERE id=?", (job_id,)).fetchone()
                if not row: raise KeyError(job_id)
                raise QueueStateError(f"Cannot start job in state {row['state']}")
        return self.get(job_id)

    def claim(self, worker_id: str) -> dict[str, Any] | None:
        if not worker_id.strip(): raise ValueError("worker_id is required")
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT id FROM jobs WHERE state='queued' ORDER BY created_at,id LIMIT 1").fetchone()
            if not row:
                db.execute("COMMIT"); return None
            now = datetime.now(timezone.utc).isoformat()
            changed = db.execute("UPDATE jobs SET state='running',worker_id=?,attempts=attempts+1,updated_at=? WHERE id=? AND state='queued'",
                                 (worker_id, now, row["id"])).rowcount
            db.execute("COMMIT")
            return self.get(row["id"]) if changed else None

    def recover_interrupted(self) -> int:
        """Mark jobs left running by a process crash as failed, never successful."""
        now = datetime.now(timezone.utc).isoformat()
        recovery = json.dumps({"reason": "worker_process_interrupted", "recoverable": True}, sort_keys=True)
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                changed = db.execute(
                    "UPDATE jobs SET state='failed',result=COALESCE(result,?),worker_id=NULL,updated_at=? WHERE state='running'",
                    (recovery, now),
                ).rowcount
                db.execute("COMMIT")
                return changed
            except Exception:
                if db.in_transaction:
                    db.execute("ROLLBACK")
                raise

    def transition(self, job_id: str, new_state: str, result: dict[str, Any] | None = None) -> dict[str, Any]:
        allowed = {"queued": {"failed", "cancelled"}, "running": {"succeeded", "failed", "cancelled"},
                   "failed": {"queued"}, "succeeded": set(), "cancelled": set()}
        if new_state not in VALID_STATES:
            raise QueueStateError("Unknown job state")
        encoded_result = json.dumps(result, sort_keys=True) if result is not None else None
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                row = db.execute("SELECT state FROM jobs WHERE id=?", (job_id,)).fetchone()
                if not row:
                    raise KeyError(job_id)
                current = row["state"]
                if new_state not in allowed[current]:
                    raise QueueStateError(f"Transition not allowed: {current} -> {new_state}")
                # A retry starts a fresh attempt; terminal transitions preserve an
                # earlier result only when the caller explicitly omits a payload.
                if new_state == "queued":
                    db.execute("UPDATE jobs SET state=?,result=NULL,worker_id=NULL,updated_at=? WHERE id=?",
                               (new_state, datetime.now(timezone.utc).isoformat(), job_id))
                else:
                    db.execute("UPDATE jobs SET state=?,result=COALESCE(?,result),worker_id=CASE WHEN ?='running' THEN worker_id ELSE NULL END,updated_at=? WHERE id=?",
                               (new_state, encoded_result, new_state, datetime.now(timezone.utc).isoformat(), job_id))
                db.execute("COMMIT")
            except Exception:
                if db.in_transaction:
                    db.execute("ROLLBACK")
                raise
        return self.get(job_id)

    @staticmethod
    def _decode(row):
        data = dict(row); data["payload"] = json.loads(data["payload"])
        data["result"] = json.loads(data["result"]) if data["result"] else None
        return data

    def get(self, job_id: str) -> dict[str, Any] | None:
        with self._connect() as db:
            row = db.execute("SELECT * FROM jobs WHERE id=?", (job_id,)).fetchone()
            return self._decode(row) if row else None

    async def aclaim(self, worker_id: str) -> dict[str, Any] | None:
        """Asyncio-friendly claim wrapper; SQLite work is moved off the event loop."""
        import asyncio
        return await asyncio.to_thread(self.claim, worker_id)

    async def atransition(self, job_id: str, new_state: str, result: dict[str, Any] | None = None) -> dict[str, Any]:
        import asyncio
        return await asyncio.to_thread(self.transition, job_id, new_state, result)
