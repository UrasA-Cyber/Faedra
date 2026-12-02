"""Faedra API for first-party desktop and mobile clients.

Security defaults: loopback binding, explicit authorization confirmation,
non-empty allowlist, and optional bearer-token authentication. For LAN use,
set FAEDRA_API_TOKEN and terminate TLS at a trusted reverse proxy.
"""
from __future__ import annotations

import asyncio
import hmac
import json
import logging
import os
import re
import sqlite3
import time
import threading
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from uuid import uuid4

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, Response
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from core.config import load_config
from core.orchestrator import Orchestrator
from core.scope import ScopeError, ScopePolicy
from core.intelligence import build_asset_graph, compare_scans, diagnostics
from core.threat_intel import normalize_feed, correlate_findings
from core.remediation import build_remediation_plan
from core.trust_score import calculate_trust_score
from core.plugin_sdk import validate_manifest
from core.purple_lab import list_scenarios
from core.trust import calculate_trust
from core.benchmark import run_benchmark
from core.threat_intel import parse_csv_feed, match_indicators
from core.remediation import remediation_for
from core.evidence_verification import verify_evidence_bundle
from core.asset_intelligence import build_asset_intelligence
from core.vulnerability_management import transition_finding, summarize_lifecycle, LifecycleError
from core.access_control import resolve_principal, require_permission
from core.audit_chain import append_event, verify_chain
from core.enterprise_readiness import evaluate_readiness
from core.security_analyst import analyze_findings
from core.durable_queue import DurableJobQueue, QueueStateError
from modules.oast_listener import OASTRegistry


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Startup / shutdown lifecycle with opt-in intelligence refresh."""
    _load_persisted_jobs()
    from core.intel_scheduler import ThreatIntelScheduler, scheduler_config_from_env
    scheduler_cfg = scheduler_config_from_env()
    scheduler = None
    if scheduler_cfg["enabled"]:
        scheduler = ThreatIntelScheduler(interval_seconds=scheduler_cfg["interval_seconds"])
        scheduler.start()
        app.state.intel_scheduler = scheduler
        logger.info("intel_scheduler_enabled interval_seconds=%s", scheduler_cfg["interval_seconds"])
    try:
        yield
    finally:
        if scheduler is not None:
            await scheduler.stop()


app = FastAPI(
    title="Faedra API",
    version="10.0.0",
    description="Authorized security assessment API — Uras AKAS | urasakas.com",
    lifespan=lifespan,
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=[o.strip() for o in os.getenv(
        "FAEDRA_ALLOWED_ORIGINS",
        "http://localhost:5173,http://127.0.0.1:5173,http://localhost:8787,http://127.0.0.1:8787",
    ).split(",") if o.strip()],
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["Authorization", "Content-Type"],
)

JOBS: dict[str, dict[str, Any]] = {}
TASKS: dict[str, asyncio.Task] = {}
REPORT_DIR = Path("data/api_scans")
AUDIT_CHAIN_FILE = Path(os.getenv("FAEDRA_AUDIT_CHAIN_PATH", "data/audit_chain.jsonl"))
VULNERABILITY_STATE_FILE = Path(os.getenv("FAEDRA_VULNERABILITY_STATE_PATH", "data/vulnerability_lifecycle.json"))
_VULNERABILITY_LOCK = threading.RLock()
QUEUE_DB_FILE = Path(os.getenv("FAEDRA_QUEUE_DB_PATH", "data/faedra_queue.sqlite3"))


def _job_queue() -> DurableJobQueue:
    return DurableJobQueue(QUEUE_DB_FILE)


def _queue_transition(job_id: str, state: str, result: dict[str, Any] | None = None) -> None:
    try:
        _job_queue().transition(job_id, state, result)
    except (OSError, ValueError, KeyError, QueueStateError, sqlite3.Error):
        logger.exception("durable_queue_transition_failed job_id=%s state=%s", job_id, state)


def _audit(action: str, resource: str, metadata: dict[str, Any] | None = None, actor: str = "api-service") -> None:
    try:
        append_event(AUDIT_CHAIN_FILE, actor=actor, action=action, resource=resource, metadata=metadata or {})
    except (OSError, ValueError):
        logger.exception("audit_append_failed action=%s resource=%s", action, resource)


def _require_role(request: Request, permission: str) -> None:
    principal = getattr(request.state, "principal", None)
    # Existing loopback-only development mode remains a local operator context.
    if principal is None and not os.getenv("FAEDRA_API_TOKEN") and not os.getenv("FAEDRA_API_TOKENS") and request.client and request.client.host in {"127.0.0.1", "::1", "testclient", "localhost"}:
        return
    require_permission(principal, permission)

THREAT_FEED_FILE = Path("data/threat_intel.json")
HISTORY_LOADED = False
JOB_ID_RE = re.compile(r"^[0-9a-fA-F-]{36}$")
PROXY_HEADERS = ("x-forwarded-for", "x-forwarded-host", "x-real-ip", "forwarded")

# Structured operational logs; never log bearer tokens or request bodies.
logger = logging.getLogger("faedra.api")
if not logging.getLogger().handlers:
    logging.basicConfig(
        level=os.getenv("FAEDRA_LOG_LEVEL", "INFO").upper(),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )


@app.middleware("http")
async def operational_middleware(request: Request, call_next):
    """Attach a request ID, record latency, and apply baseline response headers."""
    request_id = request.headers.get("x-request-id", "").strip()
    if not re.fullmatch(r"[A-Za-z0-9._-]{1,80}", request_id):
        request_id = str(uuid4())
    started = time.perf_counter()
    try:
        response = await call_next(request)
    except Exception:
        logger.exception("request_failed request_id=%s method=%s path=%s",
                         request_id, request.method, request.url.path)
        response = JSONResponse(status_code=500, content={
            "detail": "Internal server error", "request_id": request_id
        })
    elapsed_ms = round((time.perf_counter() - started) * 1000, 2)
    response.headers["X-Request-ID"] = request_id
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Cache-Control"] = "no-store"
    if request.url.path == "/":
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
            "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
            "img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; "
            "frame-ancestors 'none'"
        )
    logger.info("request_complete request_id=%s method=%s path=%s status=%s duration_ms=%s",
                request_id, request.method, request.url.path,
                response.status_code, elapsed_ms)
    return response


def _max_concurrent_scans() -> int:
    try:
        return max(1, int(os.getenv("FAEDRA_MAX_CONCURRENT_SCANS", "2")))
    except ValueError:
        return 2
DASHBOARD_FILE = Path(__file__).parent / "desktop" / "index.html"


def _load_persisted_jobs() -> None:
    """Restore scan history once after startup; interrupted jobs are never marked successful."""
    global HISTORY_LOADED
    if HISTORY_LOADED:
        return
    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    try:
        recovered = _job_queue().recover_interrupted()
        if recovered:
            logger.warning("durable_queue_recovered_interrupted_jobs count=%s", recovered)
    except (OSError, sqlite3.Error):
        logger.exception("durable_queue_recovery_failed")
    for path in REPORT_DIR.glob("*.json"):
        try:
            record = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(record, dict) or not record.get("id"):
                continue
            if record.get("status") in {"queued", "running"}:
                record["status"] = "interrupted"
                record["error"] = "API restarted before this scan completed; result is incomplete."
                record["finished_at"] = datetime.now(timezone.utc).isoformat()
                _write_record(path, record)
            JOBS[str(record["id"])] = record
        except (OSError, json.JSONDecodeError):
            continue
    HISTORY_LOADED = True


def _write_record(path: Path, record: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + f".{uuid4().hex}.tmp")
    try:
        with temporary.open("w", encoding="utf-8") as stream:
            json.dump(record, stream, indent=2, default=str)
            stream.flush()
            os.fsync(stream.fileno())
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


class OASTEventRequest(BaseModel):
    token: str = Field(min_length=8, max_length=128)
    protocol: str = Field(default="unknown", max_length=16)
    source: str = Field(default="", max_length=255)


class ThreatFeedRequest(BaseModel):
    payload: Any


class TrustScoreRequest(BaseModel):
    metrics: dict[str, Any]


class PluginManifestRequest(BaseModel):
    manifest: dict[str, Any]


class ScanRequest(BaseModel):
    target: str = Field(min_length=1, max_length=2048)
    profile: str = Field(default="quick", pattern="^(quick|bugbounty|deep|monitor)$")
    safe_mode: bool = True
    authorization_confirmed: bool = False
    scope: dict[str, Any]


async def require_api_token(
    request: Request, authorization: str | None = Header(default=None)
):
    header_value = (authorization or "").strip()
    supplied = ""
    if header_value:
        scheme, separator, credential = header_value.partition(" ")
        if separator and scheme.casefold() == "bearer":
            supplied = credential.strip()
    principal = resolve_principal(supplied) if supplied else None
    if principal is not None:
        # Tenant IDs are present in token configuration for forward compatibility,
        # but persisted API records are not tenant-partitioned yet. Fail closed
        # rather than silently exposing shared records to tenant-scoped identities.
        if principal.tenant_id is not None:
            raise HTTPException(
                status_code=501,
                detail="Tenant-scoped API access is not enabled: storage isolation is not implemented",
            )
        request.state.principal = principal
        return True
    expected = os.getenv("FAEDRA_API_TOKEN", "").strip()
    if not expected and not os.getenv("FAEDRA_API_TOKENS"):
        peer = request.client.host if request.client else ""
        # Behind a reverse proxy every client appears as 1210.0.0.1; without a
        # token that would silently turn "loopback only" into "open to everyone".
        if any(h in request.headers for h in PROXY_HEADERS):
            raise HTTPException(status_code=503, detail="Proxy headers detected: FAEDRA_API_TOKEN must be configured")
        if peer in {"127.0.0.1", "::1", "localhost", "testclient"}:
            request.state.principal = None
            return True
        raise HTTPException(status_code=503, detail="FAEDRA_API_TOKEN or FAEDRA_API_TOKENS must be configured for non-loopback clients")
    if not expected and os.getenv("FAEDRA_API_TOKENS"):
        raise HTTPException(status_code=401, detail="Invalid or missing API token")
    if not supplied or not hmac.compare_digest(supplied.encode("utf-8"), expected.encode("utf-8")):
        raise HTTPException(status_code=401, detail="Invalid or missing API token")
    request.state.principal = resolve_principal(supplied)
    return True


def _persist(job_id: str) -> None:
    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    record = JOBS[job_id]
    path = REPORT_DIR / f"{job_id}.json"
    _write_record(path, record)


def _prune_tasks(finished_id: str) -> None:
    """Keep only still-running task handles (cancel needs them; finished ones leak memory)."""
    TASKS.pop(finished_id, None)


@app.get("/", response_class=HTMLResponse, include_in_schema=False)
async def desktop_console():
    if not DASHBOARD_FILE.is_file():
        raise HTTPException(status_code=404, detail="Desktop console assets are missing")
    return HTMLResponse(DASHBOARD_FILE.read_text(encoding="utf-8"))


@app.get("/api/health")
async def health():
    """Liveness endpoint; intentionally does not disclose configuration or secrets."""
    return {"status": "ok", "service": "Faedra API", "version": "10.0.0"}


class ReportExportRequest(BaseModel):
    findings: list[dict[str, Any]] = Field(default_factory=list, max_length=10000)
    format: str = Field(default="json", pattern="^(json|csv|sarif)$")
    metadata: dict[str, Any] = Field(default_factory=dict)



@app.get("/api/health/self-assessment", dependencies=[Depends(require_api_token)])
async def self_assessment(request: Request):
    _require_role(request, "audit:read")
    from core.self_assessment import run_self_assessment
    orch = Orchestrator()
    report = run_self_assessment(root=Path(__file__).resolve().parent, modules=orch.modules.values(),
                                 orchestrator_health=orch.get_module_health())
    _audit("platform.self_assessment", "faedra-runtime", {"status": report["status"], "score_percent": report["score_percent"]})
    return report


@app.get("/api/modules/health", dependencies=[Depends(require_api_token)])
async def module_health(request: Request):
    _require_role(request, "read")
    return Orchestrator().get_module_health()


@app.post("/api/reports/export", dependencies=[Depends(require_api_token)])
async def export_findings(payload: ReportExportRequest, request: Request):
    _require_role(request, "audit:read")
    from core.report_export import findings_json, findings_csv, findings_sarif
    if payload.format == "csv":
        body = findings_csv(payload.findings)
        media_type = "text/csv; charset=utf-8"
    elif payload.format == "sarif":
        body = json.dumps(findings_sarif(payload.findings), ensure_ascii=False, indent=2)
        media_type = "application/sarif+json"
    else:
        body = json.dumps(findings_json(payload.findings, metadata=payload.metadata), ensure_ascii=False, indent=2, default=str)
        media_type = "application/json"
    _audit("report.export", payload.format, {"finding_count": len(payload.findings)})
    return Response(content=body, media_type=media_type)


@app.post("/api/oast/events", dependencies=[Depends(require_api_token)])
async def ingest_oast_event(payload: OASTEventRequest, request: Request):
    """Accept authenticated Interactsh-compatible event callbacks and correlate known tokens."""
    registry = OASTRegistry(Path(load_config().paths.data_dir) / "oast" / "registry.jsonl")
    event = registry.ingest(payload.model_dump())
    if event is None:
        raise HTTPException(status_code=404, detail="Unknown OAST correlation token")
    principal = getattr(request.state, "principal", None)
    _audit("oast.event", event["finding_id"], {"protocol": event["protocol"]}, actor=principal.subject if principal else "local-operator")
    return event


@app.get("/api/integrations/cloud/status", dependencies=[Depends(require_api_token)])
async def cloud_integration_status():
    from core.cloud_connectors import cloud_connector_status
    return cloud_connector_status()


@app.get("/api/iast/status", dependencies=[Depends(require_api_token)])
async def iast_integration_status():
    from core.iast_runtime import iast_status
    return iast_status()


@app.get("/api/intel/scheduler/status", dependencies=[Depends(require_api_token)])
async def intel_scheduler_status(request: Request):
    from core.intel_scheduler import scheduler_config_from_env
    cfg = scheduler_config_from_env()
    scheduler = getattr(request.app.state, "intel_scheduler", None)
    state_path = Path("data/intel_scheduler_state.json")
    last_refresh = None
    if state_path.is_file():
        try:
            last_refresh = json.loads(state_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            last_refresh = {"status": "state_file_invalid"}
    return {"enabled": cfg["enabled"], "interval_seconds": cfg["interval_seconds"],
            "running": bool(scheduler and scheduler._task and not scheduler._task.done()),
            "last_refresh": last_refresh}


@app.get("/api/modules", dependencies=[Depends(require_api_token)])
async def modules():
    orch = Orchestrator()
    return [{"name": name, "description": orch.get_module(name).description,
             "version": orch.get_module(name).version,
             "active": orch.get_module(name).is_active}
            for name in orch.list_modules()]


@app.post("/api/scans", status_code=202, dependencies=[Depends(require_api_token)])
async def create_scan(payload: ScanRequest, request: Request):
    _require_role(request, "scan:create")
    if not payload.authorization_confirmed:
        raise HTTPException(status_code=400, detail="Explicit authorization confirmation is required")
    try:
        policy = ScopePolicy(payload.scope, source="api-request")
        policy.assert_target(payload.target)
    except ScopeError as exc:
        raise HTTPException(status_code=400, detail=f"Scope rejected: {exc}") from exc

    active = sum(1 for t in TASKS.values() if not t.done())
    if active >= _max_concurrent_scans():
        raise HTTPException(status_code=429, detail=f"Too many active scans ({active}); wait for one to finish")

    job_id = str(uuid4())
    JOBS[job_id] = {
        "id": job_id,
        "status": "queued",
        "target": payload.target,
        "profile": payload.profile,
        "safe_mode": payload.safe_mode,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "scope": policy.summary(),
        "result": None,
        "error": None,
    }
    _persist(job_id)
    try:
        _job_queue().enqueue({"target": payload.target, "profile": payload.profile, "scope": policy.summary()}, idempotency_key=job_id, job_id=job_id)
    except (OSError, ValueError, sqlite3.Error):
        logger.exception("durable_queue_enqueue_failed job_id=%s", job_id)
        JOBS.pop(job_id, None)
        try:
            (REPORT_DIR / f"{job_id}.json").unlink(missing_ok=True)
        except OSError:
            logger.exception("orphan_scan_record_cleanup_failed job_id=%s", job_id)
        raise HTTPException(status_code=503, detail="Durable job queue is unavailable; scan was not started")
    principal = getattr(request.state, "principal", None)
    _audit("scan.create", job_id, {"target": payload.target, "profile": payload.profile}, actor=principal.subject if principal else "local-operator")

    async def execute():
        try:
            _job_queue().start(job_id, "api-async-task")
        except (OSError, ValueError, KeyError, QueueStateError, sqlite3.Error):
            logger.exception("durable_queue_start_failed job_id=%s", job_id)
            JOBS[job_id]["status"] = "failed"
            JOBS[job_id]["error"] = "Durable queue could not start this scan. No scan was executed."
            _queue_transition(job_id, "failed", {"reason": "queue_start_failed"})
            JOBS[job_id]["finished_at"] = datetime.now(timezone.utc).isoformat()
            _persist(job_id)
            return
        JOBS[job_id]["status"] = "running"
        _persist(job_id)
        try:
            config = load_config()
            config.app.safe_mode = payload.safe_mode
            orchestrator = Orchestrator(config)
            result = await orchestrator.run_job(
                target=payload.target,
                profile=payload.profile,
                scope_policy=policy,
            )
            JOBS[job_id]["status"] = result.status
            JOBS[job_id]["result"] = result.model_dump(mode="json")
            _queue_transition(job_id, "succeeded" if result.status == "completed" else "failed", {"status": result.status})
        except asyncio.CancelledError:
            JOBS[job_id]["status"] = "cancelled"
            JOBS[job_id]["error"] = "Cancelled by operator."
            _queue_transition(job_id, "cancelled")
            raise
        except Exception as exc:  # Persist failure without leaking internals to API clients.
            logger.exception("scan_failed job_id=%s target=%s", job_id, payload.target)
            JOBS[job_id]["status"] = "failed"
            JOBS[job_id]["error"] = "Scan failed. Check server logs using the job ID."
            _queue_transition(job_id, "failed")
        finally:
            JOBS[job_id]["finished_at"] = datetime.now(timezone.utc).isoformat()
            _persist(job_id)

    TASKS[job_id] = asyncio.create_task(execute())
    TASKS[job_id].add_done_callback(lambda _t, jid=job_id: _prune_tasks(jid))
    return {"id": job_id, "status": "queued", "target": payload.target}


@app.get("/api/scans", dependencies=[Depends(require_api_token)])
async def list_scans():
    _load_persisted_jobs()
    return sorted(
        [{k: v for k, v in record.items() if k != "result"} for record in JOBS.values()],
        key=lambda item: item["created_at"], reverse=True,
    )


@app.get("/api/scans/{job_id}", dependencies=[Depends(require_api_token)])
async def get_scan(job_id: str):
    if not JOB_ID_RE.match(job_id):
        raise HTTPException(status_code=404, detail="Scan not found")
    _load_persisted_jobs()
    record = JOBS.get(job_id)
    if record is None:
        path = REPORT_DIR / f"{job_id}.json"
        if path.is_file() and path.parent.resolve() == REPORT_DIR.resolve():
            try:
                record = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                record = None
    if record is None:
        raise HTTPException(status_code=404, detail="Scan not found")
    return record



def _all_records() -> list[dict[str, Any]]:
    _load_persisted_jobs()
    return list(JOBS.values())


@app.get("/api/diagnostics", dependencies=[Depends(require_api_token)])
async def service_diagnostics():
    """Read-only health summary of persisted scan records."""
    return diagnostics(_all_records())


@app.get("/api/intelligence/asset-graph", dependencies=[Depends(require_api_token)])
async def asset_graph():
    """Return an asset relationship graph derived only from stored scan results."""
    return build_asset_graph(_all_records())


@app.get("/api/intelligence/compare/{older_id}/{newer_id}", dependencies=[Depends(require_api_token)])
async def compare_scan_history(older_id: str, newer_id: str):
    """Compare two stored scans without implying that missing findings are fixed."""
    _load_persisted_jobs()
    older, newer = JOBS.get(older_id), JOBS.get(newer_id)
    if older is None or newer is None:
        raise HTTPException(status_code=404, detail="One or both scans were not found")
    if older.get("status") != "completed" or newer.get("status") != "completed":
        raise HTTPException(status_code=409, detail="Only completed scans can be compared")
    return compare_scans(older, newer)


def _read_threat_feed() -> list[dict[str, Any]]:
    if not THREAT_FEED_FILE.is_file():
        return []
    try:
        return normalize_feed(json.loads(THREAT_FEED_FILE.read_text(encoding="utf-8")))
    except (OSError, json.JSONDecodeError, ValueError):
        return []


@app.post("/api/intelligence/threat-feed", dependencies=[Depends(require_api_token)])
async def import_threat_feed(payload: ThreatFeedRequest, request: Request):
    _require_role(request, "admin:configure")
    """Import an operator-provided normalized CVE/KEV/EPSS feed; no external fetch."""
    try:
        rows = normalize_feed(payload.payload)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    THREAT_FEED_FILE.parent.mkdir(parents=True, exist_ok=True)
    _write_record(THREAT_FEED_FILE, {"items": rows, "updated_at": datetime.now(timezone.utc).isoformat()})
    return {"imported": len(rows), "path": str(THREAT_FEED_FILE), "network_access": False}


@app.get("/api/intelligence/threat-correlation", dependencies=[Depends(require_api_token)])
async def threat_correlation():
    return correlate_findings(_all_records(), _read_threat_feed())


@app.get("/api/intelligence/remediation-plan", dependencies=[Depends(require_api_token)])
async def remediation_plan():
    return build_remediation_plan(_all_records())


@app.post("/api/intelligence/trust-score", dependencies=[Depends(require_api_token)])
async def trust_score(payload: TrustScoreRequest):
    return calculate_trust_score(payload.metrics)


@app.get("/api/lab/scenarios", dependencies=[Depends(require_api_token)])
async def lab_scenarios():
    """List local-only validation scenarios; this endpoint does not execute them."""
    return list_scenarios()


@app.post("/api/plugins/validate", dependencies=[Depends(require_api_token)])
async def validate_plugin(payload: PluginManifestRequest, request: Request):
    _require_role(request, "admin:configure")
    try:
        return validate_manifest(payload.manifest)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

@app.post("/api/scans/{job_id}/cancel", dependencies=[Depends(require_api_token)])
async def cancel_scan(job_id: str, request: Request):
    _require_role(request, "scan:cancel")
    record = JOBS.get(job_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Scan not found")
    if record.get("status") not in {"queued", "running"}:
        raise HTTPException(status_code=409, detail=f"Scan is already {record.get('status')}")
    task = TASKS.get(job_id)
    if task is None or task.done():
        raise HTTPException(status_code=409, detail="Scan task is no longer active")
    task.cancel()
    principal = getattr(request.state, "principal", None)
    _audit("scan.cancel", job_id, {}, actor=principal.subject if principal else "local-operator")
    return {"id": job_id, "status": "cancellation_requested"}


# Product Intelligence endpoints. All are authenticated and operate on local
# records or operator-supplied data; none silently fetch external feeds.
@app.get("/api/intelligence/trust-score", dependencies=[Depends(require_api_token)])
async def product_pipeline_trust_score():
    return calculate_trust(_all_records())

class IndicatorCSVRequest(BaseModel):
    csv_content: str = Field(min_length=1, max_length=2_000_000)

class IndicatorMatchRequest(BaseModel):
    values: list[str] = Field(default_factory=list, max_length=10000)

@app.post("/api/threat-intel/import", dependencies=[Depends(require_api_token)])
async def import_indicator_csv(payload: IndicatorCSVRequest, request: Request):
    _require_role(request, "admin:configure")
    parsed = parse_csv_feed(payload.csv_content)
    destination = Path("data/product_indicators.json")
    destination.parent.mkdir(parents=True, exist_ok=True)
    _write_record(destination, parsed)
    return {
        "imported": parsed["count"],
        "errors": parsed["errors"],
        "source_mode": parsed["source_mode"],
        "network_access": False,
    }

@app.post("/api/threat-intel/match", dependencies=[Depends(require_api_token)])
async def match_local_indicators(payload: IndicatorMatchRequest):
    destination = Path("data/product_indicators.json")
    if not destination.is_file():
        return {"matches": [], "count": 0, "source_mode": "no_local_feed"}
    try:
        data = json.loads(destination.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        raise HTTPException(status_code=500, detail="Local indicator store is unreadable")
    matches = match_indicators(payload.values, data.get("indicators", []))
    return {
        "matches": matches, "count": len(matches),
        "source_mode": "local_user_supplied_indicators",
    }

@app.post("/api/remediation/advice", dependencies=[Depends(require_api_token)])
async def product_remediation_advice(payload: dict[str, Any], request: Request):
    _require_role(request, "finding:transition")
    finding = payload.get("finding")
    if not isinstance(finding, dict):
        raise HTTPException(status_code=400, detail="finding object is required")
    return remediation_for(finding)

@app.get("/api/benchmark", dependencies=[Depends(require_api_token)])
async def product_benchmark():
    return run_benchmark()


# Faedra 4.0 integrated capability endpoints. These are local-data operations;
# none performs autonomous target interaction.
class EvidenceVerificationRequest(BaseModel):
    records: list[dict[str, Any]] = Field(default_factory=list, max_length=5000)
    max_age_days: int = Field(default=90, ge=1, le=3650)

class LifecycleTransitionRequest(BaseModel):
    finding_id: str = Field(min_length=1, max_length=200)
    new_state: str = Field(min_length=1, max_length=40)
    note: str = Field(default="", max_length=2000)

class AnalystRequest(BaseModel):
    findings: list[dict[str, Any]] = Field(default_factory=list, max_length=10000)


@app.post("/api/evidence/verify", dependencies=[Depends(require_api_token)])
async def verify_evidence(payload: EvidenceVerificationRequest, request: Request):
    _require_role(request, "scan:create")
    result = verify_evidence_bundle(payload.records, max_age_days=payload.max_age_days)
    _audit("evidence.verify", "evidence-bundle", {"records_checked": result["records_checked"]})
    return result


@app.get("/api/intelligence/assets", dependencies=[Depends(require_api_token)])
async def asset_intelligence():
    return build_asset_intelligence(_all_records())


@app.get("/api/vulnerability-management/summary", dependencies=[Depends(require_api_token)])
async def vulnerability_lifecycle_summary():
    with _VULNERABILITY_LOCK:
        if not VULNERABILITY_STATE_FILE.is_file():
            records = []
        else:
            try:
                records = json.loads(VULNERABILITY_STATE_FILE.read_text(encoding="utf-8"))
                if not isinstance(records, list) or any(not isinstance(row, dict) for row in records):
                    raise ValueError("invalid lifecycle records")
            except (OSError, json.JSONDecodeError, ValueError):
                raise HTTPException(status_code=500, detail="Vulnerability lifecycle store is unreadable")
        return summarize_lifecycle(records)


@app.post("/api/vulnerability-management/transition", dependencies=[Depends(require_api_token)])
async def vulnerability_lifecycle_transition(payload: LifecycleTransitionRequest, request: Request):
    _require_role(request, "finding:transition")
    with _VULNERABILITY_LOCK:
        VULNERABILITY_STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
        try:
            records = json.loads(VULNERABILITY_STATE_FILE.read_text(encoding="utf-8")) if VULNERABILITY_STATE_FILE.exists() else []
            if not isinstance(records, list) or any(not isinstance(row, dict) for row in records):
                raise ValueError("invalid lifecycle store")
        except (OSError, json.JSONDecodeError, ValueError):
            raise HTTPException(status_code=500, detail="Vulnerability lifecycle store is unreadable")
        index = next((i for i, row in enumerate(records) if row.get("finding_id") == payload.finding_id), None)
        current = records[index] if index is not None else {"finding_id": payload.finding_id, "lifecycle_state": "discovered"}
        principal = getattr(request.state, "principal", None)
        actor = principal.subject if principal else "local-operator"
        try:
            updated = transition_finding(current, payload.new_state, actor=actor, note=payload.note)
        except LifecycleError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        if index is None: records.append(updated)
        else: records[index] = updated
        _write_record(VULNERABILITY_STATE_FILE, records)
    _audit("finding.lifecycle.transition", payload.finding_id, {"to": payload.new_state}, actor=actor)
    return updated


@app.get("/api/security/analyst", dependencies=[Depends(require_api_token)])
async def security_analyst():
    findings = []
    for record in _all_records():
        for module in ((record.get("result") or {}).get("results", []) or []):
            if isinstance(module, dict): findings.extend(x for x in module.get("findings", []) or [] if isinstance(x, dict))
    return analyze_findings(findings)


@app.post("/api/security/analyst", dependencies=[Depends(require_api_token)])
async def security_analyst_supplied(payload: AnalystRequest):
    return analyze_findings(payload.findings)


@app.get("/api/security/readiness", dependencies=[Depends(require_api_token)])
async def enterprise_readiness():
    return evaluate_readiness()


@app.get("/api/audit/verify", dependencies=[Depends(require_api_token)])
async def audit_verify(request: Request):
    _require_role(request, "audit:read")
    return verify_chain(AUDIT_CHAIN_FILE)


@app.get("/api/queue/diagnostics", dependencies=[Depends(require_api_token)])
async def queue_diagnostics():
    """Read-only count of durable queue states; no worker execution is exposed."""
    queue = _job_queue()
    counts = {state: 0 for state in ("queued", "running", "succeeded", "failed", "cancelled")}
    try:
        import sqlite3
        with queue._connect() as db:
            for row in db.execute("SELECT state,COUNT(*) AS count FROM jobs GROUP BY state"):
                counts[row["state"]] = row["count"]
    except (OSError, sqlite3.Error):
        raise HTTPException(status_code=503, detail="Durable queue store is unavailable")
    return {"backend": "sqlite_wal_single_node", "states": counts, "distributed": False}
