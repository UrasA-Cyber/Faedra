"""Faedra Enterprise Analytics API.
Local-only, offline analytics endpoints over caller-supplied records. No target
scanning, external connectors, or live workflow execution is performed.
Run with: uvicorn enterprise_console:app --host 1210.0.0.1 --port 8788
"""
from __future__ import annotations
from typing import Any
from fastapi import FastAPI
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field
from core.posture_analytics import summarize_posture, compare_posture_snapshots
from core.compliance_mapping import suggest_controls
from core.copilot import analyst_summary
from core.digital_twin import build_asset_model
from core.integration_registry import integration_health
from core.privacy import redact_value
from core.knowledge_graph import KnowledgeGraph
from core.data_trust import score_record
from core.risk_forecast import project_trend
from core.scenario_lab import simulate_status_changes
from core.workflow_policy import validate_workflow
from core.report_studio import render_html_report
from core.privacy_guard import redact_text
from core.project_audit import audit_files

app = FastAPI(title="Faedra 10.0 Defensive Security Platform", version="10.0.0", description="Offline defensive analytics and user-supplied source review; no network scanning or code execution.")

class Records(BaseModel):
    findings: list[dict[str, Any]] = Field(default_factory=list)
    assets: list[dict[str, Any]] = Field(default_factory=list)
    evidence: list[dict[str, Any]] = Field(default_factory=list)
    cases: list[dict[str, Any]] = Field(default_factory=list)

class CompareRecords(BaseModel):
    older: list[dict[str, Any]] = Field(default_factory=list)
    newer: list[dict[str, Any]] = Field(default_factory=list)

class TrendRequest(BaseModel):
    values: list[float]
    horizon: int = 1

class ScenarioRequest(BaseModel):
    findings: list[dict[str, Any]] = Field(default_factory=list)
    mark_resolved_ids: list[str] = Field(default_factory=list)

class WorkflowRequest(BaseModel):
    workflow: dict[str, Any]

class ReportRequest(BaseModel):
    title: str = "Faedra Report"
    summary: dict[str, Any] = Field(default_factory=dict)
    findings: list[dict[str, Any]] = Field(default_factory=list)

class TrustRequest(BaseModel):
    records: list[dict[str, Any]] = Field(default_factory=list)


@app.get("/health")
def health():
    return {"status": "ok", "version": "10.0.0", "mode": "offline-analytics", "capability": "defensive-project-audit"}

@app.post("/api/posture")
def posture(data: Records):
    return summarize_posture(data.findings)
@app.post("/api/compliance")
def compliance(data: Records):
    return suggest_controls(data.findings)
@app.post("/api/copilot")
def copilot(data: Records):
    return analyst_summary(data.findings)
@app.post("/api/digital-twin")
def digital_twin(data: Records):
    return build_asset_model(data.assets)
@app.post("/api/compare")
def compare(data: CompareRecords):
    return compare_posture_snapshots(data.older, data.newer)
@app.get("/api/integrations")
def integrations():
    return integration_health()
@app.post("/api/redact")
def redact(data: dict[str, Any]):
    return redact_value(data)
@app.post("/api/knowledge-graph")
def knowledge_graph(data: Records):
    return KnowledgeGraph().build_from_records(assets=data.assets, findings=data.findings, evidence=data.evidence, cases=data.cases).export()
@app.post("/api/data-trust")
def data_trust(data: TrustRequest):
    return {"items": [score_record(record) for record in data.records], "count": len(data.records)}
@app.post("/api/forecast")
def forecast(data: TrendRequest):
    return project_trend(data.values, horizon=data.horizon)
@app.post("/api/scenario")
def scenario(data: ScenarioRequest):
    return simulate_status_changes(data.findings, mark_resolved_ids=data.mark_resolved_ids)
@app.post("/api/workflow/validate")
def workflow_validate(data: WorkflowRequest):
    return validate_workflow(data.workflow)
@app.post("/api/report-studio", response_class=HTMLResponse)
def report_studio(data: ReportRequest):
    return HTMLResponse(render_html_report(data.title, data.summary, data.findings))
@app.post("/api/privacy/redact-text")
def redact_text_endpoint(data: dict[str, str]):
    return redact_text(data.get("text", ""))


class ProjectAuditRequest(BaseModel):
    files: list[dict[str, Any]] = Field(default_factory=list)

@app.post("/api/project-audit")
def project_audit(data: ProjectAuditRequest):
    """Audit caller-supplied source text; never reads paths or accesses targets."""
    try:
        return audit_files(data.files)
    except ValueError as exc:
        from fastapi import HTTPException
        raise HTTPException(status_code=422, detail=str(exc)) from exc
