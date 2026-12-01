# Uras AKAS | urasakas.com
"""
Faedra Pro - Professional Report Generator (HTML + PDF)
Author: Uras AKAS | urasakas.com
"""

from __future__ import annotations
import html
from pathlib import Path
from typing import List, Optional

from core.models import ScanJob, Finding, Severity, utc_now
from core.finding_correlation import correlate_findings
from core.evidence_quality import summarize_evidence_quality
from core.false_positive import summarize_false_positive_risk, is_noise_finding
from core.command_tracker import CommandTracker
from core.cvss import cvss_score, assign_vector


SEVERITY_ORDER = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
    Severity.UNKNOWN: 5,
}

SEVERITY_COLOR = {
    "critical": "#ff2d55",
    "high": "#ff6b35",
    "medium": "#ffcc00",
    "low": "#5ac8fa",
    "info": "#8e8e93",
    "unknown": "#636366",
}


def generate_html_report(job: ScanJob, output_dir: str | Path = "data/reports",
                          command_tracker: Optional[CommandTracker] = None) -> Path:
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    ts = utc_now().strftime("%Y%m%d_%H%M%S")
    safe_target = "".join(c if c.isalnum() or c in "-_." else "_" for c in job.target)[:60]
    path = output_dir / f"faedra_{safe_target}_{ts}.html"

    all_findings: List[Finding] = []
    all_assets = []
    for r in job.results:
        all_findings.extend(r.findings)
        all_assets.extend(r.assets)

    all_findings.sort(key=lambda f: SEVERITY_ORDER.get(f.severity, 99))
    correlated = correlate_findings(all_findings)
    unique_findings = [group["representative"] for group in correlated]
    unique_findings.sort(key=lambda f: SEVERITY_ORDER.get(f.severity, 99))

    info_findings = [f for f in unique_findings if f.severity in (Severity.INFO, Severity.UNKNOWN)]
    info_findings = [f for f in info_findings if not is_noise_finding(f)]

    vulnerability_findings = [f for f in unique_findings if f.severity in (Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL)]
    vulnerability_findings = [f for f in vulnerability_findings if not is_noise_finding(f)]

    # CVSS 3.1 scoring (offline, no external deps)
    for f in vulnerability_findings:
        if not getattr(f, "cvss_vector", None):
            vec = assign_vector(f)
            if vec:
                result = cvss_score(vec)
                f.cvss_vector = vec
                f.cvss_score = result["score"]

    sev_counts = {}
    for f in vulnerability_findings:
        sev_counts[f.severity.value] = sev_counts.get(f.severity.value, 0) + 1

    # Extract command tracker data for the report
    command_entries = []
    if command_tracker is not None and hasattr(command_tracker, "records") and command_tracker.records:
        for idx, rec in enumerate(command_tracker.records, 1):
            command_entries.append({
                "index": idx,
                "command": rec.command or "",
                "exit": rec.exit_code if rec.exit_code is not None else "—",
                "duration": rec.duration_seconds if rec.duration_seconds is not None else "—",
                "output": (rec.output or "")[:500].replace('"', "\\\""),
            })

    # Inject into job.summary so _render_html sees them
    if isinstance(job.summary, dict):
        job.summary["commands_used"] = command_entries

    path.write_text(_render_html(job, vulnerability_findings, all_assets, sev_counts,
                                 raw_finding_count=len(all_findings), correlated=correlated,
                                 info_findings=info_findings, unique_group_count=len(unique_findings),
                                 quality_summary=summarize_evidence_quality(vulnerability_findings),
                                 false_positive_summary=summarize_false_positive_risk(vulnerability_findings)), encoding="utf-8")
    return path


def generate_pdf_report(job: ScanJob, output_dir: str | Path = "data/reports",
                         command_tracker: Optional[CommandTracker] = None) -> Optional[Path]:
    """Generate a PDF report. Returns path or None if reportlab unavailable."""
    try:
        from reportlab.lib import colors
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
        from reportlab.lib.units import mm
        from reportlab.platypus import (
            SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, HRFlowable, LongTable
        )
    except ImportError:
        return None

    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    ts = utc_now().strftime("%Y%m%d_%H%M%S")
    safe_target = "".join(c if c.isalnum() or c in "-_." else "_" for c in job.target)[:60]
    path = output_dir / f"faedra_{safe_target}_{ts}.pdf"

    all_findings: List[Finding] = []
    all_assets = []
    for r in job.results:
        all_findings.extend(r.findings)
        all_assets.extend(r.assets)
    all_findings.sort(key=lambda f: SEVERITY_ORDER.get(f.severity, 99))
    correlated = correlate_findings(all_findings)
    unique_findings = [group["representative"] for group in correlated]
    unique_findings.sort(key=lambda f: SEVERITY_ORDER.get(f.severity, 99))

    info_findings = [f for f in unique_findings if f.severity in (Severity.INFO, Severity.UNKNOWN)]
    info_findings = [f for f in info_findings if not is_noise_finding(f)]

    vulnerability_findings = [f for f in unique_findings if f.severity in (Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL)]
    vulnerability_findings = [f for f in vulnerability_findings if not is_noise_finding(f)]

    group_by_id = {group["representative"].id: group for group in correlated}

    doc = SimpleDocTemplate(
        str(path),
        pagesize=A4,
        rightMargin=18 * mm,
        leftMargin=18 * mm,
        topMargin=16 * mm,
        bottomMargin=16 * mm,
    )
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(name="CoverTitle", parent=styles["Title"], fontSize=22, spaceAfter=8))
    styles.add(ParagraphStyle(name="Section", parent=styles["Heading2"], fontSize=13, spaceBefore=14, spaceAfter=8))
    styles.add(ParagraphStyle(name="BodySmall", parent=styles["Normal"], fontSize=9, leading=12))
    styles.add(ParagraphStyle(name="Muted", parent=styles["Normal"], fontSize=8, textColor=colors.grey))
    styles.add(ParagraphStyle(name="Cell", parent=styles["Normal"], fontSize=7, leading=9, wordWrap="CJK"))

    story = []
    story.append(Paragraph("FAEDRA PRO", styles["CoverTitle"]))
    story.append(Paragraph("Professional Security Analysis Report", styles["BodySmall"]))
    story.append(Spacer(1, 6))
    story.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor("#6c5ce7")))
    story.append(Spacer(1, 10))

    meta = [
        f"<b>Target:</b> {html.escape(job.target)}",
        f"<b>Profile:</b> {html.escape(job.profile)}",
        f"<b>Operator:</b> {html.escape(job.operator)}",
        f"<b>Started:</b> {job.started_at}",
        f"<b>Finished:</b> {job.finished_at}",
        f"<b>Modules:</b> {len(job.results)}",
        f"<b>Raw observations:</b> {len(all_findings)}",
        f"<b>LOW / MEDIUM / HIGH / CRITICAL finding candidates:</b> {len(vulnerability_findings)}",
        f"<b>Informational indicators (not report-ready):</b> {len(info_findings)}",
        f"<b>Duplicate observations grouped:</b> {len(all_findings) - len(unique_findings)}",
        f"<b>Assets:</b> {len({a.value for a in all_assets})}",
        f"<b>Scope:</b> {html.escape(str(job.scope_summary.get('name', 'Single target')))}",
        f"<b>Scope source:</b> {html.escape(str(job.scope_summary.get('source', 'default-target-only')))}",
    ]
    for line in meta:
        story.append(Paragraph(line, styles["BodySmall"]))
    story.append(Spacer(1, 12))

    actionable = [f for f in vulnerability_findings if f.status.value == "confirmed" and f.severity in (Severity.HIGH, Severity.CRITICAL)]
    story.append(Paragraph("Actionable Findings (confirmed HIGH / CRITICAL only)", styles["Section"]))
    if actionable:
        action_data = [["Severity", "Finding", "Asset"]]
        for finding in actionable[:25]:
            action_data.append([Paragraph(html.escape(finding.severity.value.upper()), styles["Cell"]),
                                Paragraph(html.escape(finding.title), styles["Cell"]),
                                Paragraph(html.escape(finding.asset), styles["Cell"])])
        action_table = LongTable(action_data, colWidths=[58, 225, 190], repeatRows=1)
        action_table.setStyle(TableStyle([("BACKGROUND",(0,0),(-1,0),colors.HexColor("#1e2430")),("TEXTCOLOR",(0,0),(-1,0),colors.white),("GRID",(0,0),(-1,-1),0.3,colors.HexColor("#333")),("VALIGN",(0,0),(-1,-1),"TOP"),("PADDING",(0,0),(-1,-1),5)]))
        story.append(action_table)
    else:
        story.append(Paragraph("No findings currently meet both the confirmed status and HIGH/CRITICAL severity criteria. Unverified findings are not promoted to actionable findings.", styles["Muted"]))

    sev_counts = {}
    for f in vulnerability_findings:
        sev_counts[f.severity.value] = sev_counts.get(f.severity.value, 0) + 1
    story.append(Paragraph("Severity Summary", styles["Section"]))
    sev_data = [["Severity", "Count"]]
    for k in ("critical", "high", "medium", "low"):
        if k in sev_counts:
            sev_data.append([k.upper(), str(sev_counts[k])])
    if len(sev_data) == 1:
        sev_data.append(["—", "0"])
    t = Table(sev_data, colWidths=[120, 60])
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e2430")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTSIZE", (0, 0), (-1, -1), 9),
        ("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#333")),
        ("PADDING", (0, 0), (-1, -1), 5),
    ]))
    story.append(t)

    quality_summary = summarize_evidence_quality(vulnerability_findings)
    false_positive_summary = summarize_false_positive_risk(vulnerability_findings)
    story.append(Paragraph("Evidence Quality (record completeness; not exploitability)", styles["Section"]))
    quality_data = [["Grade", "Count"],
                    ["Strong record", str(quality_summary["by_grade"]["strong_record"])],
                    ["Reviewable", str(quality_summary["by_grade"]["reviewable"])],
                    ["Incomplete", str(quality_summary["by_grade"]["incomplete"])],
                    ["Average score", str(quality_summary["average_score"])]]
    qt = Table(quality_data, colWidths=[120, 60])
    qt.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e2430")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTSIZE", (0, 0), (-1, -1), 9),
        ("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#333")),
        ("PADDING", (0, 0), (-1, -1), 5),
    ]))
    story.append(qt)
    story.append(Paragraph("Completeness scores do not verify vulnerability, source authenticity, impact, or exploitability. No finding status or severity is changed by this assessment.", styles["Muted"]))
    fp_counts = false_positive_summary["by_review_band"]
    story.append(Paragraph("False-Positive Triage (manual review signals only)", styles["Section"]))
    fp_data = [["Review band", "Findings"], ["High review priority", str(fp_counts["high_review_priority"])], ["Review", str(fp_counts["review"])], ["Low signal", str(fp_counts["low_signal"])]]
    fpt = Table(fp_data, colWidths=[150, 60])
    fpt.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e2430")), ("TEXTCOLOR", (0, 0), (-1, 0), colors.white), ("FONTSIZE", (0, 0), (-1, -1), 9), ("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#333")), ("PADDING", (0, 0), (-1, -1), 5)]))
    story.append(fpt)
    story.append(Paragraph("Triage signals never auto-dismiss, downgrade, or confirm a finding. Human review is required.", styles["Muted"]))

    story.append(Paragraph("INFO / UNKNOWN Indicators — not report-ready vulnerabilities", styles["Section"]))
    if info_findings:
        for finding in info_findings[:100]:
            story.append(Paragraph(f"<b>{html.escape(finding.title)}</b> — {html.escape(finding.asset)} — {html.escape(finding.status.value)}", styles["BodySmall"]))
            if finding.description:
                story.append(Paragraph(html.escape(finding.description[:500]), styles["Muted"]))
    else:
        story.append(Paragraph("No INFO indicators recorded.", styles["Muted"]))

    observations = [obs for result in job.results for obs in (result.raw.get("observations", []) if isinstance(result.raw, dict) else [])]
    story.append(Paragraph("Recon / Inventory Observations", styles["Section"]))
    if observations:
        observation_data = [["Type", "Details"]]
        for obs in observations[:150]:
            details = obs.get("message", obs.get("detail", "")) or ", ".join(str(x) for x in obs.get("assets", obs.get("changes", []))[:8])
            observation_data.append([html.escape(str(obs.get("type", "observation"))), Paragraph(html.escape(str(details)), styles["Cell"])])
        ot = LongTable(observation_data, colWidths=[110, 340], repeatRows=1)
        ot.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e2430")), ("TEXTCOLOR", (0, 0), (-1, 0), colors.white), ("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#333")), ("VALIGN", (0, 0), (-1, -1), "TOP"), ("PADDING", (0, 0), (-1, -1), 4)]))
        story.append(ot)
    else:
        story.append(Paragraph("No separate recon/inventory observations recorded.", styles["Muted"]))

    # Used Commands — from tracker, fallback to job.summary
    if command_tracker is not None and hasattr(command_tracker, "records") and command_tracker.records:
        command_entries = command_tracker.to_dict()
    else:
        command_entries = job.summary.get("commands_used", []) if isinstance(job.summary, dict) else []

    story.append(Paragraph("Used Commands", styles["Section"]))
    if command_entries:
        command_data = [["Command", "Exit", "Duration"]]
        for entry in command_entries[:150]:
            cmd_str = entry.get("command") or " ".join(str(x) for x in entry.get("argv", []))
            command_data.append([
                Paragraph(html.escape(cmd_str), styles["Cell"]),
                str(entry.get("exit_code", entry.get("exit", "—"))),
                f"{entry.get('duration_seconds', entry.get('duration', 0))}s",
            ])
        ct = LongTable(command_data, colWidths=[350, 45, 55], repeatRows=1)
        ct.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e2430")), ("TEXTCOLOR", (0, 0), (-1, 0), colors.white), ("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#333")), ("VALIGN", (0, 0), (-1, -1), "TOP"), ("PADDING", (0, 0), (-1, -1), 4)]))
        story.append(ct)
    else:
        story.append(Paragraph("No external command executions were recorded for this job.", styles["Muted"]))

    story.append(Paragraph("Modules", styles["Section"]))
    mod_data = [["Module", "Status", "Assets", "Findings", "Time"]]
    for r in job.results:
        mod_data.append([
            r.module_name,
            "OK" if r.success else "FAIL",
            str(len(r.assets)),
            str(len(r.findings)),
            f"{r.duration_seconds:.1f}s" if r.duration_seconds else "—",
        ])
    t = Table(mod_data, colWidths=[120, 50, 50, 55, 50])
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e2430")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#333")),
        ("PADDING", (0, 0), (-1, -1), 4),
    ]))
    story.append(t)

    story.append(Paragraph(f"LOW / MEDIUM / HIGH / CRITICAL Finding Candidates ({len(vulnerability_findings)} unique; {len(all_findings)} raw observations)", styles["Section"]))
    if not vulnerability_findings:
        story.append(Paragraph("No LOW / MEDIUM / HIGH / CRITICAL finding candidates recorded. INFO/UNKNOWN indicators are separated below.", styles["Muted"]))
    else:
        find_data = [["#", "Sev", "Status", "Title", "Asset", "Module"]]
        for i, f in enumerate(vulnerability_findings[:80], 1):
            group = group_by_id.get(f.id, {})
            modules = ", ".join(group.get("source_modules", [f.module]))
            find_data.append([Paragraph(html.escape(value), styles["Cell"]) for value in [
                str(i), f.severity.value.upper(), f.status.value.upper(), f.title, f.asset, modules]])
        t = LongTable(find_data, colWidths=[22, 42, 68, 145, 125, 72], repeatRows=1)
        t.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e2430")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTSIZE", (0, 0), (-1, -1), 7.5),
            ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#333")),
            ("PADDING", (0, 0), (-1, -1), 3),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ]))
        story.append(t)

    story.append(Spacer(1, 16))
    story.append(HRFlowable(width="100%", thickness=0.5, color=colors.grey))
    story.append(Paragraph(
        "Generated by Faedra Pro — Author: Uras AKAS | urasakas.com — Authorized use only.",
        styles["Muted"],
    ))

    doc.build(story)
    return path


def _esc(s) -> str:
    return html.escape(str(s) if s is not None else "")


def _render_html(job: ScanJob, findings: List[Finding], assets, sev_counts: dict,
                 raw_finding_count: int | None = None, correlated: list | None = None,
                 quality_summary: dict | None = None,
                 false_positive_summary: dict | None = None,
                 info_findings: List[Finding] | None = None,
                 unique_group_count: int | None = None) -> str:
    sev_badges = "".join(
        f'<span class="badge" style="background:{SEVERITY_COLOR.get(k, "#666")}">{_esc(k.upper())}: {v}</span> '
        for k, v in sorted(
            sev_counts.items(),
            key=lambda x: SEVERITY_ORDER.get(Severity(x[0]), 99) if x[0] in [s.value for s in Severity] else 99,
        )
    )

    findings_rows = []
    group_by_id = {g["representative"].id: g for g in (correlated or [])}
    for i, f in enumerate(findings[:200], 1):
        color = SEVERITY_COLOR.get(f.severity.value, "#666")
        group = group_by_id.get(f.id, {})
        observations = group.get("observation_count", 1)
        modules = ", ".join(group.get("source_modules", [f.module]))
        findings_rows.append(f"""
        <tr>
            <td>{i}</td>
            <td><span class="sev" style="background:{color}">{_esc(f.severity.value.upper())}</span></td>
            <td>{_esc(f.status.value.upper())}</td>
            <td>{_esc(f.title)}</td>
            <td class="muted">{_esc(f.asset)}</td>
            <td class="muted">{_esc(modules)}</td>
            <td>{observations}</td>
            <td class="desc">{_esc((f.description or "")[:180])}</td>
        </tr>""")

    asset_rows = []
    seen = set()
    for a in assets:
        if a.value in seen:
            continue
        seen.add(a.value)
        alive = "Yes" if a.alive else ("No" if a.alive is False else "—")
        techs = ", ".join(a.technologies[:4]) if a.technologies else "—"
        asset_rows.append(f"""
        <tr>
            <td>{_esc(a.value)}</td>
            <td>{_esc(a.type.value)}</td>
            <td>{alive}</td>
            <td class="muted">{_esc(a.source)}</td>
            <td class="muted">{_esc(techs)}</td>
        </tr>""")

    modules_rows = []
    for r in job.results:
        status = "OK" if r.success else "FAIL"
        status_cls = "ok" if r.success else "fail"
        modules_rows.append(f"""
        <tr>
            <td>{_esc(r.module_name)}</td>
            <td><span class="{status_cls}">{status}</span></td>
            <td>{len(r.assets)}</td>
            <td>{len(r.findings)}</td>
            <td class="muted">{f"{r.duration_seconds:.1f}s" if r.duration_seconds else "—"}</td>
        </tr>""")

    command_entries = job.summary.get("commands_used", []) if isinstance(job.summary, dict) else []
    command_rows = "".join(
        f'<tr><td><code>{_esc(entry.get("command") or " ".join(str(x) for x in entry.get("argv", [])))}</code></td><td>{_esc(str(entry.get("exit", entry.get("exit_code", "—"))))}</td><td>{_esc(str(entry.get("duration", entry.get("duration_seconds", "—"))))}</td></tr>'
        for entry in command_entries[:150]
    )
    duration = "—"
    if job.started_at and job.finished_at:
        duration = f"{(job.finished_at - job.started_at).total_seconds():.1f}s"

    raw_count = len(findings) if raw_finding_count is None else raw_finding_count
    duplicate_count = max(0, raw_count - (unique_group_count if unique_group_count is not None else len(findings)))
    info_findings = info_findings or []
    quality_summary = quality_summary or summarize_evidence_quality(findings)
    quality_grades = quality_summary["by_grade"]
    false_positive_summary = false_positive_summary or summarize_false_positive_risk(findings)
    fp_counts = false_positive_summary["by_review_band"]

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1"/>
<title>Faedra Pro Report — {_esc(job.target)}</title>
<style>
  :root {{ --bg:#0b0d12; --panel:#12151c; --border:#1e2430; --text:#e8eaed; --muted:#8b93a7; --accent:#6c5ce7; }}
  * {{ box-sizing:border-box; margin:0; padding:0; }}
  body {{ font-family:"Segoe UI",system-ui,sans-serif; background:var(--bg); color:var(--text); line-height:1.5; padding:2rem; }}
  .container {{ max-width:1200px; margin:0 auto; }}
  header {{ border:1px solid var(--border); background:linear-gradient(135deg,#141824,#0f1118); border-radius:12px; padding:1.75rem 2rem; margin-bottom:1.5rem; }}
  h1 {{ font-size:1.6rem; }} h1 span {{ color:var(--accent); }}
  .meta {{ color:var(--muted); margin-top:0.6rem; font-size:0.92rem; }}
  .meta strong {{ color:var(--text); }}
  .badges {{ margin-top:1rem; display:flex; flex-wrap:wrap; gap:0.4rem; }}
  .badge {{ display:inline-block; padding:0.25rem 0.65rem; border-radius:999px; font-size:0.75rem; font-weight:600; color:#111; }}
  section {{ background:var(--panel); border:1px solid var(--border); border-radius:12px; padding:1.25rem 1.5rem; margin-bottom:1.25rem; }}
  h2 {{ font-size:1.05rem; margin-bottom:1rem; padding-bottom:0.5rem; border-bottom:1px solid var(--border); color:#c5c9d4; }}
  table {{ width:100%; border-collapse:collapse; font-size:0.88rem; }}
  th,td {{ text-align:left; padding:0.55rem 0.65rem; border-bottom:1px solid var(--border); vertical-align:top; }}
  th {{ color:var(--muted); font-weight:600; font-size:0.78rem; text-transform:uppercase; letter-spacing:0.04em; }}
  tr:hover td {{ background:rgba(255,255,255,0.02); }}
  .sev {{ display:inline-block; padding:0.15rem 0.45rem; border-radius:4px; font-size:0.7rem; font-weight:700; color:#111; }}
  .muted {{ color:var(--muted); }} .desc {{ max-width:340px; }}
  .ok {{ color:#30d158; font-weight:600; }} .fail {{ color:#ff453a; font-weight:600; }}
  footer {{ text-align:center; color:var(--muted); font-size:0.8rem; margin-top:2rem; padding-top:1rem; }}
  .stat-grid {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(140px,1fr)); gap:0.75rem; }}
  .stat {{ background:#0e1118; border:1px solid var(--border); border-radius:8px; padding:0.85rem 1rem; }}
  .stat .n {{ font-size:1.4rem; font-weight:700; }} .stat .l {{ color:var(--muted); font-size:0.75rem; margin-top:0.15rem; }}
</style>
</head>
<body>
<div class="container">
  <header>
    <h1><span>FAEDRA</span> PRO — Security Report</h1>
    <div class="meta">
      <strong>Target:</strong> {_esc(job.target)} &nbsp;·&nbsp;
      <strong>Profile:</strong> {_esc(job.profile)} &nbsp;·&nbsp;
      <strong>Scope:</strong> {_esc(job.scope_summary.get('name', 'Single target'))} &nbsp;·&nbsp;
      <strong>Operator:</strong> {_esc(job.operator)} &nbsp;·&nbsp;
      <strong>Duration:</strong> {_esc(duration)} &nbsp;·&nbsp;
      <strong>Date:</strong> {_esc(job.finished_at or job.created_at)}
    </div>
    <div class="badges">{sev_badges or '<span class="badge" style="background:#8e8e93">No findings</span>'}</div>
  </header>
  <section>
    <h2>Executive Summary</h2>
    <div class="stat-grid">
      <div class="stat"><div class="n">{raw_count}</div><div class="l">Raw observations</div></div>
      <div class="stat"><div class="n">{len(findings)}</div><div class="l">LOW / MEDIUM / HIGH / CRITICAL finding candidates</div></div>
      <div class="stat"><div class="n">{len(info_findings)}</div><div class="l">INFO indicators (not report-ready)</div></div>
      <div class="stat"><div class="n">{duplicate_count}</div><div class="l">Grouped duplicates</div></div>
      <div class="stat"><div class="n">{len(seen)}</div><div class="l">Unique Assets</div></div>
      <div class="stat"><div class="n">{len(job.results)}</div><div class="l">Modules Run</div></div>
      <div class="stat"><div class="n">{sev_counts.get("critical",0)+sev_counts.get("high",0)}</div><div class="l">Critical + High</div></div>
    </div>
  </section>
  <section>
    <h2>Evidence Quality — record completeness, not exploitability</h2>
    <div class="stat-grid">
      <div class="stat"><div class="n">{quality_grades["strong_record"]}</div><div class="l">Strong records</div></div>
      <div class="stat"><div class="n">{quality_grades["reviewable"]}</div><div class="l">Reviewable records</div></div>
      <div class="stat"><div class="n">{quality_grades["incomplete"]}</div><div class="l">Incomplete records</div></div>
      <div class="stat"><div class="n">{quality_summary["average_score"]}</div><div class="l">Average completeness score</div></div>
    </div>
    <p class="muted">Completeness scores do not prove vulnerability, impact, source authenticity, or exploitability. Finding status and severity are not modified.</p>
  </section>
  <section>
    <h2>False-Positive Triage — manual review signals only</h2>
    <div class="stat-grid">
      <div class="stat"><div class="n">{fp_counts["high_review_priority"]}</div><div class="l">High review priority</div></div>
      <div class="stat"><div class="n">{fp_counts["review"]}</div><div class="l">Review</div></div>
      <div class="stat"><div class="n">{fp_counts["low_signal"]}</div><div class="l">Low signal</div></div>
    </div>
    <p class="muted">These signals do not prove a false positive. No finding is auto-dismissed, downgraded, or confirmed; human review is required.</p>
  </section>
  <section>
    <h2>Actionable Findings — confirmed HIGH / CRITICAL only</h2>
    <table>
      <thead><tr><th>Severity</th><th>Finding</th><th>Asset</th></tr></thead>
      <tbody>{''.join(f'<tr><td>{_esc(f.severity.value.upper())}</td><td>{_esc(f.title)}</td><td>{_esc(f.asset)}</td></tr>' for f in findings if f.status.value == "confirmed" and f.severity in (Severity.HIGH, Severity.CRITICAL)) or '<tr><td colspan="3" class="muted">No confirmed HIGH / CRITICAL findings. Unverified observations are not promoted.</td></tr>'}</tbody>
    </table>
  </section>
  <section>
    <h2>Modules</h2>
    <table>
      <thead><tr><th>Module</th><th>Status</th><th>Assets</th><th>Findings</th><th>Time</th></tr></thead>
      <tbody>{''.join(modules_rows) or '<tr><td colspan="5" class="muted">No modules</td></tr>'}</tbody>
    </table>
  </section>
  <section>
    <h2>Recon / Inventory Observations</h2>
    <p class="muted">Observations such as newly discovered assets, technology fingerprints, and port changes are not counted as vulnerability findings.</p>
    <ul>{''.join(f'<li><strong>{_esc(str(obs.get("type", "observation")))}</strong> — {_esc(str(obs.get("message", obs.get("detail", ""))))} <span class="muted">({_esc(str(obs.get("count", "")))})</span></li>' for r in job.results for obs in (r.raw.get("observations", []) if isinstance(r.raw, dict) else [])[:200]) or '<li class="muted">No separate observations recorded.</li>'}</ul>
  </section>
  <section>
    <h2>Used Commands ({len(command_entries)})</h2>
    <p class="muted">Recorded external argv, exit status, and duration. Secret-bearing arguments are redacted; verify command context before reproducing.</p>
    <table><thead><tr><th>Command</th><th>Exit</th><th>Duration (s)</th></tr></thead>
    <tbody>{command_rows or '<tr><td colspan="3" class="muted">No external commands recorded.</td></tr>'}</tbody></table>
  </section>
  <section>
    <h2>INFO / UNKNOWN Indicators — not report-ready vulnerabilities ({len(info_findings)})</h2>
    <p class="muted">INFO/UNKNOWN records are separated from LOW/MEDIUM/HIGH/CRITICAL finding candidates. Validate impact and evidence manually; do not submit these as vulnerabilities without demonstrated security impact.</p>
    <table><thead><tr><th>Status</th><th>Indicator</th><th>Asset</th><th>Description</th></tr></thead>
    <tbody>{''.join(f'<tr><td>{_esc(f.status.value.upper())}</td><td>{_esc(f.title)}</td><td>{_esc(f.asset)}</td><td>{_esc((f.description or "")[:180])}</td></tr>' for f in info_findings[:150]) or '<tr><td colspan="4" class="muted">No INFO indicators.</td></tr>'}</tbody></table>
  </section>
  <section>
    <h2>LOW / MEDIUM / HIGH / CRITICAL Finding Candidates ({len(findings)} unique; {raw_count} raw observations)</h2>
    <table>
      <thead><tr><th>#</th><th>Severity</th><th>Status</th><th>Title</th><th>Asset</th><th>Source modules</th><th>Observations</th><th>Description</th></tr></thead>
      <tbody>{''.join(findings_rows) or '<tr><td colspan="8" class="muted">No findings</td></tr>'}</tbody>
    </table>
  </section>
  <section>
    <h2>Assets ({len(seen)})</h2>
    <table>
      <thead><tr><th>Value</th><th>Type</th><th>Alive</th><th>Source</th><th>Technologies</th></tr></thead>
      <tbody>{''.join(asset_rows) or '<tr><td colspan="5" class="muted">No assets</td></tr>'}</tbody>
    </table>
  </section>
  <footer>
    Generated by <strong>Faedra Pro</strong> — Author: Uras AKAS | urasakas.com<br/>
    Authorized use only. This report is confidential.
  </footer>
</div>
</body>
</html>
"""


def generate_markdown_report(job: ScanJob, output_dir: str | Path = "data/reports", platform: str = "hackerone") -> Path:
    """Export correlated findings as a human-reviewable platform Markdown draft."""
    from core.evidence import render_hackerone_markdown
    output_dir = Path(output_dir); output_dir.mkdir(parents=True, exist_ok=True)
    findings = [finding for result in job.results for finding in result.findings]
    groups = correlate_findings(findings)
    unique = [group["representative"] for group in groups]
    report_candidates = [finding for finding in unique if finding.severity in (Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL)]
    info_indicators = [finding for finding in unique if finding.severity in (Severity.INFO, Severity.UNKNOWN)]
    sections = [f"# Faedra Security Assessment — {job.target}", f"\nProfile: {job.profile} | Platform template: {platform}",
                "\n> Draft only. Validate authorization, evidence, impact, and duplicate status before submission.",
                "\n## LOW / MEDIUM / HIGH / CRITICAL Finding Candidates"]
    if report_candidates:
        sections.extend(render_hackerone_markdown(finding) for finding in report_candidates)
    else:
        sections.append("No LOW / MEDIUM / HIGH / CRITICAL finding candidates recorded.")
    sections.append("\n## Informational Indicators (do not submit without demonstrated impact)")
    sections.extend(f"- **{finding.title}** — {finding.asset}: {finding.description[:300]}" for finding in info_indicators)
    path = output_dir / ("faedra_" + "".join(c if c.isalnum() or c in "-_." else "_" for c in job.target)[:60] + "_" + utc_now().strftime("%Y%m%d_%H%M%S") + ".md")
    path.write_text("\n\n---\n\n".join(sections), encoding="utf-8")
    return path
