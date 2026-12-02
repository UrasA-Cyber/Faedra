"""Template-based HTML report rendering from supplied data; escapes all dynamic text."""
from __future__ import annotations
import html
from datetime import datetime, timezone



def render_html_report(title: str, summary: dict, findings: list[dict]) -> str:
    esc = lambda value: html.escape(str(value), quote=True)
    counts = summary.get("counts", {})
    rows = []
    for finding in findings:
        rows.append("<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>".format(
            esc(finding.get("title", "Untitled")), esc(finding.get("severity", "unknown")),
            esc(finding.get("status", "unverified")), esc(finding.get("asset", ""))))
    rows_html = "".join(rows) or "<tr><td colspan='4'>No findings supplied</td></tr>"
    count_items = "".join(f"<li>{esc(k)}: {esc(v)}</li>" for k, v in sorted(counts.items()))
    return """<!doctype html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>
<title>{title}</title><style>body{{font:15px system-ui;max-width:1100px;margin:32px auto;padding:0 16px;color:#172033}}table{{border-collapse:collapse;width:100%}}th,td{{border:1px solid #d9dee8;padding:8px;text-align:left}}th{{background:#f2f5f9}}.muted{{color:#596579}}</style></head><body>
<h1>{title}</h1><p class='muted'>Generated {generated} · Data is based only on records provided to Faedra.</p><h2>Summary</h2><ul>{counts}</ul><h2>Findings</h2><table><thead><tr><th>Title</th><th>Severity</th><th>Status</th><th>Asset</th></tr></thead><tbody>{rows}</tbody></table></body></html>""".format(title=esc(title), generated=esc(datetime.now(timezone.utc).isoformat()), counts=count_items, rows=rows_html)
