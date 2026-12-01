# Uras AKAS | urasakas.com
"""Transparent quality score for stored Faedra scan results; not a target security score."""
from typing import Any, Iterable

def calculate_trust(records: Iterable[dict[str, Any]]) -> dict[str, Any]:
    rows=list(records); completed=[r for r in rows if r.get('status')=='completed']
    findings=[]; errors=0; modules=0; with_evidence=0; verified=0
    for record in completed:
        for module in (record.get('result') or {}).get('results',[]) or []:
            if not isinstance(module,dict): continue
            modules+=1; errors+=len(module.get('errors',[]) or [])
            for finding in module.get('findings',[]) or []:
                if not isinstance(finding,dict): continue
                findings.append(finding)
                with_evidence+=bool(finding.get('evidence'))
                verified+=str(finding.get('status','')).lower() in {'verified','confirmed'}
    evidence_ratio=with_evidence/len(findings) if findings else 1.0
    verification_ratio=verified/len(findings) if findings else 1.0
    module_health=max(0.0,1.0-errors/max(1,modules))
    coverage=min(1.0,modules/max(1,len(completed)*3)) if completed else 0.0
    score=round(100*(.40*evidence_ratio+.30*module_health+.20*verification_ratio+.10*coverage),1) if completed and modules else 0.0
    return {'score':score,'label':'pipeline_quality_not_security_posture' if modules else 'insufficient_scan_module_data','completed_scans':len(completed),'modules_observed':modules,'findings':len(findings),'findings_with_evidence':with_evidence,'verified_findings':verified,'module_errors':errors,'components':{'evidence_ratio':round(evidence_ratio,3),'module_health':round(module_health,3),'verification_ratio':round(verification_ratio,3),'coverage_proxy':round(coverage,3)},'limitations':['Measures stored scan-pipeline evidence quality, not whether a target is secure.','No findings does not imply absence of vulnerabilities.','Coverage proxy is not a formal test-coverage metric.']}
