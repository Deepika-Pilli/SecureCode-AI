"""Internal heuristic scan scoring. This is not a CVSS score or exploitability estimate."""
from backend.classification import SEVERITY_LEVELS, SEVERITY_WEIGHT

RISK_THRESHOLDS = (
    (60, 'Critical'),
    (25, 'High'),
    (10, 'Medium'),
    (1, 'Low'),
    (0, 'Informational'),
)


def _finding_identity(finding):
    """Stable identity used to prevent repeated records inflating risk totals."""
    return (
        finding.get('source', 'static'),
        finding.get('language', ''),
        finding.get('rule_id', ''),
        finding.get('cwe_id', ''),
        finding.get('line'),
        finding.get('code', ''),
    )


def unique_static_findings(findings):
    unique = []
    seen = set()
    for finding in findings:
        if finding.get('source', 'static') != 'static':
            continue
        identity = _finding_identity(finding)
        if identity not in seen:
            seen.add(identity)
            unique.append(finding)
    return unique


def risk_level_for_score(score):
    for threshold, level in RISK_THRESHOLDS:
        if score >= threshold:
            return level
    return 'Informational'


def calculate_risk(findings):
    """Calculate an additive 0–100 heuristic from unique static findings only."""
    static_findings = unique_static_findings(findings)
    distribution = {severity: 0 for severity in SEVERITY_LEVELS}
    for finding in static_findings:
        severity = finding.get('severity')
        if severity not in distribution:
            severity = 'Informational'
        distribution[severity] += 1

    score = min(100, sum(
        SEVERITY_WEIGHT.get(finding.get('severity'), 0)
        for finding in static_findings
    ))
    return {
        'score': score,
        'level': risk_level_for_score(score),
        'distribution': distribution,
        'finding_count': len(static_findings),
        'label': 'Internal heuristic · not CVSS',
    }
