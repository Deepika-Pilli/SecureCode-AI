"""Shared finding normalization backed by centralized CWE classification."""
from backend.classification import RULE_CWE_BY_LANGUAGE, classify_finding

PYTHON_CWE_BY_RULE = RULE_CWE_BY_LANGUAGE['python']


def normalize_finding(finding, language):
    """Return the stable finding schema while preserving scanner-provided text."""
    result = classify_finding(finding, language)
    result.setdefault('title', 'Security observation')
    result.setdefault('line', None)
    result.setdefault('code', '')
    result.setdefault('why', '')
    result.setdefault('fix', '')
    return result


def normalize_findings(findings, language):
    return [normalize_finding(finding, language) for finding in findings]
