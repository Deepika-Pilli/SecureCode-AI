"""Central CWE metadata, severity normalization, and static finding classification."""

SEVERITY_LEVELS = ('Critical', 'High', 'Medium', 'Low', 'Informational')
SEVERITY_WEIGHT = {
    'Critical': 60,
    'High': 25,
    'Medium': 10,
    'Low': 2,
    'Informational': 0,
}

CWE_METADATA = {
    'CWE-22': {'name': 'Path Traversal', 'severity': 'High'},
    'CWE-78': {'name': 'OS Command Injection', 'severity': 'High'},
    'CWE-79': {'name': 'Cross-Site Scripting (XSS)', 'severity': 'High'},
    'CWE-89': {'name': 'SQL Injection', 'severity': 'High'},
    'CWE-95': {'name': 'Eval Injection', 'severity': 'High'},
    'CWE-295': {'name': 'Improper Certificate Validation', 'severity': 'High'},
    'CWE-327': {'name': 'Use of a Broken or Risky Cryptographic Algorithm', 'severity': 'Medium'},
    'CWE-489': {'name': 'Active Debug Code', 'severity': 'Low'},
    'CWE-502': {'name': 'Deserialization of Untrusted Data', 'severity': 'High'},
    'CWE-798': {'name': 'Hard-coded Credentials', 'severity': 'High'},
    'CWE-693': {'name': 'Protection Mechanism Failure', 'severity': 'Informational'},
}

RULE_CWE_BY_LANGUAGE = {
    'python': {
        'SC001': 'CWE-89', 'SC002': 'CWE-798', 'SC003': 'CWE-95',
        'SC004': 'CWE-95', 'SC005': 'CWE-327', 'SC006': 'CWE-295',
        'SC007': 'CWE-502', 'SC008': 'CWE-489', 'SC009': 'CWE-78',
        'SC010': 'CWE-22',
    },
    'java': {
        'JAVA001': 'CWE-89', 'JAVA002': 'CWE-78', 'JAVA003': 'CWE-798',
        'JAVA004': 'CWE-502', 'JAVA005': 'CWE-295', 'JAVA006': 'CWE-327',
    },
    'javascript': {
        'JS001': 'CWE-89', 'JS002': 'CWE-95', 'JS003': 'CWE-78',
        'JS004': 'CWE-798', 'JS005': 'CWE-295', 'JS006': 'CWE-327',
        'JS007': 'CWE-79',
    },
}


def classify_finding(finding, language=None):
    """Return a copy enriched with centralized CWE metadata and valid severity."""
    result = dict(finding)
    language = (language or result.get('language') or 'python').lower()
    rule_id = result.get('rule_id') or result.get('id', 'UNKNOWN')
    cwe_id = result.get('cwe_id') or RULE_CWE_BY_LANGUAGE.get(language, {}).get(rule_id, 'CWE-693')
    metadata = CWE_METADATA.get(cwe_id)
    severity = result.get('severity')
    if severity not in SEVERITY_LEVELS:
        severity = metadata['severity'] if metadata else 'Informational'
    result.update({
        'rule_id': rule_id,
        'language': language,
        'severity': severity,
        'cwe_id': cwe_id,
        'cwe_name': metadata['name'] if metadata else 'Unknown CWE',
        'source': result.get('source', 'static'),
    })
    return result
