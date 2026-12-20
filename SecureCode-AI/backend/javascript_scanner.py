"""Conservative line-oriented JavaScript/Node.js security checks."""
import re

RULES = [
    ('JS001', 'Possible SQL injection', 'High', 'CWE-89',
     re.compile(r'\b(?:query|execute|executeSql)\s*\([^\n]*(?:\+\s*[A-Za-z_$]|\$\{)', re.I),
     'A database query may include values interpolated directly into SQL.',
     'Use parameterized queries supported by the database driver.'),
    ('JS002', 'Dynamic code evaluation', 'High', 'CWE-95',
     re.compile(r'\b(?:eval\s*\(|new\s+Function\s*\()', re.I),
     'Dynamic string evaluation can execute attacker-controlled JavaScript.',
     'Replace dynamic evaluation with explicit logic and parse data using JSON.parse where appropriate.'),
    ('JS003', 'Possible command injection', 'High', 'CWE-78',
     re.compile(r'\b(?:exec|execSync|spawn|spawnSync)\s*\([^\n]*(?:\+\s*[A-Za-z_$]|\$\{)', re.I),
     'A child-process command may be built from untrusted or dynamic input.',
     'Prefer spawn with a fixed executable and separate validated arguments; avoid shell mode.'),
    ('JS004', 'Hardcoded credential or secret', 'High', 'CWE-798',
    re.compile(r'\b(?:password|passwd|secret|api[_-]?(?:key|secret)|token)\w*\s*[:=]\s*["\'][^"\'\r\n]{4,}["\']', re.I),
     'A credential-like value appears to be embedded in source.',
     'Load secrets from a protected environment or secrets manager and rotate exposed credentials.'),
    ('JS005', 'Disabled TLS certificate validation', 'High', 'CWE-295',
     re.compile(r'\brejectUnauthorized\s*:\s*false\b', re.I),
     'Disabling certificate verification can expose HTTPS connections to man-in-the-middle attacks.',
     'Keep certificate validation enabled and configure the expected certificate authority.'),
    ('JS006', 'Weak cryptographic hash', 'Medium', 'CWE-327',
     re.compile(r'\bcreateHash\s*\(\s*["\'](?:md5|sha-?1)["\']', re.I),
     'MD5 and SHA-1 are unsuitable for modern collision-resistant security uses.',
     'Use SHA-256 or stronger for integrity; use a dedicated password-hashing algorithm for passwords.'),
    ('JS007', 'Potential DOM cross-site scripting', 'High', 'CWE-79',
     re.compile(r'\.innerHTML\s*=\s*(?!["\'][^"\']*["\']\s*;)[^;\n]*(?:\+|\$\{)'),
     'Assigning dynamic data to innerHTML may interpret untrusted content as markup.',
     'Use textContent for text or sanitize HTML with a vetted allowlist-based sanitizer.'),
]


def scan_code(source_code):
    findings = []
    for number, line in enumerate(source_code.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith('//') or stripped.startswith('*'):
            continue
        for rule_id, title, severity, cwe_id, pattern, why, fix in RULES:
            if pattern.search(line):
                findings.append({
                    'rule_id': rule_id,
                    'title': title,
                    'language': 'javascript',
                    'severity': severity,
                    'cwe_id': cwe_id,
                    'line': number,
                    'code': line.rstrip(),
                    'why': why,
                    'fix': fix,
                    'source': 'static',
                })
    return findings
