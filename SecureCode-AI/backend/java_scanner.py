"""Conservative line-oriented Java security checks; source is never executed."""
import re

RULES = [
    ('JAVA001', 'Possible SQL injection', 'High', 'CWE-89',
     re.compile(r'\b(?:executeQuery|executeUpdate|execute|prepareStatement)\s*\([^\n]*(?:\+\s*[A-Za-z_$]|String\.format\s*\()', re.I),
     'SQL passed to a database call may be assembled with dynamic input.',
     'Use PreparedStatement placeholders and bind values separately.'),
    ('JAVA002', 'Possible command injection', 'High', 'CWE-78',
     re.compile(r'\bRuntime\s*\.\s*getRuntime\s*\(\s*\)\s*\.\s*exec\s*\([^\n]*(?:\+|format\s*\()', re.I),
     'A process command may include dynamically constructed input.',
     'Avoid shell command construction; use a fixed executable and argument array with validated values.'),
    ('JAVA003', 'Hardcoded credential or secret', 'High', 'CWE-798',
     re.compile(r'\b(?:password|passwd|secret|api[_-]?key|token)\w*\s*=\s*"[^"\r\n]{4,}"', re.I),
     'A credential-like value appears to be embedded in source.',
     'Load secrets from a protected environment or secrets manager and rotate exposed credentials.'),
    ('JAVA004', 'Unsafe Java deserialization', 'High', 'CWE-502',
     re.compile(r'\bObjectInputStream\b[^\n]*|\.\s*readObject\s*\('),
     'Java object deserialization can instantiate attacker-controlled object graphs when input is untrusted.',
     'Avoid deserializing untrusted Java objects; use a constrained data format and strict type allowlists.'),
    ('JAVA005', 'Disabled TLS certificate validation', 'High', 'CWE-295',
     re.compile(r'\b(?:TrustAll|ALLOW_ALL_HOSTNAME_VERIFIER|setHostnameVerifier\s*\([^\n]*ALLOW_ALL)', re.I),
     'A trust-all certificate or hostname configuration can enable man-in-the-middle attacks.',
     'Use the platform trust store and normal hostname verification.'),
    ('JAVA006', 'Weak cryptographic hash', 'Medium', 'CWE-327',
     re.compile(r'\bMessageDigest\s*\.\s*getInstance\s*\(\s*"(?:MD5|SHA-?1)"', re.I),
     'MD5 and SHA-1 are unsuitable for modern collision-resistant security uses.',
     'Use SHA-256 or stronger for integrity; use a dedicated password-hashing algorithm for passwords.'),
]


SQL_ASSIGNMENT = re.compile(
    r'\b(?:String\s+)?([A-Za-z_$][\w$]*)\s*=\s*(.*)', re.I
)
SQL_CONCAT = re.compile(
    r'"(?:\\.|[^"\\])*\b(?:SELECT|INSERT\s+INTO|UPDATE\s+\w+|DELETE\s+FROM|WHERE)\b(?:\\.|[^"\\])*"\s*\+\s*[A-Za-z_$][\w$]*',
    re.I,
)
SQL_CONTINUATION = re.compile(r'^\s*\+\s*[A-Za-z_$][\w$]*')
STATEMENT_DECLARATION = re.compile(
    r'\bStatement\s+([A-Za-z_$][\w$]*)\s*=\s*[^;]*\bcreateStatement\s*\(', re.I
)
STATEMENT_EXECUTION = re.compile(
    r'\b([A-Za-z_$][\w$]*)\s*\.\s*(?:executeQuery|executeUpdate|execute)\s*\(\s*([A-Za-z_$][\w$]*)\s*\)',
    re.I,
)
SQL_MUTATION = re.compile(r'\b([A-Za-z_$][\w$]*)\s*\+=\s*(.+)')
SQL_KEYWORDS = re.compile(r'\b(?:SELECT|INSERT\s+INTO|UPDATE\s+\w+|DELETE\s+FROM|WHERE)\b', re.I)


def _unsafe_statement_executions(source_code):
    """Find Statement sinks that consume SQL variables built by concatenation.

    This is deliberately a small, name-based intra-file heuristic, not Java
    parsing or full data-flow analysis.
    """
    lines = source_code.splitlines()
    unsafe_sql = set()
    statement_names = set()
    result = []
    continuation_target = None

    for number, line in enumerate(lines, start=1):
        code = line.split('//', 1)[0]
        if not code.strip() or code.lstrip().startswith('*'):
            continue

        statement_match = STATEMENT_DECLARATION.search(code)
        if statement_match:
            statement_names.add(statement_match.group(1))

        assignment = SQL_ASSIGNMENT.search(code)
        if assignment:
            variable, expression = assignment.groups()
            if SQL_KEYWORDS.search(expression):
                continuation_target = variable if expression.rstrip().endswith('+') else None
                if SQL_CONCAT.search(expression):
                    unsafe_sql.add(variable)
                else:
                    unsafe_sql.discard(variable)
        elif continuation_target:
            if SQL_CONTINUATION.search(code):
                unsafe_sql.add(continuation_target)
                continuation_target = None
            elif code.strip() and not code.lstrip().startswith('"'):
                continuation_target = None

        mutation = SQL_MUTATION.search(code)
        if mutation and mutation.group(1) in unsafe_sql and re.search(r'\b[A-Za-z_$][\w$]*\b', mutation.group(2)):
            unsafe_sql.add(mutation.group(1))

        execution = STATEMENT_EXECUTION.search(code)
        if execution:
            receiver, sql_variable = execution.groups()
            if receiver in statement_names and sql_variable in unsafe_sql:
                result.append({
                    'rule_id': 'JAVA001',
                    'title': 'Possible SQL injection',
                    'severity': 'High',
                    'cwe_id': 'CWE-89',
                    'line': number,
                    'code': line.rstrip(),
                    'why': (
                        f"SQL variable '{sql_variable}' is constructed with string concatenation "
                        'and passed to a JDBC Statement execution method; input values can alter the query.'
                    ),
                    'fix': (
                        'Use a PreparedStatement with ? placeholders and bind values separately; '
                        'do not concatenate untrusted input into SQL.'
                    ),
                })
    return result


def scan_code(source_code):
    findings = []
    unsafe_statement_findings = _unsafe_statement_executions(source_code)
    unsafe_statement_lines = {finding['line'] for finding in unsafe_statement_findings}
    for number, line in enumerate(source_code.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith('//') or stripped.startswith('*'):
            continue
        for rule_id, title, severity, cwe_id, pattern, why, fix in RULES:
            if rule_id == 'JAVA001' and number in unsafe_statement_lines:
                continue
            if pattern.search(line):
                findings.append({
                    'rule_id': rule_id,
                    'title': title,
                    'language': 'java',
                    'severity': severity,
                    'cwe_id': cwe_id,
                    'line': number,
                    'code': line.rstrip(),
                    'why': why,
                    'fix': fix,
                    'source': 'static',
                })
    for finding in unsafe_statement_findings:
        finding.update({'language': 'java', 'source': 'static'})
        findings.append(finding)
    return findings
