"""Starter rule-based scanner. Findings are indicators, not proof of exploitability."""
import re

RULES = [
    {
        'id': 'SC001', 'title': 'Possible SQL injection', 'severity': 'High',
        'pattern': re.compile(r'(execute|executemany)\s*\([^\n]*(%s|\+\s*[A-Za-z_]|\.format\s*\(|f["\'])|\b(query|sql)\s*=\s*[^\n]*(\+\s*[A-Za-z_]|\.format\s*\(|f["\'])', re.I),
        'why': 'SQL statements may be built using string formatting or concatenation with variable input. This can allow untrusted input to change the query.',
        'fix': 'Use parameterized queries. Pass values separately to the database driver instead of concatenating them into SQL.'
    },
    {
        'id': 'SC002', 'title': 'Hardcoded password or secret', 'severity': 'High',
        'pattern': re.compile(r'\b(password|passwd|secret|api_key|token)\s*=\s*["\'][^"\']{3,}["\']', re.I),
        'why': 'A credential appears to be stored directly in source code. It may be exposed through source control, logs, or shared files.',
        'fix': 'Load secrets from environment variables or a secrets manager. Rotate any real credential that was committed.'
    },
    {
        'id': 'SC003', 'title': 'Use of eval()', 'severity': 'High',
        'pattern': re.compile(r'\beval\s*\('),
        'why': 'eval() executes a string as Python code. If the string contains untrusted input, an attacker may execute arbitrary code.',
        'fix': 'Avoid eval(). Parse the expected input format with safer functions such as json.loads() or ast.literal_eval() where appropriate.'
    },
    {
        'id': 'SC004', 'title': 'Use of exec()', 'severity': 'High',
        'pattern': re.compile(r'\bexec\s*\('),
        'why': 'exec() executes dynamically supplied Python statements and can lead to arbitrary code execution when input is untrusted.',
        'fix': 'Avoid exec() for user-controlled data. Replace it with explicit functions or a constrained parser.'
    },
    {
        'id': 'SC005', 'title': 'Weak hash algorithm (MD5/SHA1)', 'severity': 'Medium',
        'pattern': re.compile(r'\b(md5|sha1)\s*\(' , re.I),
        'why': 'MD5 and SHA-1 are not suitable for modern collision-resistant security uses.',
        'fix': 'For password storage, use a password-hashing algorithm such as Argon2, scrypt, or bcrypt. For integrity use-cases, choose SHA-256 or stronger as appropriate.'
    },
    {
        'id': 'SC006', 'title': 'Disabled TLS certificate verification', 'severity': 'High',
        'pattern': re.compile(r'verify\s*=\s*False'),
        'why': 'Disabling certificate verification can make HTTPS connections vulnerable to man-in-the-middle attacks.',
        'fix': 'Keep certificate verification enabled and configure a trusted CA bundle if required.'
    },
    {
        'id': 'SC007', 'title': 'Potentially unsafe pickle deserialization', 'severity': 'High',
        'pattern': re.compile(r'pickle\.(load|loads)\s*\('),
        'why': 'Unpickling data from an untrusted source can execute attacker-controlled code.',
        'fix': 'Do not unpickle untrusted data. Prefer a data-only format such as JSON and validate its schema.'
    },
    {
        'id': 'SC008', 'title': 'Debug mode enabled', 'severity': 'Low',
        'pattern': re.compile(r'\bdebug\s*=\s*True\b'),
        'why': 'Debug mode can expose diagnostic details and should not be enabled in production.',
        'fix': 'Disable debug mode in production and configure logging without exposing sensitive details.'
    },
    {
        'id': 'SC009', 'title': 'Possible OS command injection', 'severity': 'High',
        'pattern': re.compile(
            r'\bos\s*\.\s*system\s*\([^\n]*(?:\+\s*[A-Za-z_]|%\s*[A-Za-z_(]|f["\'])'
            r'|\bsubprocess\s*\.\s*(?:run|call|Popen|check_call|check_output)\s*\('
            r'[^\n]*(?:\+\s*[A-Za-z_]|%\s*[A-Za-z_(]|f["\'])[^\n]*shell\s*=\s*True', re.I),
        'why': 'A shell command may include dynamically constructed or untrusted input.',
        'fix': 'Avoid shell command strings. Pass a fixed executable and argument list to subprocess with shell=False, and validate arguments.'
    },
]

UNTRUSTED_PATH_SOURCE = re.compile(
    r'\brequest\s*\.\s*(?:args|form|values|json)\b|\binput\s*\(', re.I
)
PATH_ASSIGNMENT = re.compile(r'^\s*([A-Za-z_]\w*)\s*=\s*(.*)$')
PATH_SINK = re.compile(r'\b(?:open|Path)\s*\(|\b[A-Za-z_]\w*\.open\s*\(')
PATH_SANITIZER = re.compile(r'\bsecure_filename\s*\(')


def _untrusted_path_findings(source_code):
    """Detect obvious request/input values reaching file-opening path sinks."""
    tainted = set()
    findings = []
    for line_number, line in enumerate(source_code.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith('#'):
            continue

        assignment = PATH_ASSIGNMENT.match(line)
        if assignment:
            variable, expression = assignment.groups()
            if PATH_SANITIZER.search(expression):
                tainted.discard(variable)
            elif UNTRUSTED_PATH_SOURCE.search(expression) or any(
                re.search(rf'\b{re.escape(name)}\b', expression) for name in tainted
            ):
                tainted.add(variable)
            else:
                tainted.discard(variable)

        if PATH_SINK.search(line) and (
            UNTRUSTED_PATH_SOURCE.search(line)
            or any(re.search(rf'\b{re.escape(name)}\b', line) for name in tainted)
        ):
            findings.append({
                'rule_id': 'SC010',
                'title': 'Potential path traversal',
                'severity': 'High',
                'line': line_number,
                'code': line.rstrip(),
                'why': 'A file path appears to include request-controlled or otherwise untrusted input without an evident path constraint.',
                'fix': 'Resolve paths against an allowed base directory, reject traversal outside it, and validate the filename before opening the file.',
            })
    return findings


def _is_parameterized_sql_call(line):
    """Recognize common DB-API placeholder calls with a separate params argument."""
    return bool(re.search(
        r'\b(?:execute|executemany)\s*\(\s*["\'][^"\']*%(?:s|\([^)]+\)s)[^"\']*["\']\s*,\s*(?:\(|\[|[A-Za-z_]\w*)',
        line,
        re.I,
    ))


def scan_code(source_code: str):
    findings = []
    path_findings = _untrusted_path_findings(source_code)
    for line_number, line in enumerate(source_code.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith('#'):
            continue
        for rule in RULES:
            if rule['id'] == 'SC001' and _is_parameterized_sql_call(line):
                continue
            if rule['pattern'].search(line):
                findings.append({
                    'rule_id': rule['id'], 'title': rule['title'], 'severity': rule['severity'],
                    'line': line_number, 'code': line.rstrip(), 'why': rule['why'], 'fix': rule['fix']
                })
    findings.extend(path_findings)
    return findings
