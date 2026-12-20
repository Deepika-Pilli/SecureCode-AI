import io
import sqlite3
import tempfile
import unittest
from contextlib import closing
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import Mock, patch

import app as app_module
from backend.java_scanner import scan_code as scan_java
from backend.javascript_scanner import scan_code as scan_javascript
from backend.language_detection import detect_language, language_from_extension
from backend.scan_result import normalize_findings
from backend.scanner import scan_code as scan_python
from test_support import authenticate_test_client, create_test_user


class LanguageDetectionTests(unittest.TestCase):
    def test_supported_extensions(self):
        expected = {
            'sample.py': 'python', 'Main.java': 'java', 'app.js': 'javascript',
            'server.mjs': 'javascript', 'tool.cjs': 'javascript',
        }
        for filename, language in expected.items():
            with self.subTest(filename=filename):
                self.assertEqual(language_from_extension(filename), language)
                self.assertEqual(detect_language('', filename, 'auto'), language)

    def test_source_detection_and_ambiguous_source(self):
        self.assertEqual(detect_language('def run():\n    return None', selected='auto'), 'python')
        self.assertEqual(detect_language('import java.util.List;\npublic class Main {}', selected='auto'), 'java')
        self.assertEqual(detect_language('const run = () => console.log("ok");', selected='auto'), 'javascript')
        self.assertIsNone(detect_language('value = 1', selected='auto'))

    def test_manual_selection_takes_precedence_and_rejects_unknown(self):
        self.assertEqual(detect_language('const x = 1', 'Main.java', 'javascript'), 'javascript')
        self.assertIsNone(detect_language('source', selected='ruby'))


class LanguageScannerTests(unittest.TestCase):
    def test_existing_python_scanner_is_unchanged_and_normalized(self):
        raw = scan_python("password = 'secret-value'\n")
        self.assertEqual(raw[0]['rule_id'], 'SC002')
        result = normalize_findings(raw, 'python')[0]
        self.assertEqual((result['language'], result['severity'], result['cwe_id'], result['source']),
                         ('python', 'High', 'CWE-798', 'static'))
        self.assertEqual(result['fix'], raw[0]['fix'])

    def assert_python_finding(self, source, rule_id, line, severity, cwe_id):
        findings = scan_python(source)
        self.assertEqual(len(findings), 1, findings)
        self.assertEqual(findings[0]['rule_id'], rule_id)
        self.assertEqual(findings[0]['line'], line)
        self.assertEqual(findings[0]['severity'], severity)
        normalized = normalize_findings(findings, 'python')
        self.assertEqual(normalized[0]['cwe_id'], cwe_id)
        self.assertEqual(normalized[0]['source'], 'static')
        return findings[0]

    def test_python_sql_injection_positive_and_parameterized_safe_cases(self):
        vulnerable = '''username = request.args.get("username")
query = "SELECT * FROM users WHERE name = '" + username
cursor.execute(query)
'''
        finding = self.assert_python_finding(vulnerable, 'SC001', 2, 'High', 'CWE-89')
        self.assertIn('parameterized', finding['fix'].lower())

        parameterized = '''username = request.args.get("username")
cursor.execute("SELECT * FROM users WHERE name = ?", (username,))
'''
        self.assertEqual(scan_python(parameterized), [])

        parameterized_percent = '''username = request.args.get("username")
cursor.execute("SELECT * FROM users WHERE name = %s", (username,))
'''
        self.assertEqual(scan_python(parameterized_percent), [])

    def test_python_hardcoded_password_and_api_key_positive_and_environment_safe(self):
        source = '''password = "demo-password-123"
API_KEY = 'demo-api-key-456'
'''
        findings = scan_python(source)
        self.assertEqual([(item['rule_id'], item['line'], item['severity']) for item in findings],
                         [('SC002', 1, 'High'), ('SC002', 2, 'High')])
        normalized = normalize_findings(findings, 'python')
        self.assertEqual([item['cwe_id'] for item in normalized], ['CWE-798', 'CWE-798'])
        self.assertEqual(len({(item['rule_id'], item['line']) for item in findings}), len(findings))
        safe = '''password = os.environ["APP_PASSWORD"]
api_key = os.getenv("SERVICE_API_KEY")
'''
        self.assertEqual(scan_python(safe), [])

    def test_python_eval_and_exec_untrusted_input_and_safe_parsing(self):
        source = '''payload = request.form.get("payload")
value = eval(payload)
exec(payload)
'''
        findings = scan_python(source)
        self.assertEqual([(item['rule_id'], item['line'], item['severity']) for item in findings],
                         [('SC003', 2, 'High'), ('SC004', 3, 'High')])
        self.assertEqual([item['cwe_id'] for item in normalize_findings(findings, 'python')],
                         ['CWE-95', 'CWE-95'])
        self.assertEqual(scan_python('''import ast
value = ast.literal_eval(payload)
'''), [])
        self.assertEqual(scan_python('''import json
value = json.loads(payload)
'''), [])

    def test_python_os_command_injection_positive_and_safe_subprocess(self):
        source = '''import os
host = request.args.get("host")
os.system("ping -c 1 " + host)
'''
        finding = self.assert_python_finding(source, 'SC009', 3, 'High', 'CWE-78')
        self.assertIn('shell=False', finding['fix'])

        subprocess_source = '''import subprocess
filename = request.args.get("filename")
subprocess.run(f"cat {filename}", shell=True, check=True)
'''
        self.assert_python_finding(subprocess_source, 'SC009', 3, 'High', 'CWE-78')

        safe = '''import subprocess
filename = request.args.get("filename")
subprocess.run(["cat", filename], check=True, shell=False)
'''
        self.assertEqual(scan_python(safe), [])

    def test_python_pickle_weak_hash_and_tls_findings_and_safe_alternatives(self):
        cases = [
            ('import pickle\nvalue = pickle.loads(data)\n', 'SC007', 2, 'High', 'CWE-502'),
            ('import hashlib\ndigest = hashlib.md5(data).hexdigest()\n', 'SC005', 2, 'Medium', 'CWE-327'),
            ('import requests\nresponse = requests.get(url, verify=False)\n', 'SC006', 2, 'High', 'CWE-295'),
        ]
        for source, rule_id, line, severity, cwe_id in cases:
            with self.subTest(rule_id=rule_id):
                self.assert_python_finding(source, rule_id, line, severity, cwe_id)

        safe = '''import hashlib
import json
import requests
digest = hashlib.sha256(data).hexdigest()
value = json.loads(data)
response = requests.get(url, verify=True)
'''
        self.assertEqual(scan_python(safe), [])

    def test_python_untrusted_path_traversal_and_safe_file_handling(self):
        source = '''filename = request.args.get("file")
with open(filename, "r", encoding="utf-8") as source_file:
    content = source_file.read()
'''
        finding = self.assert_python_finding(source, 'SC010', 2, 'High', 'CWE-22')
        self.assertIn('allowed base directory', finding['fix'])

        safe = '''from werkzeug.utils import secure_filename
from pathlib import Path
filename = secure_filename(upload.filename)
target = Path("uploads") / filename
with open(target, "wb") as destination:
    destination.write(upload.stream.read())
'''
        self.assertEqual(scan_python(safe), [])

    def test_java_rules_cover_injection_secrets_deserialization_tls_crypto(self):
        source = '\n'.join([
            'statement.executeQuery("SELECT * FROM users WHERE id=" + userId);',
            'String api_key = "not-a-real-secret";',
            'Object value = input.readObject();',
            'TrustAllCerts trust = new TrustAllCerts();',
            'MessageDigest.getInstance("MD5");',
        ])
        findings = scan_java(source)
        self.assertEqual({item['rule_id'] for item in findings},
                         {'JAVA001', 'JAVA003', 'JAVA004', 'JAVA005', 'JAVA006'})
        self.assertTrue(all(item['language'] == 'java' and item['source'] == 'static' for item in findings))
        self.assertEqual({item['severity'] for item in findings}, {'High', 'Medium'})
        self.assertEqual({item['cwe_id'] for item in findings},
                         {'CWE-89', 'CWE-798', 'CWE-502', 'CWE-295', 'CWE-327'})

    def test_java_sql_concatenation_flows_into_statement_execution(self):
        source = '''String username = args[0];
String query = "SELECT * FROM users WHERE name = '" + username + "'";
Statement stmt = connection.createStatement();
stmt.executeQuery(query);
'''
        findings = scan_java(source)
        sql_findings = [item for item in findings if item['rule_id'] == 'JAVA001']
        self.assertEqual(len(sql_findings), 1)
        self.assertEqual(sql_findings[0]['line'], 4)
        self.assertEqual(sql_findings[0]['cwe_id'], 'CWE-89')
        self.assertEqual(sql_findings[0]['severity'], 'High')
        self.assertEqual(sql_findings[0]['source'], 'static')
        self.assertIn('string concatenation', sql_findings[0]['why'])

    def test_java_sql_concatenation_execute_update_is_detected(self):
        source = '''String query = "DELETE FROM users WHERE name='" + username;
Statement stmt = connection.createStatement();
stmt.executeUpdate(query);
'''
        findings = scan_java(source)
        self.assertTrue(any(item['rule_id'] == 'JAVA001' and item['line'] == 3 for item in findings))

    def test_java_prepared_statement_placeholders_are_not_flagged(self):
        source = '''String sql = "SELECT * FROM users WHERE name = ?";
PreparedStatement ps = connection.prepareStatement(sql);
ps.setString(1, username);
ResultSet rs = ps.executeQuery();
'''
        findings = scan_java(source)
        self.assertFalse(any(item['rule_id'] == 'JAVA001' for item in findings))

    def test_java_statement_with_constant_sql_variable_is_not_flagged(self):
        source = '''String query = "SELECT * FROM users WHERE active = true";
Statement stmt = connection.createStatement();
stmt.executeQuery(query);
'''
        findings = scan_java(source)
        self.assertFalse(any(item['rule_id'] == 'JAVA001' for item in findings))

    def test_java_constant_statement_sql_has_no_sql_injection_finding(self):
        source = '''Statement stmt = connection.createStatement();
ResultSet rs = stmt.executeQuery("SELECT * FROM users WHERE active = true");
'''
        findings = scan_java(source)
        self.assertFalse(any(item['rule_id'] == 'JAVA001' for item in findings))

    def test_java_vulnerable_concatenation_remains_cwe_89(self):
        source = '''String username = args[0];
String query = "SELECT * FROM users WHERE name = '" + username + "'";
Statement stmt = connection.createStatement();
stmt.executeQuery(query);
'''
        findings = [item for item in scan_java(source) if item['rule_id'] == 'JAVA001']
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]['cwe_id'], 'CWE-89')

    def test_javascript_rules_cover_eval_commands_secrets_tls_hash_and_dom(self):
        source = '\n'.join([
            'eval(userInput);',
            'exec(`tool ${userInput}`);',
            'const api_key = "not-a-real-secret";',
            'const options = { rejectUnauthorized: false };',
            'crypto.createHash("md5");',
            'element.innerHTML = userInput + suffix;',
            'db.query(`SELECT * FROM users WHERE id=${userId}`);',
        ])
        findings = scan_javascript(source)
        self.assertEqual({item['rule_id'] for item in findings},
                         {'JS001', 'JS002', 'JS003', 'JS004', 'JS005', 'JS006', 'JS007'})
        self.assertTrue(all(item['language'] == 'javascript' and item['source'] == 'static' for item in findings))
        self.assertEqual({item['cwe_id'] for item in findings},
                         {'CWE-89', 'CWE-95', 'CWE-78', 'CWE-798', 'CWE-295', 'CWE-327', 'CWE-79'})

    def test_javascript_security_findings_have_expected_metadata_and_no_duplicates(self):
        cases = [
            ('hardcoded password', '''const config = {
  password: "winter-2026-demo"
};
''', 'JS004', 'CWE-798', 2),
            ('hardcoded API secret', '''const API_SECRET = 'demo-secret-value';
''', 'JS004', 'CWE-798', 1),
            ('eval on request input', '''const expression = req.query.expression;
const result = eval(expression);
''', 'JS002', 'CWE-95', 2),
            ('template-based DOM XSS', '''const displayName = req.query.name;
profile.innerHTML = `<span>${displayName}</span>`;
''', 'JS007', 'CWE-79', 2),
            ('child_process command concatenation', '''const { exec } = require('node:child_process');
exec('convert ' + req.query.file, callback);
''', 'JS003', 'CWE-78', 2),
            ('disabled TLS validation', '''const options = {
  rejectUnauthorized: false
};
''', 'JS005', 'CWE-295', 2),
        ]
        for name, source, expected_rule, expected_cwe, expected_line in cases:
            with self.subTest(name=name):
                findings = scan_javascript(source)
                target = [finding for finding in findings if finding['rule_id'] == expected_rule]
                self.assertEqual(len(target), 1, findings)
                finding = target[0]
                self.assertEqual(finding['line'], expected_line)
                self.assertEqual(finding['severity'], 'High')
                self.assertEqual(finding['cwe_id'], expected_cwe)
                self.assertEqual(finding['source'], 'static')
                self.assertEqual(finding['language'], 'javascript')

    def test_javascript_safe_security_alternatives_are_not_flagged(self):
        safe_examples = [
            ('environment-backed secrets', '''const password = process.env.APP_PASSWORD;
const apiSecret = process.env.API_SECRET;
'''),
            ('JSON parsing instead of eval', '''const parsed = JSON.parse(req.body.payload);
'''),
            ('textContent instead of innerHTML', '''element.textContent = req.query.name;
'''),
            ('child_process execFile with separate arguments', '''const { execFile } = require('node:child_process');
execFile('convert', [req.query.file], callback);
'''),
            ('verified TLS', '''const options = {
  rejectUnauthorized: true
};
'''),
            ('constant HTML markup', '''element.innerHTML = '<span>Welcome</span>';
'''),
        ]
        for name, source in safe_examples:
            with self.subTest(name=name):
                findings = scan_javascript(source)
                self.assertFalse(findings, findings)

    def test_scanners_ignore_basic_line_comments(self):
        self.assertEqual(scan_java('// Runtime.getRuntime().exec(command);'), [])
        self.assertEqual(scan_javascript('// eval(userInput);'), [])


class MultiLanguageRouteTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.previous_db_path = app_module.DB_PATH
        app_module.DB_PATH = Path(self.temp_dir.name) / 'multilang.db'
        app_module.init_db()
        app_module.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False)
        self.client = app_module.app.test_client()
        self.user_id = create_test_user(app_module.DB_PATH)
        authenticate_test_client(self.client, self.user_id)
        self.no_ai = {
            'available': False,
            'message': 'AI analysis is not configured in this test.',
            'summary': '', 'vulnerabilities': [], 'recommendations': [],
        }
        self.ai_patcher = patch.object(app_module, 'analyze_code', return_value=self.no_ai)
        self.ai_patcher.start()
        self.fixes_patcher = patch.object(app_module, 'generate_secure_fixes', return_value={
            'available': False,
            'message': 'AI code fixes are unavailable in this test.',
            'fixes': [],
        })
        self.fixes_patcher.start()

    def tearDown(self):
        self.fixes_patcher.stop()
        self.ai_patcher.stop()
        app_module.DB_PATH = self.previous_db_path
        self.temp_dir.cleanup()

    def test_language_uploads_scan_persist_and_reopen(self):
        samples = [
            ('py', 'python', "password = 'secret-value'\n", 'CWE-798'),
            ('java', 'java', 'statement.executeQuery("SELECT * FROM t WHERE id=" + id);\n', 'CWE-89'),
            ('mjs', 'javascript', 'eval(userInput);\n', 'CWE-95'),
            ('cjs', 'javascript', 'crypto.createHash("sha1");\n', 'CWE-327'),
            ('js', 'javascript', 'element.innerHTML = userInput + suffix;\n', 'CWE-79'),
        ]
        for index, (extension, language, source, cwe) in enumerate(samples, start=1):
            with self.subTest(extension=extension):
                with patch.object(app_module, 'analyze_code', return_value=self.no_ai) as analyze:
                    response = self.client.post('/scan', data={
                        'language': 'auto',
                        'code_file': (io.BytesIO(source.encode('utf-8')), f'sample.{extension}'),
                    }, content_type='multipart/form-data')
                self.assertEqual(response.status_code, 200)
                html = response.get_data(as_text=True)
                self.assertIn(cwe, html)
                self.assertIn('STATIC ANALYSIS', html)
                self.assertEqual(analyze.call_args.kwargs['language'], language)

                with closing(sqlite3.connect(app_module.DB_PATH)) as conn:
                    saved_language, findings_json = conn.execute(
                        'SELECT language, findings_json FROM scans WHERE id = ?', (index,)
                    ).fetchone()
                self.assertEqual(saved_language, language)
                self.assertTrue(findings_json)

                history = self.client.get('/history')
                self.assertEqual(history.status_code, 200)
                saved_report = self.client.get(f'/report/{index}')
                self.assertEqual(saved_report.status_code, 200)
                self.assertIn(language.upper(), saved_report.get_data(as_text=True))

    def test_pasted_code_supports_manual_and_auto_selection(self):
        with patch.object(app_module, 'analyze_code', return_value=self.no_ai):
            response = self.client.post('/scan', data={
                'language': 'auto',
                'source_code': 'import java.util.List;\npublic class Main {}',
            })
        self.assertEqual(response.status_code, 200)
        self.assertIn('JAVA SECURITY SCAN REPORT', response.get_data(as_text=True))

    def test_ambiguous_auto_detection_requests_selection(self):
        response = self.client.post('/scan', data={'language': 'auto', 'source_code': 'value = 1'})
        self.assertEqual(response.status_code, 200)
        self.assertIn('Could not confidently detect this source', response.get_data(as_text=True))

    def test_unsupported_upload_is_rejected(self):
        response = self.client.post('/scan', data={
            'language': 'auto', 'code_file': (io.BytesIO(b'plain text'), 'notes.txt'),
        }, content_type='multipart/form-data')
        self.assertEqual(response.status_code, 200)
        self.assertIn('Choose a supported source file', response.get_data(as_text=True))

    @staticmethod
    def source_for(language):
        return {
            'python': 'def secure_lookup(value):\n    return None\n',
            'java': 'import java.util.List;\npublic class SecureLookup {}\n',
            'javascript': 'const secureLookup = () => console.log("ok");\n',
        }[language]

    def dispatch_mocks(self, stack):
        return {
            'python': stack.enter_context(patch.object(app_module, 'scan_code', return_value=[])),
            'java': stack.enter_context(patch.object(app_module, 'scan_java', return_value=[])),
            'javascript': stack.enter_context(patch.object(app_module, 'scan_javascript', return_value=[])),
        }

    def test_all_manual_language_and_source_combinations(self):
        languages = ('python', 'java', 'javascript')
        for selected in languages:
            for source_language in languages:
                with self.subTest(selected=selected, source=source_language):
                    source = self.source_for(source_language)
                    with ExitStack() as stack:
                        scanners = self.dispatch_mocks(stack)
                        ai = stack.enter_context(patch.object(app_module, 'analyze_code', return_value=self.no_ai))
                        first = self.client.post('/scan', data={
                            'language': selected, 'source_code': source,
                        })

                        if selected == source_language:
                            self.assertIn(f'{selected.upper()} SECURITY SCAN REPORT', first.get_data(as_text=True))
                            scanners[selected].assert_called_once()
                            for other in set(languages) - {selected}:
                                scanners[other].assert_not_called()
                            ai.assert_called_once()
                            self.assertEqual(ai.call_args.kwargs['language'], selected)
                            continue

                        self.assertEqual(first.status_code, 200)
                        warning_html = first.get_data(as_text=True)
                        self.assertIn('Language mismatch:', warning_html)
                        self.assertIn('Confirm to continue or change the language.', warning_html)
                        self.assertIn(source.splitlines()[0].split('=')[0].strip(), warning_html)
                        for scanner in scanners.values():
                            scanner.assert_not_called()
                        ai.assert_not_called()

                        confirmed = self.client.post('/scan', data={
                            'language': selected,
                            'source_code': source,
                            'confirm_language': selected,
                        })
                        self.assertEqual(confirmed.status_code, 200)
                        report = confirmed.get_data(as_text=True)
                        self.assertIn(f'Selected: {selected.capitalize()}', report)
                        self.assertIn(f'Detected: {source_language.capitalize()}', report)
                        self.assertIn('Mismatch confirmed', report)
                        scanners[selected].assert_called_once()
                        for other in set(languages) - {selected}:
                            scanners[other].assert_not_called()
                        ai.assert_called_once()
                        self.assertEqual(ai.call_args.kwargs['language'], selected)

    def test_auto_detect_dispatches_each_language(self):
        for language in ('python', 'java', 'javascript'):
            with self.subTest(language=language):
                with ExitStack() as stack:
                    scanners = self.dispatch_mocks(stack)
                    ai = stack.enter_context(patch.object(app_module, 'analyze_code', return_value=self.no_ai))
                    response = self.client.post('/scan', data={
                        'language': 'auto', 'source_code': self.source_for(language),
                    })
                self.assertEqual(response.status_code, 200)
                self.assertIn(f'Selected: Auto', response.get_data(as_text=True))
                self.assertIn(f'Detected: {language.capitalize()}', response.get_data(as_text=True))
                scanners[language].assert_called_once()
                for other in set(scanners) - {language}:
                    scanners[other].assert_not_called()
                self.assertEqual(ai.call_args.kwargs['language'], language)

    def test_all_supported_upload_extensions_and_extension_mismatch_confirmation(self):
        examples = [
            ('py', 'python'), ('java', 'java'), ('js', 'javascript'),
            ('mjs', 'javascript'), ('cjs', 'javascript'),
        ]
        for extension, language in examples:
            with self.subTest(extension=extension):
                with ExitStack() as stack:
                    scanners = self.dispatch_mocks(stack)
                    response = self.client.post('/scan', data={
                        'language': 'auto',
                        'code_file': (io.BytesIO(self.source_for(language).encode()), f'sample.{extension}'),
                    }, content_type='multipart/form-data')
                self.assertEqual(response.status_code, 200)
                scanners[language].assert_called_once()

        source = self.source_for('java')
        with ExitStack() as stack:
            scanners = self.dispatch_mocks(stack)
            response = self.client.post('/scan', data={
                'language': 'auto',
                'code_file': (io.BytesIO(source.encode()), 'misleading.py'),
            }, content_type='multipart/form-data')
            mismatch_html = response.get_data(as_text=True)
            self.assertIn('file extension indicates Python', mismatch_html)
            self.assertIn('name="pending_filename" value="misleading.py"', mismatch_html)
            for scanner in scanners.values():
                scanner.assert_not_called()
            confirmed = self.client.post('/scan', data={
                'language': 'auto', 'source_code': source,
                'pending_filename': 'misleading.py', 'confirm_language': 'python',
            })
        self.assertIn('PYTHON SECURITY SCAN REPORT', confirmed.get_data(as_text=True))
        self.assertIn('misleading.py', confirmed.get_data(as_text=True))
        scanners['python'].assert_called_once()
        scanners['java'].assert_not_called()

    def test_empty_uploaded_file_and_malformed_utf8_are_rejected_safely(self):
        empty = self.client.post('/scan', data={
            'language': 'auto', 'code_file': (io.BytesIO(b''), 'empty.js'),
        }, content_type='multipart/form-data')
        self.assertIn('Paste source code or choose a supported source file.', empty.get_data(as_text=True))

        malformed = self.client.post('/scan', data={
            'language': 'auto', 'code_file': (io.BytesIO(b'\xff\xfe'), 'source.py'),
        }, content_type='multipart/form-data')
        self.assertIn('must use UTF-8 text encoding', malformed.get_data(as_text=True))

    def test_manual_upload_language_conflicting_with_extension_requires_confirmation(self):
        source = self.source_for('javascript')
        with ExitStack() as stack:
            scanners = self.dispatch_mocks(stack)
            mismatch = self.client.post('/scan', data={
                'language': 'python',
                'code_file': (io.BytesIO(source.encode()), 'source.js'),
            }, content_type='multipart/form-data')
            self.assertIn('file extension indicates Javascript', mismatch.get_data(as_text=True))
            for scanner in scanners.values():
                scanner.assert_not_called()

            confirmed = self.client.post('/scan', data={
                'language': 'python', 'source_code': source,
                'confirm_language': 'python',
            })
        self.assertIn('PYTHON SECURITY SCAN REPORT', confirmed.get_data(as_text=True))
        scanners['python'].assert_called_once()
        scanners['javascript'].assert_not_called()

    def test_ambiguous_mixed_empty_and_invalid_inputs_are_safe(self):
        with ExitStack() as stack:
            scanners = self.dispatch_mocks(stack)
            ambiguous_auto = self.client.post('/scan', data={'language': 'auto', 'source_code': 'value = 1'})
            self.assertIn('Could not confidently detect this source', ambiguous_auto.get_data(as_text=True))
            for scanner in scanners.values():
                scanner.assert_not_called()

            ambiguous_manual = self.client.post('/scan', data={'language': 'python', 'source_code': 'value = 1'})
            self.assertIn('PYTHON SECURITY SCAN REPORT', ambiguous_manual.get_data(as_text=True))
            scanners['python'].assert_called_once()
            scanners['java'].assert_not_called()
            scanners['javascript'].assert_not_called()

        mixed = 'def python_part():\n    return None\nconst js_part = () => console.log("x");\n'
        mixed_auto = self.client.post('/scan', data={'language': 'auto', 'source_code': mixed})
        self.assertIn('mixed-language code', mixed_auto.get_data(as_text=True))
        with ExitStack() as stack:
            scanners = self.dispatch_mocks(stack)
            needs_confirmation = self.client.post('/scan', data={'language': 'python', 'source_code': mixed})
            self.assertIn('Language mismatch:', needs_confirmation.get_data(as_text=True))
            for scanner in scanners.values():
                scanner.assert_not_called()
            confirmed = self.client.post('/scan', data={
                'language': 'python', 'source_code': mixed, 'confirm_language': 'python',
            })
        self.assertIn('PYTHON SECURITY SCAN REPORT', confirmed.get_data(as_text=True))
        scanners['python'].assert_called_once()
        scanners['java'].assert_not_called()
        scanners['javascript'].assert_not_called()

        empty = self.client.post('/scan', data={'language': 'python', 'source_code': ''})
        self.assertIn('Paste source code or choose a supported source file.', empty.get_data(as_text=True))
        unsupported_language = self.client.post('/scan', data={'language': 'ruby', 'source_code': 'puts 1'})
        self.assertIn('Unsupported language selection', unsupported_language.get_data(as_text=True))


if __name__ == '__main__':
    unittest.main()
