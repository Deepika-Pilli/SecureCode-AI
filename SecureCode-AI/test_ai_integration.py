import json
import os
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from backend import ai_service
import app as app_module
from test_support import authenticate_test_client, create_test_user


class AIServiceTests(unittest.TestCase):
    def test_success_uses_configured_model_and_returns_structured_analysis(self):
        expected = {
            'summary': 'A likely hardcoded credential needs remediation.',
            'vulnerabilities': [{
                'rule_id': 'SC002',
                'explanation': 'The credential is embedded in source.',
                'impact': 'It could be exposed through source control.',
                'recommendation': 'Move it to a secrets manager and rotate it.',
            }],
            'recommendations': ['Review credential handling in deployment settings.'],
        }
        client = Mock()
        client.chat.completions.create.return_value = SimpleNamespace(choices=[
            SimpleNamespace(message=SimpleNamespace(content=json.dumps(expected)))
        ])
        finding = {'rule_id': 'SC002', 'title': 'Hardcoded secret', 'severity': 'High', 'line': 1,
                   'code': "password = 'example'", 'why': 'A secret is embedded.', 'fix': 'Use a secret store.'}

        with patch.dict(os.environ, {'GROQ_API_KEY': 'unit-test-placeholder'}):
            with patch.object(ai_service, 'Groq', return_value=client) as groq:
                result = ai_service.analyze_code(finding['code'], [finding])

        self.assertTrue(result['available'])
        self.assertEqual(result['summary'], expected['summary'])
        self.assertEqual(result['vulnerabilities'][0]['impact'], expected['vulnerabilities'][0]['impact'])
        groq.assert_called_once_with(api_key='unit-test-placeholder', timeout=20.0, max_retries=0)
        call_kwargs = client.chat.completions.create.call_args.kwargs
        self.assertEqual(call_kwargs['model'], 'openai/gpt-oss-120b')
        self.assertEqual(call_kwargs['response_format'], {'type': 'json_object'})
        self.assertIn(finding['code'], call_kwargs['messages'][1]['content'])

    def test_missing_key_falls_back_without_request(self):
        with patch.dict(os.environ, {'GROQ_API_KEY': ''}):
            with patch.object(ai_service, 'Groq') as groq:
                result = ai_service.analyze_code('print(1)', [])

        self.assertFalse(result['available'])
        self.assertIn('not configured', result['message'])
        groq.assert_not_called()

    def test_provider_failure_falls_back_without_exposing_provider_error(self):
        with patch.dict(os.environ, {'GROQ_API_KEY': 'unit-test-placeholder'}):
            with patch.object(ai_service, 'Groq', side_effect=TimeoutError('provider detail')):
                result = ai_service.analyze_code('print(1)', [])

        self.assertFalse(result['available'])
        self.assertNotIn('provider detail', result['message'])


class FlaskAIIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.previous_db_path = app_module.DB_PATH
        app_module.DB_PATH = Path(self.temp_dir.name) / 'securecode-test.db'
        app_module.init_db()
        app_module.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False)
        self.client = app_module.app.test_client()
        self.user_id = create_test_user(app_module.DB_PATH)
        authenticate_test_client(self.client, self.user_id)
        self.fixes_patcher = patch.object(app_module, 'generate_secure_fixes', return_value={
            'available': False,
            'message': 'AI code fixes are unavailable in this test.',
            'fixes': [],
        })
        self.fixes_patcher.start()

    def tearDown(self):
        self.fixes_patcher.stop()
        app_module.DB_PATH = self.previous_db_path
        self.temp_dir.cleanup()

    @staticmethod
    def success_analysis():
        return {
            'available': True,
            'message': '',
            'summary': 'AI summary for the submitted text.',
            'vulnerabilities': [{
                'rule_id': 'SC002',
                'explanation': 'Credential is stored in source.',
                'impact': 'It may be exposed to unauthorized users.',
                'recommendation': 'Load it from a secrets manager.',
            }],
            'recommendations': ['Rotate credentials that may have been committed.'],
        }

    def test_scan_history_and_saved_report_keep_ai_and_rule_findings(self):
        source = "password = 'not-a-real-credential'\n"
        with patch.object(app_module, 'analyze_code', return_value=self.success_analysis()) as analyze:
            response = self.client.post('/scan', data={'source_code': source})
            self.assertEqual(response.status_code, 200)
            report_html = response.get_data(as_text=True)
            self.assertIn('AI summary for the submitted text.', report_html)
            self.assertIn('SC002', report_html)
            self.assertIn('Security impact:', report_html)
            self.assertIn('Recommended fix', report_html)
            analyze.assert_called_once()

            history = self.client.get('/history')
            self.assertEqual(history.status_code, 200)
            self.assertIn('pasted_code.py', history.get_data(as_text=True))

            saved = self.client.get('/report/1')
            self.assertEqual(saved.status_code, 200)
            self.assertIn('AI summary for the submitted text.', saved.get_data(as_text=True))
            analyze.assert_called_once()

        with closing(sqlite3.connect(app_module.DB_PATH)) as conn:
            row = conn.execute('SELECT issue_count, source_code, ai_analysis FROM scans WHERE id = 1').fetchone()
        self.assertEqual(row[0], 1)
        self.assertEqual(row[1], source)
        self.assertTrue(json.loads(row[2])['available'])

    def test_suggested_fix_is_separate_copyable_and_original_source_is_preserved(self):
        source = "password = 'sample-secret-value'\n"
        fixes = {
            'available': True,
            'message': '',
            'fixes': [{
                'finding_id': 'F1',
                'rule_id': 'SC002',
                'line': 1,
                'title': 'Hardcoded password or secret',
                'original_code': "password = 'sample-secret-value'",
                'suggested_code': "password = os.environ['APP_PASSWORD']",
                'explanation': 'Loads the credential from the environment instead of source.',
                'available': True,
                'source': 'ai',
            }],
        }
        with patch.object(app_module, 'analyze_code', return_value=self.success_analysis()):
            with patch.object(app_module, 'generate_secure_fixes', return_value=fixes):
                response = self.client.post('/scan', data={'source_code': source})

        self.assertEqual(response.status_code, 200)
        html = response.get_data(as_text=True)
        self.assertIn('STATIC ANALYSIS · HEURISTIC RULES', html)
        self.assertIn('AI SECURE CODE FIXER · SUGGESTIONS ONLY', html)
        self.assertIn('Original vulnerable code', html)
        self.assertIn("password = &#39;sample-secret-value&#39;", html)
        self.assertIn("password = os.environ[&#39;APP_PASSWORD&#39;]", html)
        self.assertIn('Copy suggestion', html)
        self.assertIn('Developer review', html)

        with closing(sqlite3.connect(app_module.DB_PATH)) as conn:
            saved_source, saved_fixes = conn.execute(
                'SELECT source_code, ai_fixes FROM scans WHERE id = 1'
            ).fetchone()
        self.assertEqual(saved_source, source)
        self.assertEqual(json.loads(saved_fixes)['fixes'][0]['suggested_code'],
                         "password = os.environ['APP_PASSWORD']")

        saved_report = self.client.get('/report/1')
        self.assertEqual(saved_report.status_code, 200)
        self.assertIn('Copy suggestion', saved_report.get_data(as_text=True))

    def test_ai_exception_does_not_break_normal_scan_or_history(self):
        with patch.object(app_module, 'analyze_code', side_effect=RuntimeError('AI unavailable')):
            response = self.client.post('/scan', data={'source_code': "password = 'sample-secret'\n"})

        self.assertEqual(response.status_code, 200)
        html = response.get_data(as_text=True)
        self.assertIn('AI analysis is temporarily unavailable.', html)
        self.assertIn('Hardcoded password or secret', html)
        self.assertEqual(self.client.get('/history').status_code, 200)
        self.assertEqual(self.client.get('/report/1').status_code, 200)

    def test_quota_failure_skips_second_ai_request_and_keeps_static_scan(self):
        analysis = {
            'available': False,
            'failure_type': 'rate_limit',
            'message': 'Groq quota or rate limit reached. AI output is unavailable until quota resets; static findings are complete.',
            'summary': '', 'vulnerabilities': [], 'recommendations': [],
        }
        with patch.object(app_module, 'analyze_code', return_value=analysis):
            with patch.object(app_module, 'generate_secure_fixes') as generate_fixes:
                response = self.client.post('/scan', data={'source_code': "password = 'sample-secret'\n"})

        self.assertEqual(response.status_code, 200)
        html = response.get_data(as_text=True)
        self.assertIn('Groq quota or rate limit reached', html)
        self.assertIn('Hardcoded password or secret', html)
        generate_fixes.assert_not_called()

    def test_submitted_source_is_never_executed(self):
        marker = Path(self.temp_dir.name) / 'source-was-executed'
        source = f'from pathlib import Path\nPath({str(marker)!r}).touch()\n'
        with patch.object(app_module, 'analyze_code', return_value=self.success_analysis()):
            response = self.client.post('/scan', data={'source_code': source})

        self.assertEqual(response.status_code, 200)
        self.assertFalse(marker.exists())

    def test_legacy_database_gets_ai_column_and_old_report_still_loads(self):
        with closing(sqlite3.connect(app_module.DB_PATH)) as conn:
            conn.execute('DROP TABLE scans')
            conn.execute('''CREATE TABLE scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                filename TEXT NOT NULL,
                scanned_at TEXT NOT NULL,
                issue_count INTEGER NOT NULL,
                high_count INTEGER NOT NULL,
                medium_count INTEGER NOT NULL,
                low_count INTEGER NOT NULL,
                source_code TEXT NOT NULL
            )''')
            conn.execute('''INSERT INTO scans
                (filename, scanned_at, issue_count, high_count, medium_count, low_count, source_code)
                VALUES (?, ?, ?, ?, ?, ?, ?)''',
                ('legacy.py', '2025-01-01 10:00:00', 0, 0, 0, 0, 'print("hello")'))
            conn.commit()

        app_module.init_db()
        with closing(sqlite3.connect(app_module.DB_PATH)) as conn:
            conn.execute('UPDATE scans SET user_id = ? WHERE id = 1', (self.user_id,))
            conn.commit()
        response = self.client.get('/report/1')
        self.assertEqual(response.status_code, 200)
        self.assertIn('AI analysis is unavailable for this saved scan.', response.get_data(as_text=True))
        with closing(sqlite3.connect(app_module.DB_PATH)) as conn:
            columns = {row[1] for row in conn.execute('PRAGMA table_info(scans)')}
        self.assertIn('ai_analysis', columns)


if __name__ == '__main__':
    unittest.main()
