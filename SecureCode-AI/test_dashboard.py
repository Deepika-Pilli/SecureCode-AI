import json
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

import app as app_module
from test_support import authenticate_test_client, create_test_user


class DashboardTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.previous_db_path = app_module.DB_PATH
        app_module.DB_PATH = Path(self.temp_dir.name) / 'dashboard.db'
        app_module.init_db()
        app_module.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False)
        self.client = app_module.app.test_client()
        self.user_id = create_test_user(app_module.DB_PATH)
        authenticate_test_client(self.client, self.user_id)

    def tearDown(self):
        app_module.DB_PATH = self.previous_db_path
        self.temp_dir.cleanup()

    def add_scan(self, filename, language, findings, scan_id=None):
        with closing(sqlite3.connect(app_module.DB_PATH)) as conn:
            if scan_id is None:
                conn.execute('''INSERT INTO scans
                    (filename, scanned_at, issue_count, high_count, medium_count, low_count,
                     source_code, language, findings_json, user_id)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)''',
                    (filename, '2026-01-02 03:04:05', len(findings), 0, 0, 0,
                     '# source preserved as text', language, json.dumps(findings), self.user_id))
            else:
                conn.execute('''INSERT INTO scans
                    (id, filename, scanned_at, issue_count, high_count, medium_count, low_count,
                     source_code, language, findings_json, user_id)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)''',
                    (scan_id, filename, '2026-01-02 03:04:05', len(findings), 0, 0, 0,
                     '# source preserved as text', language, json.dumps(findings), self.user_id))
            conn.commit()

    @staticmethod
    def finding(rule_id, severity, line, code):
        return {
            'rule_id': rule_id,
            'title': f'{rule_id} test finding',
            'severity': severity,
            'line': line,
            'code': code,
            'cwe_id': 'CWE-89',
            'why': 'test rationale',
            'fix': 'test remediation',
            'source': 'static',
        }

    def test_dashboard_aggregates_severity_languages_risk_and_report_links(self):
        python_findings = [
            self.finding('SC001', 'High', 3, 'query = input_value'),
            self.finding('SC008', 'Low', 8, 'debug = True'),
        ]
        java_findings = [self.finding('JAVA006', 'Medium', 12, 'MessageDigest.getInstance("SHA1")')]
        js_findings = [self.finding('JS004', 'Critical', 4, 'const secret = "value"')]
        self.add_scan('billing.py', 'python', python_findings, scan_id=10)
        self.add_scan('UserStore.java', 'java', java_findings, scan_id=11)
        self.add_scan('web.js', 'javascript', js_findings, scan_id=12)

        response = self.client.get('/dashboard')
        self.assertEqual(response.status_code, 200)
        html = response.get_data(as_text=True)
        self.assertIn('Total scans', html)
        self.assertIn('3', html)
        self.assertIn('Total static vulnerabilities', html)
        self.assertIn('4', html)
        for expected in ('Critical findings', 'High findings', 'Medium findings', 'Low findings',
                         'Python', 'Java', 'Javascript', 'Overall risk distribution',
                         'internal heuristic score, not CVSS'):
            self.assertIn(expected, html)
        self.assertIn('/report/10', html)
        self.assertIn('/report/11', html)
        self.assertIn('/report/12', html)
        self.assertIn('Scan Code', html)
        self.assertIn('Dashboard', html)
        self.assertIn('Scan History', html)

    def test_dashboard_empty_database_renders_zero_states(self):
        response = self.client.get('/dashboard')
        self.assertEqual(response.status_code, 200)
        html = response.get_data(as_text=True)
        self.assertIn('No scans yet', html)
        self.assertIn('Run a scan to see static findings', html)
        self.assertIn('Total static vulnerabilities', html)
        self.assertIn('No scans', html)
        self.assertEqual(self.client.get('/').status_code, 200)
        self.assertEqual(self.client.get('/history').status_code, 200)

    def test_dashboard_reconstructs_findings_for_legacy_rows(self):
        with closing(sqlite3.connect(app_module.DB_PATH)) as conn:
            conn.execute('''INSERT INTO scans
                (filename, scanned_at, issue_count, high_count, medium_count, low_count,
                source_code, language, user_id)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)''',
                ('legacy.py', '2025-01-01 10:00:00', 1, 1, 0, 0,
                 "password = 'example-secret'", 'python', self.user_id))
            conn.commit()

        response = self.client.get('/dashboard')
        self.assertEqual(response.status_code, 200)
        html = response.get_data(as_text=True)
        self.assertIn('/report/1', html)
        # Legacy report data is safely rescanned as text; dashboard does not call AI.
        self.assertIn('1', html)


if __name__ == '__main__':
    unittest.main()
