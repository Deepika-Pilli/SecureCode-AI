import re
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from urllib.parse import urlparse
from unittest.mock import patch

import app as app_module
from werkzeug.security import check_password_hash


class AuthenticationTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.previous_db_path = app_module.DB_PATH
        self.previous_csrf_enabled = app_module.config.get('WTF_CSRF_ENABLED') if hasattr(app_module, 'config') else None
        self.previous_testing = app_module.app.config.get('TESTING')
        app_module.DB_PATH = Path(self.temp_dir.name) / 'auth.db'
        app_module.init_db()
        app_module.app.config.update(TESTING=True, WTF_CSRF_ENABLED=True, WTF_CSRF_CHECK_DEFAULT=True)
        self.client = app_module.app.test_client()

    def tearDown(self):
        app_module.DB_PATH = self.previous_db_path
        app_module.app.config.update(TESTING=self.previous_testing,
                                     WTF_CSRF_ENABLED=self.previous_csrf_enabled if self.previous_csrf_enabled is not None else True)
        self.temp_dir.cleanup()

    @staticmethod
    def csrf_token(response):
        html = response.get_data(as_text=True)
        match = re.search(r'name="csrf_token"\s+value="([^"]+)"', html)
        if not match:
            match = re.search(r'name="csrf_token"[^>]*value="([^"]+)"', html)
        if not match:
            match = re.search(r'value="([^"]+)"[^>]*name="csrf_token"', html)
        if not match:
            raise AssertionError('CSRF token input not found in authentication form')
        return match.group(1)

    def register(self, client=None, **overrides):
        client = client or self.client
        page = client.get('/register')
        data = {
            'csrf_token': self.csrf_token(page),
            'full_name': 'Morgan Secure',
            'email': 'morgan@example.test',
            'password': 'correct-horse-battery-42',
            'confirm_password': 'correct-horse-battery-42',
        }
        data.update(overrides)
        return client.post('/register', data=data)

    def test_registration_creates_hashed_password_and_authenticates(self):
        response = self.register()
        self.assertEqual(response.status_code, 302)
        self.assertEqual(urlparse(response.location).path, '/dashboard')
        with self.client.session_transaction() as session:
            self.assertIn('user_id', session)

        with closing(sqlite3.connect(app_module.DB_PATH)) as conn:
            row = conn.execute('SELECT full_name, email, password_hash FROM users').fetchone()
        self.assertEqual(row[0], 'Morgan Secure')
        self.assertEqual(row[1], 'morgan@example.test')
        self.assertNotEqual(row[2], 'correct-horse-battery-42')
        self.assertTrue(check_password_hash(row[2], 'correct-horse-battery-42'))

    def test_registration_validates_fields_and_password_confirmation(self):
        response = self.register(full_name='', email='not-an-email', password='short', confirm_password='different')
        self.assertEqual(response.status_code, 400)
        html = response.get_data(as_text=True)
        self.assertIn('Enter your full name', html)
        self.assertIn('Enter a valid email address', html)
        self.assertIn('Passwords do not match', html)
        with closing(sqlite3.connect(app_module.DB_PATH)) as conn:
            self.assertEqual(conn.execute('SELECT COUNT(*) FROM users').fetchone()[0], 0)

    def test_duplicate_email_is_rejected_case_insensitively(self):
        self.assertEqual(self.register().status_code, 302)
        second_client = app_module.app.test_client()
        duplicate = self.register(second_client, email='MORGAN@EXAMPLE.TEST')
        self.assertEqual(duplicate.status_code, 409)
        self.assertIn('already exists', duplicate.get_data(as_text=True))
        with closing(sqlite3.connect(app_module.DB_PATH)) as conn:
            self.assertEqual(conn.execute('SELECT COUNT(*) FROM users').fetchone()[0], 1)

    def test_login_rejects_invalid_password_and_accepts_valid_credentials(self):
        self.assertEqual(self.register().status_code, 302)
        logout_page = self.client.get('/login')
        token = self.csrf_token(logout_page)
        invalid = self.client.post('/login', data={
            'csrf_token': token, 'email': 'morgan@example.test', 'password': 'incorrect-password',
        })
        self.assertEqual(invalid.status_code, 401)
        self.assertIn('Email or password is incorrect', invalid.get_data(as_text=True))

        with self.client.session_transaction() as session:
            session.clear()
        page = self.client.get('/login')
        response = self.client.post('/login', data={
            'csrf_token': self.csrf_token(page),
            'email': 'MORGAN@EXAMPLE.TEST',
            'password': 'correct-horse-battery-42',
            'next': '/history',
        })
        self.assertEqual(response.status_code, 302)
        self.assertEqual(urlparse(response.location).path, '/history')
        with self.client.session_transaction() as session:
            self.assertIn('user_id', session)

    def test_logout_clears_session_and_private_routes_require_login(self):
        unauthorized = self.client.get('/dashboard')
        self.assertEqual(unauthorized.status_code, 302)
        self.assertEqual(urlparse(unauthorized.location).path, '/login')
        with self.client.session_transaction() as session:
            self.assertNotIn('user_id', session)

        self.assertEqual(self.register().status_code, 302)
        page = self.client.get('/dashboard')
        self.assertEqual(page.status_code, 200)
        token = self.csrf_token(self.client.get('/dashboard')) if 'csrf_token' in page.get_data(as_text=True) else None
        if token is None:
            token_match = re.search(r'name="csrf_token"\s+value="([^"]+)"', page.get_data(as_text=True))
            self.assertIsNotNone(token_match)
            token = token_match.group(1)
        response = self.client.post('/logout', data={'csrf_token': token})
        self.assertEqual(response.status_code, 302)
        with self.client.session_transaction() as session:
            self.assertNotIn('user_id', session)
        self.assertEqual(self.client.get('/history').status_code, 302)

    def test_authentication_posts_require_csrf_token(self):
        response = self.client.post('/register', data={
            'full_name': 'Morgan Secure', 'email': 'morgan@example.test',
            'password': 'correct-horse-battery-42', 'confirm_password': 'correct-horse-battery-42',
        })
        self.assertEqual(response.status_code, 400)
        login_response = self.client.post('/login', data={
            'email': 'morgan@example.test', 'password': 'correct-horse-battery-42',
        })
        self.assertEqual(login_response.status_code, 400)
        with closing(sqlite3.connect(app_module.DB_PATH)) as conn:
            self.assertEqual(conn.execute('SELECT COUNT(*) FROM users').fetchone()[0], 0)

    def test_logout_requires_csrf_token(self):
        self.assertEqual(self.register().status_code, 302)
        response = self.client.post('/logout')
        self.assertEqual(response.status_code, 400)
        with self.client.session_transaction() as session:
            self.assertIn('user_id', session)

    def test_authenticated_scan_form_has_csrf_and_new_scans_are_user_owned(self):
        self.assertEqual(self.register().status_code, 302)
        form_page = self.client.get('/')
        token = self.csrf_token(form_page)
        analysis = {'available': False, 'failure_type': 'missing_key',
                    'message': 'AI is not configured.', 'summary': '',
                    'vulnerabilities': [], 'recommendations': []}
        with patch.object(app_module, 'analyze_code', return_value=analysis):
            response = self.client.post('/scan', data={
                'csrf_token': token,
                'language': 'python',
                'source_code': "password = 'test-secret-value'\n",
            })
        self.assertEqual(response.status_code, 200)
        with closing(sqlite3.connect(app_module.DB_PATH)) as conn:
            user_id = conn.execute('SELECT user_id FROM scans WHERE id = 1').fetchone()[0]
        self.assertEqual(user_id, 1)

    def test_first_registration_claims_legacy_scans_without_deleting_them(self):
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
            conn.executemany('''INSERT INTO scans
                (filename, scanned_at, issue_count, high_count, medium_count, low_count, source_code)
                VALUES (?, ?, ?, ?, ?, ?, ?)''', [
                    (f'legacy-{index}.py', '2025-01-01 10:00:00', 0, 0, 0, 0,
                     f'print("kept-{index}")') for index in range(11)
                ])
            conn.commit()

        app_module.init_db()
        response = self.register()
        self.assertEqual(response.status_code, 302)
        with closing(sqlite3.connect(app_module.DB_PATH)) as conn:
            rows = conn.execute('SELECT filename, source_code, user_id FROM scans ORDER BY id').fetchall()
            self.assertEqual(conn.execute('SELECT COUNT(*) FROM scans').fetchone()[0], 11)
        self.assertEqual(rows[0][0], 'legacy-0.py')
        self.assertEqual(rows[0][1], 'print("kept-0")')
        self.assertTrue(all(row[2] == 1 for row in rows))

    def test_user_cannot_open_another_users_report(self):
        self.assertEqual(self.register().status_code, 302)
        with closing(sqlite3.connect(app_module.DB_PATH)) as conn:
            other_id = conn.execute(
                'INSERT INTO users (full_name, email, password_hash, created_at) VALUES (?, ?, ?, ?)',
                ('Other User', 'other@example.test', 'not-used', '2026-01-01 00:00:00'),
            ).lastrowid
            conn.execute('''INSERT INTO scans
                (filename, scanned_at, issue_count, high_count, medium_count, low_count, source_code, user_id)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)''',
                ('other.py', '2026-01-01 00:00:00', 0, 0, 0, 0, 'print("private")', other_id))
            conn.commit()
        response = self.client.get('/report/1')
        self.assertEqual(response.status_code, 302)
        self.assertEqual(urlparse(response.location).path, '/history')


if __name__ == '__main__':
    unittest.main()
