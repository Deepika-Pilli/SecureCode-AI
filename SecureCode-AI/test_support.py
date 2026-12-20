"""Helpers for route tests that now require authenticated users."""
import sqlite3
from datetime import datetime

from werkzeug.security import generate_password_hash


def create_test_user(db_path, email='test@example.test'):
    conn = sqlite3.connect(db_path)
    try:
        cursor = conn.execute(
            'INSERT INTO users (full_name, email, password_hash, created_at) VALUES (?, ?, ?, ?)',
            ('Test User', email, generate_password_hash('test-password-12345'),
             datetime.now().strftime('%Y-%m-%d %H:%M:%S')),
        )
        conn.commit()
        return cursor.lastrowid
    finally:
        conn.close()


def authenticate_test_client(client, user_id):
    with client.session_transaction() as session:
        session['user_id'] = user_id
