from flask import Flask, render_template, request, redirect, url_for, flash, session, g
from pathlib import Path
from datetime import datetime
import sqlite3
import os
import json
import re
import secrets
from contextlib import contextmanager
from urllib.parse import urlsplit
from werkzeug.security import generate_password_hash, check_password_hash
from flask_wtf.csrf import CSRFProtect
from backend.scanner import scan_code
from backend.ai_service import analyze_code, generate_secure_fixes, unavailable_secure_fixes
from backend.java_scanner import scan_code as scan_java
from backend.javascript_scanner import scan_code as scan_javascript
from backend.language_detection import (
    LANGUAGES,
    detect_language,
    detect_source_language,
    language_from_extension,
)
from backend.scan_result import normalize_findings
from backend.classification import SEVERITY_LEVELS
from backend.risk import calculate_risk
from backend.risk import unique_static_findings

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / 'database' / 'securecode.db'
UPLOAD_DIR = BASE_DIR / 'uploads'
UPLOAD_DIR.mkdir(exist_ok=True)

app = Flask(__name__)
configured_secret_key = os.environ.get('SECRET_KEY')
if not configured_secret_key and os.environ.get('FLASK_ENV', '').lower() == 'production':
    raise RuntimeError('SECRET_KEY must be configured in the environment for production.')
app.secret_key = configured_secret_key or secrets.token_hex(32)
app.config['MAX_CONTENT_LENGTH'] = 1024 * 1024  # 1 MB
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Lax',
    SESSION_COOKIE_SECURE=os.environ.get(
        'SESSION_COOKIE_SECURE',
        'true' if os.environ.get('FLASK_ENV', '').lower() == 'production' else 'false',
    ).lower() in {'1', 'true', 'yes'},
    PERMANENT_SESSION_LIFETIME=8 * 60 * 60,
)
csrf = CSRFProtect(app)


@contextmanager
def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute('PRAGMA foreign_keys = ON')
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db():
    DB_PATH.parent.mkdir(exist_ok=True)
    with get_db() as conn:
        conn.execute('''CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            full_name TEXT NOT NULL,
            email TEXT NOT NULL COLLATE NOCASE UNIQUE,
            password_hash TEXT NOT NULL,
            created_at TEXT NOT NULL
        )''')
        conn.execute('''CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            filename TEXT NOT NULL,
            scanned_at TEXT NOT NULL,
            issue_count INTEGER NOT NULL,
            high_count INTEGER NOT NULL,
            medium_count INTEGER NOT NULL,
            low_count INTEGER NOT NULL,
            source_code TEXT NOT NULL
        )''')
        columns = {row['name'] for row in conn.execute('PRAGMA table_info(scans)')}
        migrations = {
            'ai_analysis': 'TEXT',
            'language': "TEXT NOT NULL DEFAULT 'python'",
            'findings_json': 'TEXT',
            'selected_language': "TEXT NOT NULL DEFAULT 'python'",
            'detected_language': 'TEXT',
            'language_confirmed': 'INTEGER NOT NULL DEFAULT 0',
            'ai_fixes': 'TEXT',
            'user_id': 'INTEGER REFERENCES users(id)',
        }
        for column, definition in migrations.items():
            if column not in columns:
                conn.execute(f'ALTER TABLE scans ADD COLUMN {column} {definition}')


@app.before_request
def load_logged_in_user():
    user_id = session.get('user_id')
    g.user = None
    if user_id is not None:
        with get_db() as conn:
            g.user = conn.execute(
                'SELECT id, full_name, email FROM users WHERE id = ?', (user_id,)
            ).fetchone()
        if g.user is None:
            session.clear()

    public_endpoints = {'login', 'register', 'static'}
    if request.endpoint not in public_endpoints and g.user is None:
        if request.method == 'GET':
            return redirect(url_for('login', next=request.full_path.rstrip('?')))
        return redirect(url_for('login'))


@app.context_processor
def inject_current_user():
    return {'current_user': getattr(g, 'user', None)}


def _safe_next_url(target):
    if not target:
        return url_for('dashboard')
    parsed = urlsplit(target)
    if parsed.scheme or parsed.netloc or not target.startswith('/') or target.startswith('//'):
        return url_for('dashboard')
    return target


@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'GET':
        return render_template('register.html')

    full_name = request.form.get('full_name', '').strip()
    email = request.form.get('email', '').strip().lower()
    password = request.form.get('password', '')
    confirm_password = request.form.get('confirm_password', '')
    errors = []

    if len(full_name) < 2 or len(full_name) > 120:
        errors.append('Enter your full name (2–120 characters).')
    if (len(email) > 254 or not re.fullmatch(r'[^\s@]+@[^\s@]+\.[^\s@]+', email)):
        errors.append('Enter a valid email address.')
    if len(password) < 12 or len(password) > 256:
        errors.append('Password must be between 12 and 256 characters.')
    if password != confirm_password:
        errors.append('Passwords do not match.')

    if errors:
        return render_template('register.html', errors=errors, full_name=full_name, email=email), 400

    try:
        with get_db() as conn:
            existing = conn.execute('SELECT id FROM users WHERE email = ? COLLATE NOCASE', (email,)).fetchone()
            if existing:
                return render_template(
                    'register.html', errors=['An account with that email address already exists.'],
                    full_name=full_name, email=email,
                ), 409

            existing_users = conn.execute('SELECT COUNT(*) FROM users').fetchone()[0]
            cursor = conn.execute(
                'INSERT INTO users (full_name, email, password_hash, created_at) VALUES (?, ?, ?, ?)',
                (full_name, email, generate_password_hash(password), datetime.now().strftime('%Y-%m-%d %H:%M:%S')),
            )
            user_id = cursor.lastrowid
            if existing_users == 0:
                # One-time ownership transfer of pre-auth scan history to the first account.
                conn.execute('UPDATE scans SET user_id = ? WHERE user_id IS NULL', (user_id,))
    except sqlite3.IntegrityError:
        return render_template(
            'register.html', errors=['An account with that email address already exists.'],
            full_name=full_name, email=email,
        ), 409

    session.clear()
    session['user_id'] = user_id
    session.permanent = True
    flash('Your account was created successfully.', 'success')
    return redirect(url_for('dashboard'))


@app.route('/login', methods=['GET', 'POST'])
def login():
    next_url = request.args.get('next', '') if request.method == 'GET' else request.form.get('next', '')
    if request.method == 'GET':
        return render_template('login.html', next_url=next_url)

    email = request.form.get('email', '').strip().lower()
    password = request.form.get('password', '')
    with get_db() as conn:
        user = conn.execute('SELECT * FROM users WHERE email = ? COLLATE NOCASE', (email,)).fetchone()
    if user is None or not check_password_hash(user['password_hash'], password):
        return render_template(
            'login.html', errors=['Email or password is incorrect.'], email=email,
            next_url=next_url,
        ), 401

    session.clear()
    session['user_id'] = user['id']
    session.permanent = True
    flash('You are now signed in.', 'success')
    return redirect(_safe_next_url(next_url))


@app.route('/logout', methods=['POST'])
def logout():
    session.clear()
    flash('You have been signed out.', 'success')
    return redirect(url_for('login'))


def render_index(language_warning=None, source_code='', selected_language='auto',
                 confirm_language=None, detected_language=None, pending_filename=''):
    with get_db() as conn:
        total_scans = conn.execute('SELECT COUNT(*) FROM scans WHERE user_id = ?', (g.user['id'],)).fetchone()[0]
        total_issues = conn.execute('SELECT COALESCE(SUM(issue_count), 0) FROM scans WHERE user_id = ?', (g.user['id'],)).fetchone()[0]
        recent = conn.execute('''SELECT id, filename, scanned_at, issue_count, language FROM scans
            WHERE user_id = ? ORDER BY id DESC LIMIT 5''', (g.user['id'],)).fetchall()
    return render_template('index.html', total_scans=total_scans, total_issues=total_issues,
                           recent=recent, language_warning=language_warning,
                           source_code=source_code, selected_language=selected_language,
                           confirm_language=confirm_language,
                           detected_language=detected_language,
                           pending_filename=pending_filename)


@app.route('/')
def index():
    return render_index()


def load_scan_findings(record, language):
    """Load persisted static findings or reconstruct them for legacy scans."""
    try:
        findings = json.loads(record['findings_json']) if record['findings_json'] else None
        if not isinstance(findings, list):
            findings = None
    except (TypeError, json.JSONDecodeError):
        findings = None
    if findings is None:
        legacy_scanner = scan_code if language == 'python' else {
            'java': scan_java, 'javascript': scan_javascript
        }[language]
        findings = legacy_scanner(record['source_code'])
    return normalize_findings(findings, language)


@app.route('/dashboard')
def dashboard():
    with get_db() as conn:
        records = conn.execute('''
            SELECT id, filename, scanned_at, issue_count, high_count, medium_count,
                   low_count, source_code, language, findings_json
            FROM scans WHERE user_id = ? ORDER BY id DESC
        ''', (g.user['id'],)).fetchall()

    language_summary = {
        language: {'scans': 0, 'findings': 0}
        for language in LANGUAGES
    }
    severity_summary = {severity: 0 for severity in SEVERITY_LEVELS}
    risk_distribution = {'Critical': 0, 'High': 0, 'Medium': 0, 'Low': 0, 'Informational': 0}
    recent_scans = []
    total_static_findings = 0

    for record in records:
        language = record['language'] if record['language'] in LANGUAGES else 'python'
        findings = unique_static_findings(load_scan_findings(record, language))
        scan_risk = calculate_risk(findings)
        total_static_findings += scan_risk['finding_count']
        language_summary[language]['scans'] += 1
        language_summary[language]['findings'] += scan_risk['finding_count']
        for severity, count in scan_risk['distribution'].items():
            severity_summary[severity] += count
        risk_distribution[scan_risk['level']] += 1

        if len(recent_scans) < 10:
            recent_scans.append({
                'id': record['id'],
                'filename': record['filename'],
                'scanned_at': record['scanned_at'],
                'language': language,
                'issue_count': scan_risk['finding_count'],
                'risk_level': scan_risk['level'],
                'risk_score': scan_risk['score'],
            })

    return render_template(
        'dashboard.html',
        total_scans=len(records),
        total_static_findings=total_static_findings,
        severity_summary=severity_summary,
        language_summary=language_summary,
        risk_distribution=risk_distribution,
        recent_scans=recent_scans,
        risk_levels=('Critical', 'High', 'Medium', 'Low', 'Informational'),
    )


@app.route('/scan', methods=['POST'])
def scan():
    pasted_code = request.form.get('source_code', '')
    uploaded = request.files.get('code_file')
    filename = 'pasted_code'
    code = pasted_code
    has_upload = bool(uploaded and uploaded.filename)
    pending_filename = ''

    if has_upload:
        filename = Path(uploaded.filename).name
        if not language_from_extension(filename):
            return render_index(
                language_warning='Choose a supported source file: .py, .java, .js, .mjs, or .cjs.',
                selected_language=request.form.get('language', 'auto'))
        try:
            code = uploaded.read().decode('utf-8')
        except UnicodeDecodeError:
            return render_index(
                language_warning='The uploaded file must use UTF-8 text encoding.',
                selected_language=request.form.get('language', 'auto'))
    else:
        pending_filename = Path(request.form.get('pending_filename', '')).name
        if pending_filename and not language_from_extension(pending_filename):
            pending_filename = ''
        if pending_filename:
            filename = pending_filename

    selected_language = request.form.get('language', 'python').strip().lower()
    if selected_language != 'auto' and selected_language not in LANGUAGES:
        return render_index(
            language_warning='Unsupported language selection. Choose Python, Java, JavaScript, or Auto-detect.',
            source_code=code, selected_language='auto')
    if not code.strip():
        return render_index(
            language_warning='Paste source code or choose a supported source file.',
            selected_language=selected_language, pending_filename=pending_filename)
    if len(code.encode('utf-8')) > 1024 * 1024:
        return render_index(
            language_warning='The code file is larger than the 1 MB limit.',
            source_code=code, selected_language=selected_language,
            pending_filename=pending_filename)

    has_filename_signal = has_upload or bool(pending_filename)
    extension_language = language_from_extension(filename) if has_filename_signal else None
    detected_language = detect_source_language(code)
    language = detect_language(code, filename if has_filename_signal else None, selected_language)
    confirm_language = request.form.get('confirm_language', '').strip().lower()
    if selected_language == 'auto' and confirm_language in LANGUAGES:
        language = confirm_language
    if language not in LANGUAGES:
        message = ('Source appears to contain mixed-language code. Select a language to scan.'
                   if detected_language == 'mixed' else
                   'Could not confidently detect this source. Select Python, Java, or JavaScript.')
        return render_index(language_warning=message, source_code=code,
                            selected_language=selected_language,
                            detected_language=detected_language,
                            pending_filename=pending_filename)

    mismatch = detected_language == 'mixed'
    mismatch = mismatch or (detected_language in LANGUAGES and detected_language != language)
    mismatch = mismatch or bool(extension_language and extension_language != language)
    language_confirmed = bool(confirm_language == language and confirm_language in LANGUAGES)
    if mismatch and not language_confirmed:
        signals = []
        if extension_language:
            signals.append(f'file extension indicates {extension_language.capitalize()}')
        if detected_language == 'mixed':
            signals.append('source appears to contain mixed-language code')
        elif detected_language in LANGUAGES:
            signals.append(f'source appears to be {detected_language.capitalize()}')
        signal_text = ' and '.join(signals) or 'the source could not be confidently classified'
        return render_index(
            language_warning=(f'Language mismatch: {signal_text}, but this scan would use '
                              f'{language.capitalize()}. Confirm to continue or change the language.'),
            source_code=code, selected_language=selected_language,
            confirm_language=language, detected_language=detected_language,
            pending_filename=filename if has_filename_signal else '')

    if filename == 'pasted_code':
        extension = {'python': '.py', 'java': '.java', 'javascript': '.js'}[language]
        filename += extension

    scanner = {
        'python': scan_code,
        'java': scan_java,
        'javascript': scan_javascript,
    }[language]
    findings = normalize_findings(scanner(code), language)
    risk = calculate_risk(findings)
    counts = risk['distribution']
    try:
        ai_analysis = analyze_code(code, findings, language=language)
    except Exception:
        ai_analysis = {
            'available': False,
            'message': 'AI analysis is temporarily unavailable. The rule-based scan is complete.',
            'summary': '',
            'vulnerabilities': [],
            'recommendations': [],
        }
    ai_failure_type = ai_analysis.get('failure_type')
    if ai_failure_type in {'missing_key', 'rate_limit', 'authentication', 'timeout', 'provider_error'}:
        ai_fixes = unavailable_secure_fixes(
            findings,
            f"Code-fix request skipped because the Groq {ai_failure_type.replace('_', ' ')} failure was already detected. {ai_analysis['message']}",
            failure_type=ai_failure_type,
        )
    else:
        try:
            ai_fixes = generate_secure_fixes(code, findings, language=language)
        except Exception:
            ai_fixes = unavailable_secure_fixes(
                findings,
                'AI code fixes are temporarily unavailable. Static findings are unaffected.',
                failure_type='provider_error',
            )
    scanned_at = datetime.now().strftime('%Y-%m-%d %H:%M:%S')

    with get_db() as conn:
        cursor = conn.execute('''INSERT INTO scans
            (filename, scanned_at, issue_count, high_count, medium_count, low_count, source_code,
             ai_analysis, language, findings_json, selected_language, detected_language, language_confirmed,
             ai_fixes, user_id)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)''',
            (filename, scanned_at, len(findings), counts['High'], counts['Medium'], counts['Low'],
             code, json.dumps(ai_analysis, ensure_ascii=False), language,
             json.dumps(findings, ensure_ascii=False), selected_language,
             detected_language if detected_language in LANGUAGES or detected_language == 'mixed' else None,
             int(language_confirmed), json.dumps(ai_fixes, ensure_ascii=False), g.user['id']))
        scan_id = cursor.lastrowid

    return render_template('report.html', findings=findings, counts=counts, filename=filename,
                           scanned_at=scanned_at, scan_id=scan_id, source_code=code,
                           ai_analysis=ai_analysis, language=language,
                           selected_language=selected_language,
                           detected_language=detected_language,
                           language_confirmed=language_confirmed,
                           risk=risk, severity_levels=SEVERITY_LEVELS,
                           ai_fixes=ai_fixes)


@app.route('/history')
def history():
    with get_db() as conn:
        scans = conn.execute('''SELECT id, filename, scanned_at, issue_count, high_count, language, selected_language
            FROM scans WHERE user_id = ? ORDER BY id DESC''', (g.user['id'],)).fetchall()
    return render_template('history.html', scans=scans)


@app.route('/report/<int:scan_id>')
def saved_report(scan_id):
    with get_db() as conn:
        record = conn.execute('SELECT * FROM scans WHERE id = ? AND user_id = ?',
                              (scan_id, g.user['id'])).fetchone()
    if record is None:
        flash('Scan report not found.', 'error')
        return redirect(url_for('history'))
    language = record['language'] if record['language'] in LANGUAGES else 'python'
    selected_language = record['selected_language'] if record['selected_language'] else language
    detected_language = record['detected_language']
    findings = load_scan_findings(record, language)
    risk = calculate_risk(findings)
    counts = risk['distribution']
    try:
        ai_analysis = json.loads(record['ai_analysis']) if record['ai_analysis'] else {
            'available': False,
            'message': 'AI analysis is unavailable for this saved scan.',
            'summary': '',
            'vulnerabilities': [],
            'recommendations': [],
        }
    except (TypeError, json.JSONDecodeError):
        ai_analysis = {
            'available': False,
            'message': 'AI analysis is unavailable for this saved scan.',
            'summary': '',
            'vulnerabilities': [],
            'recommendations': [],
        }
    try:
        ai_fixes = json.loads(record['ai_fixes']) if record['ai_fixes'] else {
            'available': False,
            'message': 'No AI code-fix suggestions were saved for this scan. Run a new scan to request suggestions.',
            'fixes': [],
        }
        if not isinstance(ai_fixes, dict) or not isinstance(ai_fixes.get('fixes'), list):
            raise ValueError('Invalid saved AI fixes')
    except (TypeError, ValueError, json.JSONDecodeError):
        ai_fixes = {
            'available': False,
            'message': 'Saved AI code-fix suggestions are unavailable for this scan.',
            'fixes': [],
        }
    return render_template('report.html', findings=findings, counts=counts, filename=record['filename'],
                           scanned_at=record['scanned_at'], scan_id=record['id'], source_code=record['source_code'],
                           ai_analysis=ai_analysis, language=language,
                           selected_language=selected_language,
                           detected_language=detected_language,
                           language_confirmed=bool(record['language_confirmed']),
                           risk=risk, severity_levels=SEVERITY_LEVELS,
                           ai_fixes=ai_fixes)


@app.errorhandler(413)
def too_large(_error):
    flash('Upload is too large. Maximum allowed size is 1 MB.', 'error')
    return redirect(url_for('index'))


init_db()

if __name__ == '__main__':
    app.run(host='127.0.0.1', port=int(os.environ.get('PORT', 5000)), debug=True)
