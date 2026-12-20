# SecureCode AI

SecureCode AI is a Flask-based application security workspace for reviewing Python, Java, and JavaScript source code. It combines deterministic, rule-based static checks with optional Groq-powered explanations and code-fix suggestions, then keeps scan reports in a local SQLite database.

> **Important:** Static findings are heuristic indicators, not proof of exploitability. AI-generated analysis and fixes are suggestions that require developer review. Submitted source is read as text and is never executed by this application.

## Problem statement

Developers need a fast way to spot common security mistakes and understand how to remediate them. SecureCode AI brings selected static checks, language-aware AI assistance, risk summaries, and saved reports into one small self-hosted application. Static results remain available even if Groq is not configured or is unavailable.

## Key features

- Paste source code or upload supported files up to 1 MB.
- Select Python, Java, JavaScript, or use conservative language auto-detection.
- Detect likely language mismatches and ask for confirmation before scanning.
- Run language-specific static heuristics and report severity, line, and CWE metadata.
- View AI analysis separately from static findings.
- Request per-finding AI replacement snippets in the AI Secure Code Fixer. Suggestions are never applied automatically.
- Calculate an internal 0–100 heuristic risk score; this is **not a CVSS score**.
- Register and sign in with Werkzeug password hashing and CSRF-protected forms.
- View a personal security dashboard, scan history, and printable saved reports.
- Keep scans and accounts in SQLite. On first registration, legacy unowned scans are assigned to that first account without deleting records.

## Supported languages and file extensions

| Language | Extensions | Example static checks |
| --- | --- | --- |
| Python | `.py` | SQL construction, hard-coded credentials, `eval`/`exec`, command invocation, pickle, weak hashes, disabled TLS verification, obvious untrusted file paths, debug mode |
| Java | `.java` | SQL passed to JDBC `Statement`, command construction, hard-coded credentials, object deserialization, trust-all TLS, weak hashes |
| JavaScript | `.js`, `.mjs`, `.cjs` | SQL construction, dynamic evaluation, child-process command construction, hard-coded secrets, disabled TLS validation, weak hashes, dynamic `innerHTML` |

Detection is intentionally limited and heuristic. It is not a full language parser, data-flow engine, or comprehensive SAST product. Rules can produce false positives and false negatives.

## Technology stack

- **Application:** Python 3.12, Flask 3.1, Jinja templates
- **Static analysis:** Project-maintained Python, Java, and JavaScript heuristic scanners
- **AI assistance:** Groq Python SDK using `openai/gpt-oss-120b` (optional)
- **Authentication:** Flask sessions, Flask-WTF CSRF protection, Werkzeug password hashing
- **Persistence:** SQLite
- **Serving:** Flask development server locally; Gunicorn is included for deployment
- **Tests:** Python `unittest` with mocked AI provider responses

## System architecture and workflow

```text
Browser
  ├─ Register / sign in (CSRF-protected forms; hashed passwords)
  └─ Authenticated scan request (paste or supported file)
       ├─ Validate size, extension, selected/detected language
       ├─ Run the matching deterministic scanner on source text only
       ├─ Classify findings (severity/CWE) and calculate internal heuristic risk
       ├─ Optionally request Groq explanation and per-finding fix suggestions
       │    └─ AI failures fall back; they do not prevent static scanning
       ├─ Store scan, static findings, and AI output in SQLite
       └─ Render report, dashboard, history, and print view
```

Static findings are the source of the displayed heuristic risk score. AI-generated observations and suggestions are stored separately and do not inflate the static score. AI requests send source excerpts to Groq when a key is configured; only submit code you are authorized to share with that provider.

## Project folder structure

```text
SecureCode-AI/
├── app.py                         # Flask routes, authentication, persistence, orchestration
├── backend/
│   ├── scanner.py                 # Python static rules
│   ├── java_scanner.py            # Java static rules
│   ├── javascript_scanner.py      # JavaScript static rules
│   ├── language_detection.py      # Extension and conservative source detection
│   ├── classification.py          # Severity/CWE metadata and normalization
│   ├── risk.py                    # Internal heuristic risk calculation
│   ├── scan_result.py             # Shared finding format
│   └── ai_service.py              # Optional Groq analysis and secure-fix suggestions
├── database/                      # Local SQLite database (ignored by Git)
├── static/
│   ├── css/style.css              # Existing component styles
│   ├── css/premium.css            # Dark responsive design system
│   └── js/                        # Sidebar, scan UI, and copy interactions
├── templates/                     # Scanner, dashboard, auth, history, report
├── test_*.py                      # Scanner, route, auth, AI, and risk tests
├── .env.example                   # Safe configuration template
├── .gitignore
├── requirements.txt
├── Procfile
└── runtime.txt
```

## Installation and setup (Windows PowerShell)

The checked-in runtime target is Python 3.12.8. Use Python 3.12 for the closest match.

1. Open PowerShell in the `SecureCode-AI` project directory.
2. Create and activate a virtual environment:

   ```powershell
   py -3.12 -m venv .venv
   .\.venv\Scripts\Activate.ps1
   ```

   If PowerShell blocks activation, use the venv interpreter directly or follow your organization’s PowerShell policy; do not lower machine-wide security settings just for this project.

3. Install dependencies:

   ```powershell
   python -m pip install --upgrade pip
   python -m pip install -r requirements.txt
   ```

4. Create your local configuration from the safe template:

   ```powershell
   Copy-Item .env.example .env
   ```

5. Edit `.env` locally. Set `GROQ_API_KEY` only if you want AI assistance. Set `SECRET_KEY` to a long, random value, especially for deployments. **Never commit `.env` or put real credentials in this template.**

   To generate a random secret key locally without sharing it:

   ```powershell
   python -c "import secrets; print(secrets.token_hex(32))"
   ```

   Paste the generated value directly into your local `.env` file. `.env` is ignored by Git; `.env.example` contains placeholders only.

## Configure Groq with `.env.example`

`.env.example` documents the variables used by the app and contains no live credentials. Copy it to `.env`, then replace the placeholder values locally:

- `GROQ_API_KEY`: optional Groq API key for analysis and secure-fix suggestions.
- `SECRET_KEY`: long, random Flask session signing secret; required when `FLASK_ENV=production`.
- `SESSION_COOKIE_SECURE`: set to `true` when the application is served over HTTPS. Leave `false` for local HTTP development.

Without a Groq key, static scanning, reports, and risk scoring still work; AI features display a graceful unavailable state. Groq may also impose rate limits or quota. AI assistance sends source excerpts to Groq, so do not submit confidential or restricted code unless your organization permits that transfer.

## Run the Flask application

From the project directory with the virtual environment active:

```powershell
python app.py
```

Open <http://127.0.0.1:5000>. Create an account, sign in, and use **Scan Code**, **Dashboard**, and **Scan History** from the sidebar.

For a production server, use the provided Procfile command (`gunicorn app:app`), configure `SECRET_KEY` and `SESSION_COOKIE_SECURE=true` in the hosting platform, serve over HTTPS, and use persistent storage for `database/securecode.db` if local SQLite history must survive redeploys.

## Run the test suite

Run all unit and integration tests from the project directory:

```powershell
python -m unittest discover -v
```

AI-related tests use mocked responses and do not need a live Groq request. Tests use temporary SQLite databases and do not reset your local application database.

## Screenshots

Add sanitized screenshots here before publishing. Do not include real source code, email addresses, API keys, session cookies, or other private information.

| View | Screenshot |
| --- | --- |
| Security Dashboard | `docs/screenshots/dashboard.png` *(placeholder)* |
| Code Scanner | `docs/screenshots/scanner.png` *(placeholder)* |
| Scan Report and AI Fixer | `docs/screenshots/report.png` *(placeholder)* |
| Sign in / Registration | `docs/screenshots/auth.png` *(placeholder)* |

## Security considerations and limitations

- Uploaded and pasted source is treated as text and never executed.
- Authentication uses Werkzeug password hashes; passwords are not stored in plain text. Registration, login, scan, and logout forms use CSRF protection.
- Flask sessions require a strong `SECRET_KEY`. In production, set it through the hosting provider’s secret configuration and serve over HTTPS so secure cookies can be enabled (`SESSION_COOKIE_SECURE=true`).
- `.env`, local databases, uploaded files, logs, virtual environments, and Python artifacts are excluded by `.gitignore`. Review `git status` before committing.
- When enabled, AI requests send source excerpts and finding context to Groq. Provider errors, quotas, and timeouts do not stop static scans.
- Static patterns are incomplete and may miss vulnerabilities or report safe patterns. CWE mapping and severity are classifications, not proof of exploitability.
- The 0–100 risk score is an internal heuristic based on static finding severity/count, not CVSS and not a guarantee of application risk.
- AI analysis and generated code may be inaccurate or incomplete. Review, test, and adapt any suggestions. They are never automatically applied or executed.
- The app currently has no password reset, email verification, account recovery, rate limiting, roles, or multi-factor authentication. Use appropriate deployment controls before exposing it publicly.

## Future enhancements

- Broader parser-aware static analysis and additional security rules.
- Configurable data-retention and scan deletion controls.
- Account recovery and email verification.
- Background jobs and provider quota/cost visibility.
- Exportable reports and CI integration.
- More detailed audit logging and deployment hardening.

## Author and contributions

**Author:** Deepika pilli.
**GitHub:** [Deepika-Pilli](https://github.com/Deepika-Pilli)

Contributions are welcome. For changes, please open an issue describing the problem or proposal, then submit a focused pull request with tests. Do not include real credentials, private source code, local databases, or personal scan data in contributions.
