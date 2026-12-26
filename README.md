# Secure Authentication System — Auth Lab

A local identity-and-access-control learning project for a cybersecurity portfolio. Auth Lab demonstrates the journey from account creation to multi-factor sign-in, a protected dashboard, and server-side session revocation. It runs solely on the local machine and contains no real user accounts, credentials or network telemetry.

> **Educational prototype, not a production authentication service.** Use a fictional username and a unique lab-only password. Do not expose the server to a LAN or the internet or enter sensitive information.

## Features

- Password validation and salted scrypt hashing using Werkzeug; no plaintext passwords in SQLite.
- Mandatory TOTP enrollment using PyOTP, with six-digit codes, limited clock tolerance, and counter-based replay rejection.
- Five unsuccessful attempts lock the corresponding password or MFA factor for 60 seconds. A separate source-address throttle restricts registration, login and MFA attempts.
- Opaque session IDs with hashed server-side storage, session rotation at each authentication transition, expiry, revocation on logout, and guarded routes.
- CSRF protection on all state-changing form submissions, parameterized SQL, escaped templates, restrictive security headers, HttpOnly and SameSite cookies.
- Responsive, accessible HTML forms with descriptive labels and a locally served stylesheet.

## Requirements

Python 3.11 or later, a terminal and browser, and any compatible TOTP authenticator app. Install the pinned direct dependencies from the provided requirements file. The first installation downloads packages from PyPI; the running application itself makes no outbound requests.

## Getting started (Kali Linux / macOS)

```bash
git clone https://github.com/mansaMark-hash/secure-authentication-system.git
cd secure-authentication-system
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python app.py
```

Windows PowerShell: use `py -m venv .venv` and `.venv\Scripts\python.exe -m pip install -r requirements.txt`, then `.venv\Scripts\python.exe app.py`.

Open **http://127.0.0.1:5000** in your own browser. If port 5000 is busy, use `python app.py --port 5001` and open the corresponding local address. Stop the server with Ctrl+C when finished.

### Walk through the demo

1. Choose **Create a local account** and enter a fictional username and lab-only password (12–128 characters).
2. In your authenticator app, add a TOTP account manually using the setup key displayed in the lab. Use SHA-1, six digits, 30-second period. Avoid syncing this key to a shared account.
3. Enter the current code. You should arrive at the protected dashboard.
4. Sign out. Sign in again and enter a *fresh* code. An already accepted code is rejected, so wait for the next 30-second interval if necessary.
5. While signed out, navigate directly to `/dashboard`; the lab redirects to sign-in.

Read the [security model](docs/security-model.md) for a walkthrough of the controls, and the [learning and demo guide](docs/learning-guide.md) for exercises.

## Tests

```bash
python -m unittest discover -s tests -v
```

The 19 tests cover registration, hashing, mandatory MFA, replay rejection, separate factor lockouts, source throttling, logout, session rotation and expiration, CSRF, input validation, security headers, and a full real entry-point test over loopback HTTP. The automated tests use temporary databases and synthetic accounts. CI repeats the tests on supported Python versions.

## Project structure

```text
app.py                     Flask application, SQLite schema and authentication logic
templates/                 Login, registration, enrollment, MFA, dashboard, error
static/style.css           Responsive interface
tests/test_app.py           Route and security-behavior tests
tests/test_live.py          Real server and HTML form integration test
docs/                      Security model and learning guide
.github/workflows/ci.yml    Automated test workflow
requirements.txt           Pinned direct dependencies
.gitignore                 Excludes databases, credentials and Python build artifacts
```

The default database is created as `instance/auth.sqlite3` on the first run. To isolate a separate lab, use `python app.py --database path/to/lab.sqlite3`. Do not commit, share or upload either database: it contains sensitive authentication materials.

## Limitations

This deliberately small prototype is not independently security-audited and is not suitable for real accounts. Local HTTP is used because the server binds only to loopback; the Secure cookie flag is off in this mode, with a configuration option tested for TLS use. The SQLite database contains plaintext TOTP seeds; production systems require protected keys and secrets, proper TLS and deployment controls, a vetted identity service, robust abuse prevention, account recovery, password reset, auditing, and operational monitoring. Account-name availability during registration is visible. Lockouts can be abused to deny access and the source limiter treats all local clients as one source; these are deliberate teaching tradeoffs.

## Attribution

AI-assisted educational project, prepared for Mark's learning portfolio. Review the implementation, run the tests and complete the exercises before presenting it as your own technical experience. No claim of production deployment, independent authorship or professional security certification is made.
