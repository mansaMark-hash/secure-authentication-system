"""An educational, loopback-only Flask authentication lab."""
import argparse
import hashlib
import hmac
import os
import re
import secrets
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path

import pyotp
from flask import Flask, g, redirect, render_template, request, url_for
from werkzeug.security import check_password_hash, generate_password_hash

USERNAME = re.compile(r"[a-z0-9][a-z0-9_.-]{2,31}\Z")
CODE = re.compile(r"[0-9]{6}\Z")
TOKEN = re.compile(r"[A-Za-z0-9_-]{43}\Z")
LOCK_SECONDS = 60
MAX_FAILURES = 5
ANON_SECONDS = 900
PENDING_SECONDS = 300
AUTH_SECONDS = 1800
SOURCE_WINDOW = 60
SOURCE_LIMIT = 30

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    mfa_secret TEXT NOT NULL,
    enrolled INTEGER NOT NULL DEFAULT 0,
    last_counter INTEGER NOT NULL DEFAULT -1,
    password_failures INTEGER NOT NULL DEFAULT 0,
    password_locked_until INTEGER NOT NULL DEFAULT 0,
    mfa_failures INTEGER NOT NULL DEFAULT 0,
    mfa_locked_until INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS sessions (
    digest TEXT PRIMARY KEY,
    csrf TEXT NOT NULL,
    user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
    stage TEXT NOT NULL,
    expires INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS throttles (
    source TEXT NOT NULL,
    action TEXT NOT NULL,
    window INTEGER NOT NULL,
    count INTEGER NOT NULL,
    PRIMARY KEY(source, action)
);
"""


def digest(token):
    return hashlib.sha256(token.encode("ascii")).hexdigest()


def normalize_username(value):
    return value.strip().lower()


def create_app(config=None):
    app = Flask(__name__, instance_relative_config=True)
    app.config.update(
        DATABASE=str(Path(app.instance_path) / "auth.sqlite3"),
        COOKIE_SECURE=False,
        MAX_CONTENT_LENGTH=8192,
        TRUSTED_HOSTS=["localhost", "127.0.0.1", "[::1]"],
        CLOCK=time.time,
    )
    if config:
        app.config.update(config)
    # Set a restrictive directory/file mode for the local lab.
    database = Path(app.config["DATABASE"])
    database.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    descriptor = os.open(database, os.O_CREAT | os.O_RDWR, 0o600)
    os.close(descriptor)
    with sqlite3.connect(database) as connection:
        connection.executescript(SCHEMA)
    # Equalize expensive password checks for existing and unknown users.
    dummy_hash = generate_password_hash(secrets.token_urlsafe(32), method="scrypt:32768:8:1")

    def now():
        return int(app.config["CLOCK"]())

    def db():
        if "db" not in g:
            g.db = sqlite3.connect(database, timeout=10, isolation_level=None)
            g.db.row_factory = sqlite3.Row
            g.db.execute("PRAGMA foreign_keys=ON")
        return g.db

    @contextmanager
    def transaction():
        connection = db()
        connection.execute("BEGIN IMMEDIATE")
        try:
            yield
        except BaseException:
            connection.execute("ROLLBACK")
            raise
        else:
            connection.execute("COMMIT")

    @app.teardown_appcontext
    def close_db(_error):
        if "db" in g:
            g.db.close()

    def start_session(stage="anonymous", user_id=None):
        if g.get("session"):
            db().execute("DELETE FROM sessions WHERE digest=?", (g.session["digest"],))
        token = secrets.token_urlsafe(32)
        expiration = now() + (
            ANON_SECONDS if stage == "anonymous" else
            AUTH_SECONDS if stage == "authenticated" else PENDING_SECONDS
        )
        db().execute(
            "INSERT INTO sessions VALUES (?, ?, ?, ?, ?)",
            (digest(token), secrets.token_urlsafe(32), user_id, stage, expiration),
        )
        g.session = db().execute(
            "SELECT * FROM sessions WHERE digest=?", (digest(token),)
        ).fetchone()
        g.new_token = token

    @app.before_request
    def load_session():
        if request.endpoint == "static":
            return
        g.session = None
        db().execute("DELETE FROM sessions WHERE expires <= ?", (now(),))
        supplied = request.cookies.get("auth_session", "")
        if TOKEN.fullmatch(supplied):
            g.session = db().execute(
                "SELECT * FROM sessions WHERE digest=? AND expires>?",
                (digest(supplied), now()),
            ).fetchone()
        if g.session is None:
            start_session()
        if request.method == "POST":
            supplied_csrf = request.form.get("csrf", "")
            if not hmac.compare_digest(
                supplied_csrf.encode("utf-8"), g.session["csrf"].encode("ascii")
            ):
                return page("error.html", status=400, message="Request rejected. Return home and retry.")

    @app.after_request
    def headers(response):
        response.headers.update({
            "Cache-Control": "no-store",
            "Content-Security-Policy": "default-src 'none'; style-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
            "Referrer-Policy": "no-referrer",
            "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
        })
        if "new_token" in g:
            response.set_cookie(
                "auth_session", g.new_token, httponly=True, samesite="Strict",
                secure=app.config["COOKIE_SECURE"], path="/",
                max_age=max(0, g.session["expires"] - now()),
            )
        return response

    def page(template, status=200, **context):
        return render_template(template, csrf=g.session["csrf"], **context), status

    def allowed_source(action):
        # Only trust the socket address; do not trust forwarded headers.
        source = request.remote_addr or "local"
        instant = now()
        db().execute("DELETE FROM throttles WHERE window <= ?", (instant - SOURCE_WINDOW,))
        row = db().execute(
            "SELECT count FROM throttles WHERE source=? AND action=?",
            (source, action),
        ).fetchone()
        if row and row["count"] >= SOURCE_LIMIT:
            return False
        db().execute(
            """INSERT INTO throttles VALUES (?, ?, ?, 1)
            ON CONFLICT(source, action) DO UPDATE SET count=count+1""",
            (source, action, instant),
        )
        return True

    def current_user():
        return db().execute("SELECT * FROM users WHERE id=?", (g.session["user_id"],)).fetchone()

    def set_failure(user, factor):
        # factor is an internal fixed identifier, never user input.
        failures = user[f"{factor}_failures"]
        if user[f"{factor}_locked_until"] and user[f"{factor}_locked_until"] <= now():
            failures = 0
        failures += 1
        lock = now() + LOCK_SECONDS if failures >= MAX_FAILURES else 0
        db().execute(
            f"UPDATE users SET {factor}_failures=?, {factor}_locked_until=? WHERE id=?",
            (failures, lock, user["id"]),
        )

    def available_counter(user, supplied):
        if not CODE.fullmatch(supplied):
            return None
        totp = pyotp.TOTP(user["mfa_secret"])
        counter = now() // totp.interval
        # Use PyOTP for generating RFC 6238 values. Compare only valid
        # neighboring counters, and enforce monotonic replay protection.
        for candidate in (counter, counter - 1, counter + 1):
            if candidate >= 0 and candidate > user["last_counter"]:
                expected = totp.at(candidate * totp.interval)
                if hmac.compare_digest(supplied, expected):
                    return candidate
        return None

    @app.get("/")
    def home():
        destination = {
            "anonymous": "login", "enroll": "enroll",
            "mfa": "mfa", "authenticated": "dashboard",
        }[g.session["stage"]]
        return redirect(url_for(destination))

    @app.route("/register", methods=["GET", "POST"])
    def register():
        if g.session["stage"] != "anonymous":
            return redirect(url_for("home"))
        if request.method == "GET":
            return page("register.html")
        username = normalize_username(request.form.get("username", ""))
        password = request.form.get("password", "")
        confirmation = request.form.get("confirmation", "")
        if not USERNAME.fullmatch(username) or not 12 <= len(password) <= 128:
            return page("register.html", 400, message="Use a 3–32 character username and a 12–128 character password.")
        if password != confirmation:
            return page("register.html", 400, message="Passwords do not match.")
        with transaction():
            if not allowed_source("register"):
                return page("register.html", 429, message="Please wait before trying again.")
            password_hash = generate_password_hash(password, method="scrypt:32768:8:1")
            try:
                cursor = db().execute(
                    "INSERT INTO users(username,password_hash,mfa_secret) VALUES (?,?,?)",
                    (username, password_hash, pyotp.random_base32()),
                )
            except sqlite3.IntegrityError:
                return page("register.html", 400, message="Unable to create account. Try a different username.")
            start_session("enroll", cursor.lastrowid)
        return redirect(url_for("enroll"))

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if g.session["stage"] != "anonymous":
            return redirect(url_for("home"))
        if request.method == "GET":
            return page("login.html")
        username = normalize_username(request.form.get("username", ""))
        password = request.form.get("password", "")
        generic = "Sign-in unsuccessful. Check your credentials or wait before retrying."
        with transaction():
            if not allowed_source("login"):
                return page("login.html", 429, message="Please wait before trying again.")
            user = db().execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
            valid = check_password_hash(
                user["password_hash"] if user else dummy_hash,
                password[:128],
            ) and 12 <= len(password) <= 128
            if user is None or user["password_locked_until"] > now():
                return page("login.html", 401, message=generic)
            if not valid:
                set_failure(user, "password")
                return page("login.html", 401, message=generic)
            db().execute(
                "UPDATE users SET password_failures=0,password_locked_until=0 WHERE id=?",
                (user["id"],),
            )
            start_session("mfa" if user["enrolled"] else "enroll", user["id"])
        return redirect(url_for(g.session["stage"]))

    def verify_factor(stage):
        user = current_user()
        if user is None or (stage == "enroll" and user["enrolled"]) or (
            stage == "mfa" and not user["enrolled"]
        ):
            start_session()
            return redirect(url_for("login"))
        template = "enroll.html" if stage == "enroll" else "mfa.html"
        context = {"setup_key": user["mfa_secret"], "username": user["username"]} if stage == "enroll" else {}
        if request.method == "GET":
            return page(template, **context)
        with transaction():
            # Re-read user inside the transaction to protect against replay/races.
            user = current_user()
            if user is None or (stage == "enroll" and user["enrolled"]):
                start_session()
                return redirect(url_for("login"))
            if not allowed_source("mfa"):
                return page(template, 429, message="Please wait before trying again.", **context)
            if user["mfa_locked_until"] > now():
                return page(template, 401, message="Code not accepted. Wait before retrying.", **context)
            counter = available_counter(user, request.form.get("code", ""))
            if counter is None:
                set_failure(user, "mfa")
                return page(template, 401, message="Code not accepted. Try a fresh code.", **context)
            db().execute(
                """UPDATE users SET enrolled=1,last_counter=?,mfa_failures=0,
                mfa_locked_until=0 WHERE id=?""",
                (counter, user["id"]),
            )
            start_session("authenticated", user["id"])
        return redirect(url_for("dashboard"))

    @app.route("/enroll", methods=["GET", "POST"])
    def enroll():
        if g.session["stage"] != "enroll":
            return redirect(url_for("home"))
        return verify_factor("enroll")

    @app.route("/mfa", methods=["GET", "POST"])
    def mfa():
        if g.session["stage"] != "mfa":
            return redirect(url_for("home"))
        return verify_factor("mfa")

    @app.get("/dashboard")
    def dashboard():
        if g.session["stage"] != "authenticated":
            return redirect(url_for("home"))
        user = current_user()
        if user is None:
            start_session()
            return redirect(url_for("login"))
        return page("dashboard.html", username=user["username"])

    @app.post("/logout")
    def logout():
        start_session()
        return redirect(url_for("login"))

    return app


if __name__ == "__main__":
    # This development server is intentionally local-only, without debug mode.
    parser = argparse.ArgumentParser(description="Run the local Auth Lab")
    parser.add_argument("--port", type=int, default=5000)
    parser.add_argument("--database", help="Use a separate local SQLite database")
    options = parser.parse_args()
    configuration = {"DATABASE": options.database} if options.database else {}
    create_app(configuration).run(host="127.0.0.1", port=options.port, debug=False)
