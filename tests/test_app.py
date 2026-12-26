import re
import sqlite3
import tempfile
import unittest
from pathlib import Path

import pyotp
from werkzeug.security import check_password_hash

from app import create_app, digest

PASSWORD = "fictional demo passphrase"


class AuthLabTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.database = Path(self.directory.name) / "test.sqlite3"
        self.time = 1_800_000_000
        self.app = create_app({
            "TESTING": True, "DATABASE": str(self.database), "CLOCK": lambda: self.time,
        })
        self.client = self.app.test_client()

    def read(self, query, args=()):
        with sqlite3.connect(self.database) as db:
            db.row_factory = sqlite3.Row
            return db.execute(query, args).fetchone()

    def csrf(self, route, client=None):
        client = client or self.client
        response = client.get(route)
        self.assertEqual(response.status_code, 200)
        return re.search(rb'name="csrf" value="([^"]+)"', response.data).group(1).decode()

    def post(self, route, fields=None, client=None):
        client = client or self.client
        payload = dict(fields or {})
        payload["csrf"] = self.csrf(route, client)
        return client.post(route, data=payload)

    def register(self, username="student"):
        response = self.post("/register", {"username": username, "password": PASSWORD, "confirmation": PASSWORD})
        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.location.endswith("/enroll"))
        return self.read("SELECT * FROM users WHERE username=?", (username,))

    def code(self, user):
        return pyotp.TOTP(user["mfa_secret"]).at(self.time)

    def enroll(self):
        user = self.register()
        response = self.post("/enroll", {"code": self.code(user)})
        self.assertEqual(response.location, "/dashboard")
        self.assertIn(b"Welcome, student", self.client.get("/dashboard").data)
        return user

    def logout(self):
        return self.client.post("/logout", data={"csrf": self.csrf("/dashboard")})

    def login(self, password=PASSWORD, username="student"):
        return self.post("/login", {"username": username, "password": password})

    def test_hash_storage_and_enrollment(self):
        user = self.register()
        self.assertNotIn(PASSWORD, user["password_hash"])
        self.assertTrue(user["password_hash"].startswith("scrypt:"))
        self.assertTrue(check_password_hash(user["password_hash"], PASSWORD))
        self.assertFalse(user["enrolled"])
        self.assertIn(user["mfa_secret"].encode(), self.client.get("/enroll").data)
        self.assertEqual(self.client.get("/dashboard").status_code, 302)
        self.assertEqual(self.post("/enroll", {"code": self.code(user)}).location, "/dashboard")
        self.assertTrue(self.read("SELECT enrolled FROM users")["enrolled"])
        self.assertEqual(self.client.get("/enroll").status_code, 302)

    def test_full_login_requires_second_factor(self):
        user = self.enroll()
        self.logout()
        self.time += 30
        self.assertEqual(self.login().location, "/mfa")
        self.assertEqual(self.client.get("/dashboard").status_code, 302)
        self.assertEqual(self.post("/mfa", {"code": self.code(user)}).location, "/dashboard")
        self.assertEqual(self.client.get("/dashboard").status_code, 200)

    def test_replayed_code_is_rejected(self):
        user = self.enroll()
        self.logout()
        self.login()
        self.assertEqual(self.post("/mfa", {"code": self.code(user)}).status_code, 401)
        self.time += 30
        self.assertEqual(self.post("/mfa", {"code": self.code(user)}).location, "/dashboard")

    def test_bad_mfa_lockout_and_recovery(self):
        user = self.enroll()
        self.logout()
        self.time += 30
        self.login()
        for _ in range(5):
            self.assertEqual(self.post("/mfa", {"code": "not-valid"}).status_code, 401)
        self.assertEqual(self.post("/mfa", {"code": self.code(user)}).status_code, 401)
        self.time += 61
        self.assertEqual(self.post("/mfa", {"code": self.code(user)}).location, "/dashboard")

    def test_password_lockout_expires(self):
        self.register()
        self.client.post("/logout", data={"csrf": self.csrf("/enroll")})
        for _ in range(5):
            self.assertEqual(self.login(password="incorrect passphrase").status_code, 401)
        self.assertEqual(self.login().status_code, 401)
        self.time += 61
        self.assertEqual(self.login().location, "/enroll")

    def test_unknown_login_uses_generic_message(self):
        self.register()
        self.client.post("/logout", data={"csrf": self.csrf("/enroll")})
        wrong = self.login(password="incorrect passphrase")
        unknown = self.login(username="unknown")
        self.assertEqual(wrong.status_code, unknown.status_code)
        self.assertIn(b"Sign-in unsuccessful.", wrong.data)
        self.assertIn(b"Sign-in unsuccessful.", unknown.data)

    def test_csrf_missing_and_wrong(self):
        self.csrf("/register")
        fields = {"username": "student", "password": PASSWORD, "confirmation": PASSWORD}
        self.assertEqual(self.client.post("/register", data=fields).status_code, 400)
        self.assertEqual(self.client.post("/register", data={**fields, "csrf": "not-a-token"}).status_code, 400)
        self.assertIsNone(self.read("SELECT id FROM users"))
        user = self.enroll()
        self.assertEqual(self.client.post("/logout", data={}).status_code, 400)
        self.assertEqual(self.client.get("/dashboard").status_code, 200)
        self.assertEqual(self.client.get("/logout").status_code, 405)

    def test_session_rotation_and_logout_revokes_old_cookie(self):
        self.csrf("/register")
        anon = self.client.get_cookie("auth_session").value
        user = self.register()
        pending = self.client.get_cookie("auth_session").value
        self.assertNotEqual(anon, pending)
        self.assertIsNone(self.read("SELECT * FROM sessions WHERE digest=?", (digest(anon),)))
        self.post("/enroll", {"code": self.code(user)})
        authenticated = self.client.get_cookie("auth_session").value
        self.assertNotEqual(pending, authenticated)
        self.assertIsNone(self.read("SELECT * FROM sessions WHERE digest=?", (digest(pending),)))
        self.logout()
        self.assertIsNone(self.read("SELECT * FROM sessions WHERE digest=?", (digest(authenticated),)))
        self.client.set_cookie("auth_session", authenticated)
        self.assertEqual(self.client.get("/dashboard").status_code, 302)

    def test_pending_session_expiration(self):
        self.register()
        self.time += 301
        response = self.client.get("/enroll")
        self.assertEqual(response.location, "/")

    def test_authenticated_session_expiration(self):
        self.enroll()
        self.time += 1801
        self.assertEqual(self.client.get("/dashboard").status_code, 302)

    def test_protected_pages_unavailable_anonymously(self):
        for path in ("/dashboard", "/enroll", "/mfa"):
            with self.subTest(path=path):
                self.assertEqual(self.client.get(path).status_code, 302)

    def test_password_and_username_validation(self):
        cases = [
            ("<script>", PASSWORD, PASSWORD),
            ("student", "short", "short"),
            ("student", PASSWORD, "different passphrase"),
            ("student", "x" * 129, "x" * 129),
        ]
        for username, password, confirmation in cases:
            with self.subTest(username=username, length=len(password)):
                response = self.post("/register", {
                    "username": username, "password": password, "confirmation": confirmation,
                })
                self.assertEqual(response.status_code, 400)
        self.assertIsNone(self.read("SELECT id FROM users"))

    def test_duplicate_registration_does_not_replace_user(self):
        user = self.register()
        self.client.post("/logout", data={"csrf": self.csrf("/enroll")})
        response = self.post("/register", {"username": "STUDENT", "password": PASSWORD, "confirmation": PASSWORD})
        self.assertEqual(response.status_code, 400)
        current = self.read("SELECT * FROM users")
        self.assertEqual(current["password_hash"], user["password_hash"])
        self.assertEqual(current["mfa_secret"], user["mfa_secret"])

    def test_headers_cookie_and_static(self):
        response = self.client.get("/login")
        self.assertIn("HttpOnly", response.headers["Set-Cookie"])
        self.assertIn("SameSite=Strict", response.headers["Set-Cookie"])
        self.assertNotIn("; Secure", response.headers["Set-Cookie"])
        self.assertIn("frame-ancestors 'none'", response.headers["Content-Security-Policy"])
        self.assertEqual(response.headers["Cache-Control"], "no-store")
        self.assertEqual(response.headers["X-Content-Type-Options"], "nosniff")
        self.assertEqual(response.headers["Referrer-Policy"], "no-referrer")
        static = self.client.get("/static/style.css")
        self.assertEqual(static.status_code, 200)
        static.close()

    def test_secure_cookie_opt_in(self):
        self.app.config["COOKIE_SECURE"] = True
        response = self.client.get("/login", base_url="https://localhost")
        self.assertIn("; Secure", response.headers["Set-Cookie"])

    def test_untrusted_host(self):
        self.assertEqual(self.client.get("/login", base_url="http://example.invalid").status_code, 400)

    def test_source_limiter(self):
        # Insert an already exhausted fixture bucket; no expensive login storm.
        with sqlite3.connect(self.database) as db:
            db.execute("INSERT INTO throttles VALUES (?,?,?,?)", ("127.0.0.1", "login", self.time, 30))
        self.assertEqual(self.login(username="unknown").status_code, 429)
        self.time += 61
        self.assertEqual(self.login(username="unknown").status_code, 401)

    def test_password_factor_cannot_skip_mfa_via_second_client(self):
        user = self.enroll()
        second = self.app.test_client()
        self.time += 30
        self.assertEqual(self.post("/login", {"username": "student", "password": PASSWORD}, second).location, "/mfa")
        self.assertEqual(second.get("/dashboard").status_code, 302)
        self.assertEqual(self.post("/mfa", {"code": self.code(user)}, second).location, "/dashboard")
        self.assertEqual(second.get("/dashboard").status_code, 200)


if __name__ == "__main__":
    unittest.main()
