"""Test the real python app.py entry point over loopback HTTP."""
import http.cookiejar
import re
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

import pyotp


class LiveEntryPointTests(unittest.TestCase):
    def test_register_and_enroll_from_http_forms(self):
        root = Path(__file__).resolve().parents[1]
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        with tempfile.TemporaryDirectory() as directory:
            database = Path(directory) / "live.sqlite3"
            process = subprocess.Popen(
                [sys.executable, str(root / "app.py"), "--database", str(database), "--port", str(port)],
                cwd=root, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            self.addCleanup(self.stop, process)
            base = f"http://127.0.0.1:{port}"
            opener = urllib.request.build_opener(
                urllib.request.ProxyHandler({}),
                urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
            )
            for _ in range(60):
                try:
                    with opener.open(base + "/register", timeout=1) as response:
                        form = response.read().decode()
                    break
                except (ConnectionError, urllib.error.URLError):
                    if process.poll() is not None:
                        self.fail("Local server exited during startup")
                    time.sleep(.1)
            else:
                self.fail("Local server did not respond")
            self.assertIn("Create account", form)
            with opener.open(base + "/register", urllib.parse.urlencode({
                "csrf": self.token(form), "username": "testfixture",
                "password": "lab fixture passphrase", "confirmation": "lab fixture passphrase",
            }).encode(), timeout=5) as response:
                self.assertEqual(response.url, base + "/enroll")
                form = response.read().decode()
            key = re.search(r'class="setup-key">([A-Z2-7]+)<', form).group(1)
            with opener.open(base + "/enroll", urllib.parse.urlencode({
                "csrf": self.token(form), "code": pyotp.TOTP(key).now(),
            }).encode(), timeout=5) as response:
                self.assertEqual(response.url, base + "/dashboard")
                form = response.read().decode()
            self.assertIn("Welcome, testfixture", form)
            with opener.open(base + "/logout", urllib.parse.urlencode({
                "csrf": self.token(form),
            }).encode(), timeout=5) as response:
                self.assertEqual(response.url, base + "/login")
            with opener.open(base + "/dashboard", timeout=5) as response:
                self.assertEqual(response.url, base + "/login")
            self.stop(process)

    @staticmethod
    def token(form):
        return re.search(r'name="csrf" value="([^"]+)"', form).group(1)

    @staticmethod
    def stop(process):
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
