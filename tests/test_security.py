"""Hardening checks: default password refused, per-user sign-in throttle, owner-only files, security headers.
python -m unittest tests.test_security"""
import asyncio
import os
import stat
import subprocess
import sys
import tempfile
import unittest

os.environ["SUNGUR_DATA"] = tempfile.mkdtemp(prefix="sungur-sec-")
os.environ["SUNGUR_ADMIN_PASSWORD"] = "test-only-not-default"
from cryptography.fernet import Fernet  # noqa: E402
os.environ["SUNGUR_HX_KEY"] = Fernet.generate_key().decode()  # throwaway key for this run

from starlette.requests import Request  # noqa: E402
from starlette.responses import Response  # noqa: E402

from app import auth, main, store  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def import_auth(**env):
    """Import app.auth in a fresh interpreter with the given account settings; returns (exit code, stderr)."""
    e = {k: v for k, v in os.environ.items() if not k.startswith("SUNGUR_ADMIN") and k != "SUNGUR_ALLOW_DEFAULT_PASSWORD"}
    e.update(env)
    r = subprocess.run([sys.executable, "-c", "import app.auth"], cwd=ROOT, env=e, capture_output=True, text=True)
    return r.returncode, r.stderr


class DefaultPassword(unittest.TestCase):
    def test_refused_when_unset(self):
        code, err = import_auth()
        self.assertNotEqual(code, 0)
        self.assertIn("refusing to start", err)

    def test_refused_when_admin_admin(self):
        self.assertNotEqual(import_auth(SUNGUR_ADMIN_PASSWORD="admin")[0], 0)

    def test_refused_for_an_extra_admin_account(self):
        self.assertNotEqual(import_auth(SUNGUR_ADMIN_USER="boss", SUNGUR_ADMIN_PASSWORD="x", SUNGUR_USERS="admin:admin")[0], 0)

    def test_allowed_with_a_real_password(self):
        self.assertEqual(import_auth(SUNGUR_ADMIN_PASSWORD="a-real-password")[0], 0)

    def test_allowed_for_local_testing(self):
        self.assertEqual(import_auth(SUNGUR_ALLOW_DEFAULT_PASSWORD="1")[0], 0)


class Throttle(unittest.TestCase):
    def setUp(self):
        auth._fails.clear()
        self._sleep = auth.asyncio.sleep

        async def no_sleep(_):
            return None
        auth.asyncio.sleep = no_sleep

    def tearDown(self):
        auth.asyncio.sleep = self._sleep
        auth._fails.clear()

    def test_pauses_only_the_guessed_user(self):
        run = asyncio.run
        for _ in range(auth.FAIL_LIMIT - 1):
            run(auth.failed("alice"))
        self.assertTrue(run(auth.throttle("alice")))
        run(auth.failed("alice"))
        self.assertFalse(run(auth.throttle("alice")))
        self.assertTrue(run(auth.throttle("bob")))   # other accounts can still sign in

    def test_old_failures_expire(self):
        auth._fails["alice"] = [0.0] * auth.FAIL_LIMIT   # long ago
        self.assertTrue(asyncio.run(auth.throttle("alice")))

    def test_random_names_do_not_pile_up(self):
        auth._fails.update({f"u{i}": [0.0] for i in range(100)})   # stale entries
        asyncio.run(auth.failed("x"))
        self.assertEqual(set(auth._fails), {"x"})


class OwnerOnly(unittest.TestCase):
    def test_new_files_and_folders_are_owner_only(self):
        f = store.DATA / "probe.txt"
        f.write_text("x")
        d = store.DATA / "probe-dir"
        d.mkdir()
        self.assertEqual(stat.S_IMODE(f.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(d.stat().st_mode), 0o700)

    def test_data_folder_is_owner_only(self):
        store.DATA.chmod(0o755)
        store.init()
        self.assertEqual(stat.S_IMODE(store.DATA.stat().st_mode), 0o700)


def headers_for(path):
    req = Request({"type": "http", "method": "GET", "path": path, "headers": [], "query_string": b""})

    async def call_next(_):
        return Response("ok")
    return asyncio.run(main.security_headers(req, call_next)).headers


class Headers(unittest.TestCase):
    def test_app_pages(self):
        for path in ("/", "/login", "/api/me", "/static/app.js"):
            h = headers_for(path)
            csp = h["content-security-policy"]
            self.assertIn("script-src 'self'", csp)
            self.assertIn("frame-ancestors 'none'", csp)
            self.assertEqual(h["x-content-type-options"], "nosniff")
            self.assertEqual(h["x-frame-options"], "DENY")
            self.assertEqual(h["referrer-policy"], "no-referrer")

    def test_cyberchef_keeps_its_own_scripts_but_cannot_be_framed(self):
        for path in ("/cyberchef", "/cyberchef/", "/cyberchef/assets/main.js"):
            h = headers_for(path)
            self.assertEqual(h["content-security-policy"], "frame-ancestors 'none'", path)
            self.assertEqual(h["x-frame-options"], "DENY")

    def test_similar_paths_get_the_app_policy(self):
        self.assertIn("script-src 'self'", headers_for("/cyberchefx")["content-security-policy"])


if __name__ == "__main__":
    unittest.main()
