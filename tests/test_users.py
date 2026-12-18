"""Accounts managed in the app (app/users.py, app/usersapi.py, app/auth.py): python -m unittest tests.test_users"""
import asyncio
import os
import tempfile
import unittest

os.environ["SUNGUR_DATA"] = tempfile.mkdtemp(prefix="sungur-users-")
os.environ["SUNGUR_ADMIN_PASSWORD"] = "test-only-not-default"
os.environ["SUNGUR_USERS"] = "envbob:env-bob-password"
os.environ["SUNGUR_ROLES"] = "envbob:viewer"
from cryptography.fernet import Fernet  # noqa: E402
os.environ["SUNGUR_HX_KEY"] = Fernet.generate_key().decode()

from fastapi import HTTPException  # noqa: E402
from starlette.requests import Request  # noqa: E402
from starlette.responses import Response  # noqa: E402

from app import auth, hxstore, main, mfa, users, usersapi  # noqa: E402,F401  (main: creates the tables)


def req(user=None, method="POST", path="/api/x", cookie=None):
    headers = [(b"cookie", f"{auth.COOKIE}={cookie}".encode())] if cookie else []
    r = Request({"type": "http", "method": method, "path": path, "client": ("192.0.2.9", 1), "headers": headers})
    r.state.user = user
    return r


def through_middleware(path, cookie, method="GET"):
    async def ok(_):
        return Response("ok")
    return asyncio.run(auth.middleware(req(method=method, path=path, cookie=cookie), ok))


def wipe():
    with auth.store.db() as c:
        c.execute("DELETE FROM users")
        c.execute("DELETE FROM mfa")
        c.execute("DELETE FROM audit")
    auth._fails.clear()


class Base(unittest.TestCase):
    def setUp(self):
        wipe()
        self._sleep = auth.asyncio.sleep

        async def no_sleep(_):
            return None
        auth.asyncio.sleep = no_sleep

    def tearDown(self):
        auth.asyncio.sleep = self._sleep

    def create(self, name="ayse", role="analyst"):
        return usersapi.create_user(usersapi.NewUser(username=name, role=role), req("admin"))["password"]

    def change_pw(self, user, cur, new):
        return asyncio.run(usersapi.change_own_password(usersapi.PasswordChange(current=cur, new=new), req(user)))

    def actions(self):
        return [(r["user"], r["action"], r["target"]) for r in hxstore.list_audit()["rows"]]


class Hashing(unittest.TestCase):
    def test_scrypt_salted(self):
        a, b = users.hash_pw("same password!"), users.hash_pw("same password!")
        self.assertNotEqual(a, b)
        self.assertTrue(a.startswith("scrypt$"))
        self.assertTrue(users.verify_pw("same password!", a))
        self.assertFalse(users.verify_pw("other password", a))
        self.assertFalse(users.verify_pw("x", "garbage"))

    def test_password_rules(self):
        self.assertIsNotNone(users.password_problem("ayse", "short"))
        self.assertIsNotNone(users.password_problem("ayse", "my-ayse-password-1"))
        self.assertIsNone(users.password_problem("ayse", "correct horse battery"))


class Lifecycle(Base):
    def test_create_gives_temp_password_once_and_forces_change(self):
        pw = self.create()
        self.assertGreaterEqual(len(pw), 12)
        self.assertNotIn(pw, str(users.get("ayse")))          # only the hash is stored
        self.assertEqual(auth.verify("ayse", pw), "ok")
        self.assertTrue(auth.account("ayse")["must_change"])
        self.assertEqual(auth.role("ayse"), "analyst")
        self.assertIn(("admin", "user.create", "ayse"), self.actions())
        self.assertNotIn(pw, str(hxstore.list_audit()))

    def test_temporary_password_blocks_everything_but_the_change(self):
        pw = self.create()
        tok = auth.make_token("ayse")
        self.assertEqual(through_middleware("/api/cases", tok).status_code, 403)
        self.assertEqual(through_middleware("/", tok).status_code, 303)
        self.assertEqual(through_middleware("/api/me", tok).status_code, 200)
        self.assertEqual(through_middleware("/login", tok).status_code, 200)
        r = self.change_pw("ayse", pw, "a brand new password")
        self.assertEqual(r.status_code, 200)
        self.assertFalse(auth.account("ayse")["must_change"])
        new_tok = auth.make_token("ayse")
        # next: two-step sign-in must be set up before anything else (tests/test_mfa.py)
        self.assertEqual(through_middleware("/api/cases", new_tok).status_code, 403)
        mfa.save("ayse", mfa.new_secret(), 0, "ayse")
        self.assertEqual(through_middleware("/api/cases", auth.make_token("ayse")).status_code, 200)

    def test_password_change_ends_other_sessions(self):
        pw = self.create()
        old = auth.make_token("ayse")
        self.assertEqual(auth.read_token(old), "ayse")
        self.change_pw("ayse", pw, "a brand new password")
        self.assertIsNone(auth.read_token(old))

    def test_change_needs_the_current_password_and_a_good_new_one(self):
        pw = self.create()
        for cur, new in ((("wrong-current"), "a brand new password"), (pw, "short"), (pw, pw)):
            with self.assertRaises(HTTPException):
                self.change_pw("ayse", cur, new)
        self.assertIn(("ayse", "account.password", ""), self.actions())   # the failed attempt

    def test_disable_ends_sessions_and_sign_in(self):
        pw = self.create()
        tok = auth.make_token("ayse")
        usersapi.change_user("ayse", usersapi.UserChange(disabled=True), req("admin"))
        self.assertIsNone(auth.read_token(tok))
        self.assertIsNone(auth.role("ayse"))
        self.assertEqual(auth.verify("ayse", pw), "disabled")
        self.assertEqual(auth.verify("ayse", "wrong"), "bad")          # says nothing without the password
        usersapi.change_user("ayse", usersapi.UserChange(disabled=False), req("admin"))
        self.assertEqual(auth.verify("ayse", pw), "ok")
        acts = [a for _, a, _ in self.actions()]
        self.assertIn("user.disable", acts)
        self.assertIn("user.enable", acts)

    def test_role_change_applies_at_once(self):
        self.create()
        tok = auth.make_token("ayse")
        usersapi.change_user("ayse", usersapi.UserChange(role="viewer"), req("admin"))
        self.assertEqual(auth.read_token(tok), "ayse")   # still signed in
        self.assertEqual(auth.role("ayse"), "viewer")

    def test_reset_gives_new_temp_password_and_ends_sessions(self):
        pw = self.create()
        self.change_pw("ayse", pw, "a brand new password")
        tok = auth.make_token("ayse")
        new = usersapi.reset_password("ayse", req("admin"))["password"]
        self.assertIsNone(auth.read_token(tok))
        self.assertEqual(auth.verify("ayse", new), "ok")
        self.assertEqual(auth.verify("ayse", "a brand new password"), "bad")
        self.assertTrue(auth.account("ayse")["must_change"])

    def test_sign_in_route_reports_must_change_and_disabled(self):
        pw = self.create()
        r = asyncio.run(main.login(main.LoginReq(username="ayse", password=pw), req()))
        self.assertIn(b'"must_change":true', r.body)
        usersapi.change_user("ayse", usersapi.UserChange(disabled=True), req("admin"))
        with self.assertRaises(HTTPException) as e:
            asyncio.run(main.login(main.LoginReq(username="ayse", password=pw), req()))
        self.assertEqual(e.exception.detail, "This account is disabled")
        self.assertEqual(hxstore.list_audit(action="auth.login")["rows"][0]["result"], "disabled")


class Guards(Base):
    def test_only_admins(self):
        self.create("viv", "viewer")
        self.create("ana", "analyst")
        for who in ("viv", "ana", None):
            with self.assertRaises(HTTPException) as e:
                usersapi.list_users(req(who, "GET"))
            self.assertEqual(e.exception.status_code, 403)
            with self.assertRaises(HTTPException):
                usersapi.create_user(usersapi.NewUser(username="x1"), req(who))

    def test_admin_cannot_demote_or_disable_self(self):
        self.create("boss", "admin")
        for change in (usersapi.UserChange(role="viewer"), usersapi.UserChange(disabled=True)):
            with self.assertRaises(HTTPException):
                usersapi.change_user("boss", change, req("boss"))
        with self.assertRaises(HTTPException):
            usersapi.reset_password("boss", req("boss"))

    def test_env_accounts_are_read_only(self):
        for call in (lambda: usersapi.change_user("envbob", usersapi.UserChange(role="admin"), req("admin")),
                     lambda: usersapi.reset_password("admin", req("admin")),
                     lambda: self.change_pw("envbob", "env-bob-password", "a brand new password")):
            with self.assertRaises(HTTPException) as e:
                call()
            self.assertEqual(e.exception.status_code, 400)

    def test_names(self):
        for bad in ("a", "-dash", "has space", "x" * 65, "Admin", "ENVBOB"):
            with self.assertRaises(HTTPException, msg=bad):
                self.create(bad)
        self.create("ayse")
        with self.assertRaises(HTTPException):
            self.create("AYSE")   # case-insensitive clash

    def test_list_shows_both_sources(self):
        self.create("ayse")
        d = usersapi.list_users(req("admin", "GET"))
        by = {u["username"]: u for u in d["users"]}
        self.assertTrue(by["admin"]["break_glass"])
        self.assertEqual((by["envbob"]["source"], by["envbob"]["role"]), ("env", "viewer"))
        self.assertEqual((by["ayse"]["source"], by["ayse"]["must_change"]), ("app", True))
        self.assertNotIn("pw_hash", str(d))

    def test_viewer_may_still_change_own_password(self):
        pw = self.create("viv", "viewer")
        tok = auth.make_token("viv")
        self.assertEqual(through_middleware("/api/account/password", tok, "POST").status_code, 200)
        self.change_pw("viv", pw, "a brand new password")
        mfa.save("viv", mfa.new_secret(), 0, "viv")
        r = through_middleware("/api/cases/x", auth.make_token("viv"), "DELETE")
        self.assertEqual(r.status_code, 403)
        self.assertIn(b"read-only", r.body)


class ContainmentSelfApproval(Base):
    """Containment: an admin approves their own request unless four-eyes (SUNGUR_HX_FOUR_EYES=1) is on."""
    def setUp(self):
        super().setUp()
        from app import hxapi
        self.hxapi = hxapi
        self.cid = hxstore.new_contain("no-such-tenant", "agent1", "host1", "contain", "test reason", "admin")

    def tearDown(self):
        os.environ.pop("SUNGUR_HX_FOUR_EYES", None)
        super().tearDown()

    def approve(self):
        with self.assertRaises(HTTPException) as e:   # no tenant here, so it never reaches a controller
            self.hxapi.containment_approve(self.cid, req("admin"))
        return e.exception

    def test_default_allows_own_request(self):
        os.environ.pop("SUNGUR_HX_FOUR_EYES", None)
        self.assertFalse(self.hxapi.four_eyes())
        self.assertNotEqual(self.approve().status_code, 403)   # passes the check, stops at the missing tenant

    def test_four_eyes_refuses_own_request(self):
        os.environ["SUNGUR_HX_FOUR_EYES"] = "1"
        e = self.approve()
        self.assertEqual(e.status_code, 403)
        self.assertIn("four-eyes", e.detail)

    def test_me_tells_the_page(self):
        os.environ["SUNGUR_HX_FOUR_EYES"] = "1"
        self.assertTrue(main.me(req("admin", "GET"))["four_eyes"])


if __name__ == "__main__":
    unittest.main()
