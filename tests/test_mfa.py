"""Two-step sign-in (app/mfa.py, the login steps in app/main.py, setup in app/usersapi.py): python -m unittest tests.test_mfa"""
import asyncio
import base64
import json
import time
import unittest

from tests.test_users import Base, through_middleware  # noqa: F401  (sets the test environment first)

from fastapi import HTTPException  # noqa: E402
from starlette.requests import Request  # noqa: E402

from app import auth, hxstore, main, mfa, users, usersapi  # noqa: E402

PW = "a long test password"
RFC_SECRET = base64.b32encode(b"12345678901234567890").decode()   # RFC 6238 appendix B, SHA-1


def request(user=None, cookies=None, path="/api/x"):
    cookie = "; ".join(f"{k}={v}" for k, v in (cookies or {}).items())
    headers = [(b"cookie", cookie.encode())] if cookie else []
    r = Request({"type": "http", "method": "POST", "path": path, "client": ("192.0.2.9", 1), "headers": headers})
    r.state.user = user
    return r


def cookies_of(resp):
    out = {}
    for k, v in resp.raw_headers:
        if k == b"set-cookie":
            name, _, rest = v.decode().partition("=")
            out[name] = rest.split(";", 1)[0]
    return out


def now_code(secret, offset=0):
    return mfa.code_at(secret, int(time.time() // mfa.STEP) + offset)


class Totp(unittest.TestCase):
    def test_rfc6238_vectors(self):
        for t, want in ((59, "94287082"), (1111111109, "07081804"), (1234567890, "89005924"),
                        (2000000000, "69279037")):
            self.assertEqual(mfa.code_at(RFC_SECRET, t // 30, digits=8), want)
        self.assertEqual(mfa.code_at(RFC_SECRET, 59 // 30), "287082")

    def test_drift_window_and_replay(self):
        t = 1_800_000_000
        step = int(t // 30)
        for off, ok in ((-2, False), (-1, True), (0, True), (1, True), (2, False)):
            got = mfa.match_step(RFC_SECRET, mfa.code_at(RFC_SECRET, step + off), now=t)
            self.assertEqual(got is not None, ok, off)
        self.assertIsNone(mfa.match_step(RFC_SECRET, mfa.code_at(RFC_SECRET, step), last_step=step, now=t))
        self.assertIsNone(mfa.match_step(RFC_SECRET, "12345", now=t))
        self.assertIsNone(mfa.match_step(RFC_SECRET, "abcdef", now=t))

    def test_secret_uri_and_qr(self):
        s = mfa.new_secret()
        self.assertEqual(len(s), 32)
        self.assertEqual(mfa.grouped(s).replace(" ", ""), s)
        uri = mfa.otpauth_uri("ayse", s)
        self.assertTrue(uri.startswith("otpauth://totp/Sungur:ayse?secret=" + s))
        self.assertIn("issuer=Sungur", uri)
        self.assertTrue(mfa.qr_data_uri(uri).startswith("data:image/svg+xml"))


class Storage(Base):
    def test_secret_encrypted_code_once_recovery_once(self):
        s = mfa.new_secret()
        codes = mfa.save("ayse", s, 0, "ayse")
        self.assertEqual(len(codes), 10)
        with auth.store.db() as c:
            raw = json.dumps([dict(r) for r in c.execute("SELECT * FROM mfa")])
        self.assertNotIn(s, raw)
        for code in codes:
            self.assertNotIn(code.replace("-", ""), raw)
        code = now_code(s)
        self.assertEqual(mfa.check("ayse", code), "totp")
        self.assertIsNone(mfa.check("ayse", code))   # same code again
        self.assertEqual(mfa.check("ayse", codes[3].upper()), "recovery")
        self.assertIsNone(mfa.check("ayse", codes[3]))
        self.assertEqual(mfa.remaining_recovery("ayse"), 9)
        self.assertIsNone(mfa.check("ayse", "00000-00000"))
        self.assertIsNone(mfa.check("nobody", code))

    def test_setup_token_bound_to_user_and_time(self):
        tok = mfa.setup_token("ayse", "SECRET")
        self.assertEqual(mfa.read_setup_token("ayse", tok), "SECRET")
        self.assertIsNone(mfa.read_setup_token("bob", tok))
        self.assertIsNone(mfa.read_setup_token("ayse", "garbage"))
        old, mfa.SETUP_TTL = mfa.SETUP_TTL, -1
        try:
            self.assertIsNone(mfa.read_setup_token("ayse", mfa.setup_token("ayse", "SECRET")))
        finally:
            mfa.SETUP_TTL = old


class Accounts(Base):
    """Helpers only (no tests of its own)."""
    def user(self, name="ayse", role="analyst", enrolled=True):
        users.create(name, role, "", "admin", pw=PW)
        users.update(name, must_change=0)
        if enrolled:
            s = mfa.new_secret()
            mfa.save(name, s, 0, name)
            return s
        return None

    def login(self, name, pw=PW):
        return asyncio.run(main.login(main.LoginReq(username=name, password=pw), request()))

    def code_step(self, pending, code):
        return asyncio.run(main.login_mfa(main.MfaReq(code=code), request(cookies={auth.MFA_COOKIE: pending})))



class Flow(Accounts):
    def test_password_alone_gives_no_session(self):
        s = self.user()
        r = self.login("ayse")
        c = cookies_of(r)
        self.assertIn(b'"mfa":true', r.body)
        self.assertNotIn(auth.COOKIE, c)
        self.assertIsNone(auth.read_token(c[auth.MFA_COOKIE]))   # pending cookie is not a session
        r2 = self.code_step(c[auth.MFA_COOKIE], now_code(s))
        self.assertEqual(r2.status_code, 200)
        self.assertEqual(auth.read_token(cookies_of(r2)[auth.COOKIE]), "ayse")
        acts = [(x["action"], x["result"]) for x in hxstore.list_audit()["rows"]]
        self.assertIn(("auth.login", "mfa_required"), acts)
        self.assertIn(("auth.mfa", "ok"), acts)

    def test_wrong_codes_end_the_pending_sign_in(self):
        s = self.user()
        pend = cookies_of(self.login("ayse"))[auth.MFA_COOKIE]
        for _ in range(auth.MFA_TRIES - 1):
            with self.assertRaises(HTTPException):
                self.code_step(pend, "000000")
        self.assertEqual(self.code_step(pend, "000000").status_code, 401)
        self.assertEqual(self.code_step(pend, now_code(s)).status_code, 401)   # right code, too late
        self.assertIn(("auth.mfa", "failed"), [(x["action"], x["result"]) for x in hxstore.list_audit()["rows"]])

    def test_expired_pending_and_recovery_code(self):
        self.user()
        old, auth.MFA_TTL = auth.MFA_TTL, -1
        try:
            pend = cookies_of(self.login("ayse"))[auth.MFA_COOKIE]
        finally:
            auth.MFA_TTL = old
        self.assertEqual(self.code_step(pend, "000000").status_code, 401)
        codes = mfa.regenerate_recovery("ayse")
        pend = cookies_of(self.login("ayse"))[auth.MFA_COOKIE]
        r = self.code_step(pend, codes[0])
        self.assertEqual(r.status_code, 200)
        self.assertIn(b'"recovery_left":9', r.body)

    def test_master_admin_has_no_mfa(self):
        a = auth.account("admin")
        self.assertTrue(a["mfa_exempt"])
        self.assertFalse(a["mfa_setup"])
        r = self.login("admin", "test-only-not-default")
        self.assertEqual(auth.read_token(cookies_of(r)[auth.COOKIE]), "admin")
        tok = cookies_of(r)[auth.COOKIE]
        self.assertEqual(through_middleware("/api/cases", tok).status_code, 200)
        with self.assertRaises(HTTPException):
            asyncio.run(usersapi.mfa_setup(usersapi.MfaSetup(), request("admin")))

    def test_without_mfa_held_to_setup(self):
        self.user(enrolled=False)
        r = self.login("ayse")
        self.assertIn(b'"mfa_setup":true', r.body)
        tok = cookies_of(r)[auth.COOKIE]
        self.assertEqual(through_middleware("/api/cases", tok).status_code, 403)
        self.assertEqual(through_middleware("/", tok).status_code, 303)
        self.assertEqual(through_middleware("/api/me", tok).status_code, 200)
        self.assertEqual(through_middleware("/api/mfa/setup", tok, "POST").status_code, 200)
        # the extra .env accounts too, viewers included
        envtok = auth.make_token("envbob")
        self.assertEqual(through_middleware("/api/cases", envtok).status_code, 403)
        self.assertEqual(through_middleware("/api/mfa/confirm", envtok, "POST").status_code, 200)

    def test_setup_then_sessions_restart(self):
        self.user(enrolled=False)
        old_tok = auth.make_token("ayse")
        d = json.loads(asyncio.run(usersapi.mfa_setup(usersapi.MfaSetup(), request("ayse"))).body)
        self.assertTrue(d["qr"].startswith("data:image/svg+xml"))
        self.assertEqual(d["account"], "Sungur (ayse)")
        secret = d["key"].replace(" ", "")
        with self.assertRaises(HTTPException):
            asyncio.run(usersapi.mfa_confirm(usersapi.MfaConfirm(token=d["token"], code="000000"), request("ayse")))
        self.assertIsNone(mfa.get("ayse"))   # nothing saved on a wrong code
        r = asyncio.run(usersapi.mfa_confirm(usersapi.MfaConfirm(token=d["token"], code=now_code(secret)),
                                             request("ayse")))
        self.assertEqual(r.headers["cache-control"], "no-store")
        codes = json.loads(r.body)["recovery_codes"]
        self.assertEqual(len(codes), 10)
        self.assertIsNone(auth.read_token(old_tok))            # other sessions end
        new_tok = cookies_of(r)[auth.COOKIE]
        self.assertEqual(through_middleware("/api/cases", new_tok).status_code, 200)
        audit = str(hxstore.list_audit())
        self.assertIn("mfa.enroll", audit)
        for x in [secret, *codes]:
            self.assertNotIn(x, audit)

    def test_setting_up_again_needs_password_and_code(self):
        s = self.user()
        for pw, code in (("", ""), (PW, "000000"), ("wrong password!", now_code(s))):
            with self.assertRaises(HTTPException):
                asyncio.run(usersapi.mfa_setup(usersapi.MfaSetup(password=pw, code=code), request("ayse")))
        r = asyncio.run(usersapi.mfa_setup(usersapi.MfaSetup(password=PW, code=now_code(s, 1)), request("ayse")))
        self.assertIn("token", json.loads(r.body))

    def test_new_recovery_codes_replace_old(self):
        s = self.user()
        old = mfa.regenerate_recovery("ayse")
        with self.assertRaises(HTTPException):
            asyncio.run(usersapi.mfa_new_recovery(usersapi.MfaCode(code=old[0]), request("ayse")))   # app code only
        new = json.loads(asyncio.run(usersapi.mfa_new_recovery(usersapi.MfaCode(code=now_code(s)),
                                                               request("ayse"))).body)["recovery_codes"]
        self.assertIsNone(mfa.check("ayse", old[1]))
        self.assertEqual(mfa.check("ayse", new[1]), "recovery")

    def test_host_reset(self):
        self.user()
        tok = auth.make_token("ayse")
        self.assertEqual(mfa.main(["app.mfa", "reset", "ayse"]), 0)
        self.assertIsNone(mfa.get("ayse"))
        self.assertIsNone(auth.read_token(tok))
        self.assertTrue(auth.account("ayse")["mfa_setup"])
        self.assertIn(("host-cli", "mfa.reset", "ayse"),
                      [(x["user"], x["action"], x["target"]) for x in hxstore.list_audit()["rows"]])
        self.assertEqual(mfa.main(["app.mfa", "reset", "ayse"]), 1)


class AdminView(Accounts):
    def test_users_list_shows_mfa_state(self):
        self.user("ayse")
        self.user("bob", enrolled=False)
        mfa.save("envbob", mfa.new_secret(), 0, "envbob")
        by = {u["username"]: u["mfa"] for u in usersapi.list_users(request("admin"))["users"]}
        self.assertEqual(by, {"admin": "exempt", "envbob": "on", "ayse": "on", "bob": "off"})

    def test_admin_resets_mfa(self):
        self.user("ayse")
        users.create("boss", "admin", "", "admin", pw=PW)
        tok = auth.make_token("ayse")
        self.assertEqual(usersapi.reset_user_mfa("ayse", request("boss")), {"ok": True})
        self.assertIsNone(mfa.get("ayse"))
        self.assertIsNone(auth.read_token(tok))                 # sessions end
        self.assertTrue(auth.account("ayse")["mfa_setup"])      # set up again at the next sign-in
        self.assertIn(("boss", "mfa.reset", "ayse"),
                      [(x["user"], x["action"], x["target"]) for x in hxstore.list_audit()["rows"]])
        mfa.save("envbob", mfa.new_secret(), 0, "envbob")
        usersapi.reset_user_mfa("envbob", request("admin"))     # .env extra accounts too
        self.assertIsNone(mfa.get("envbob"))

    def test_admin_reset_guards(self):
        self.user("ayse")
        mfa.save("boss", mfa.new_secret(), 0, "boss")
        users.create("boss", "admin", "", "admin", pw=PW)
        for who, target in (("ayse", "boss"),    # not an admin
                            ("boss", "boss"),    # not on yourself
                            ("boss", "nobody"),  # unknown
                            ("boss", "admin")):  # master admin has none
            with self.assertRaises(HTTPException):
                usersapi.reset_user_mfa(target, request(who))
        self.assertIsNotNone(mfa.get("boss"))


if __name__ == "__main__":
    unittest.main()
