"""The alert API for a SOAR: tokens, tenant scope and a feed that loses nothing. Goes through the whole app (middleware too).
python -m unittest tests.test_soarapi"""
import asyncio
import json
import os
import tempfile
import time
import unittest
from urllib.parse import urlencode

os.environ.setdefault("SUNGUR_DATA", tempfile.mkdtemp(prefix="sungur-soar-"))
os.environ.setdefault("SUNGUR_ADMIN_PASSWORD", "test-only-not-default")
from cryptography.fernet import Fernet  # noqa: E402
os.environ.setdefault("SUNGUR_HX_KEY", Fernet.generate_key().decode())

from app import auth, hxstore, main, store  # noqa: E402


def call(method, path, token=None, body=None, cookie=None, **query):
    """(status, JSON) of one request to the app."""
    headers = [(b"content-type", b"application/json")]
    if token:
        headers.append((b"authorization", f"Bearer {token}".encode()))
    if cookie:
        headers.append((b"cookie", f"{auth.COOKIE}={cookie}".encode()))
    scope = {"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": method, "path": path,
             "raw_path": path.encode(), "root_path": "", "scheme": "https", "query_string": urlencode(query).encode(),
             "headers": headers, "client": ("127.0.0.1", 1), "server": ("test", 443)}
    sent, got = [], [{"type": "http.request", "body": json.dumps(body).encode() if body is not None else b""}]

    async def run():
        gate = asyncio.Event()

        async def receive():
            if got:
                return got.pop()
            await gate.wait()

        async def send(m):
            sent.append(m)
        await main.app(scope, receive, send)
    asyncio.run(run())
    data = b"".join(m.get("body", b"") for m in sent if m["type"] == "http.response.body")
    try:
        return sent[0]["status"], json.loads(data)
    except ValueError:
        return sent[0]["status"], data.decode()


def alert(i, at="2026-12-01T00:00:00.000Z", agent="a1"):
    return {"_id": i, "agent": {"_id": agent}, "source": "IOC", "event_type": "processEvent", "reported_at": at,
            "indicator": {"name": "RULE A"}, "event_values": {"processEvent/process": "x.exe"}}


class Api(unittest.TestCase):
    def setUp(self):
        with store.db() as c:
            for t in ("hx_alerts", "hx_alert_feed", "hx_hosts", "hx_tenants", "api_tokens", "audit"):
                c.execute(f"DELETE FROM {t}")
            for t in ("t1", "t2"):
                c.execute("INSERT INTO hx_tenants(id, name, enabled) VALUES(?, ?, 1)", (t, t.upper()))
        self.admin = auth.make_token("admin")
        hxstore.insert_alerts("t1", [alert(i) for i in range(1, 6)])
        hxstore.insert_alerts("t2", [alert(1)])

    def token(self, tenants=("*",), **kw):
        st, d = call("POST", "/api/tokens", cookie=self.admin, body={"name": "soar", "tenants": list(tenants), **kw})
        self.assertEqual(st, 200, d)
        return d["token"]

    def drain(self, token, after=0, **q):
        out = []
        while True:
            st, d = call("GET", "/api/v1/alerts", token, after=after, **q)
            self.assertEqual(st, 200, d)
            out += [(a["tenant"]["id"], a["id"]) for a in d["alerts"]]
            after = d["next_cursor"]
            if not d["has_more"]:
                return out, after

    def test_token_required_and_session_does_not_count(self):
        for kw in ({}, {"token": "sgr_wrong"}, {"cookie": self.admin}):
            for path in ("/api/v1/alerts", "/api/v1/alerts/t1/1", "/api/v1/openapi.json"):
                self.assertEqual(call("GET", path, **kw)[0], 401, (path, kw))

    def test_token_opens_nothing_else(self):
        t = self.token(can_write=True)
        for path in ("/api/hx/alerts", "/api/tokens", "/api/users", "/api/v1", "/api/v1/../hx/alerts", "/api/v1/hx/alerts"):
            self.assertIn(call("GET", path, t)[0], (401, 404), path)

    def test_only_admins_make_tokens_and_the_secret_is_not_kept(self):
        self.assertEqual(call("POST", "/api/tokens", body={"name": "x", "tenants": ["*"]})[0], 401)
        real, auth.has_role = auth.has_role, lambda u, need: need != "admin"
        try:
            self.assertEqual(call("POST", "/api/tokens", cookie=self.admin, body={"name": "x", "tenants": ["*"]})[0], 403)
            self.assertEqual(call("GET", "/api/tokens", cookie=self.admin)[0], 403)
        finally:
            auth.has_role = real
        t = self.token()
        with store.db() as c:
            self.assertNotIn(t, str([tuple(r) for r in c.execute("SELECT * FROM api_tokens")]))
            self.assertNotIn(t, str([tuple(r) for r in c.execute("SELECT * FROM audit")]))
        self.assertNotIn("hash", call("GET", "/api/tokens", cookie=self.admin)[1][0])
        for bad in ({"tenants": []}, {"tenants": ["nope"]}, {"tenants": ["t1"], "days": 0}):
            self.assertIn(call("POST", "/api/tokens", cookie=self.admin, body={"name": "x", **bad})[0], (400, 422))

    def test_pages_have_no_gap_and_no_repeat(self):
        t = self.token()
        got, cur = self.drain(t, limit=2)
        self.assertEqual(got, [("t1", i) for i in range(1, 6)] + [("t2", 1)])
        self.assertEqual(self.drain(t, cur), ([], cur))

    def test_late_alert_is_not_missed(self):
        t = self.token()
        _, cur = self.drain(t)
        hxstore.insert_alerts("t1", [alert(3), alert(2000, at="2026-11-01T00:00:00.000Z")])  # 3 is known already
        self.assertEqual(self.drain(t, cur)[0], [("t1", 2000)])

    def test_cursor_is_not_reused_after_a_tenant_is_deleted(self):
        t = self.token()
        _, cur = self.drain(t)
        hxstore.delete_tenant("t2")
        hxstore.insert_alerts("t1", [alert(6)])
        self.assertEqual(self.drain(t, cur)[0], [("t1", 6)])

    def test_alerts_from_before_the_feed_are_added_once(self):
        with store.db() as c:
            c.execute("DELETE FROM hx_alert_feed")
        hxstore.init()
        hxstore.init()
        self.assertEqual(len(self.drain(self.token())[0]), 6)

    def test_since_and_tenant(self):
        hxstore.insert_alerts("t1", [alert(9, at="2026-12-05T10:00:00.000Z")])
        t = self.token()
        self.assertEqual(self.drain(t, since="2026-12-05T13:00:00+03:00")[0], [("t1", 9)])
        self.assertEqual(self.drain(t, since="2026-12-05T10:00:01Z")[0], [])
        self.assertEqual(self.drain(t, tenant="t2")[0], [("t2", 1)])
        self.assertEqual(call("GET", "/api/v1/alerts", t, since="yesterday")[0], 422)

    def test_tenant_scope(self):
        t = self.token(["t2"], can_write=True)
        self.assertEqual(self.drain(t)[0], [("t2", 1)])
        self.assertEqual(self.drain(t, tenant="t1")[0], [])
        self.assertEqual(call("GET", "/api/v1/alerts/t1/1", t)[0], 404)
        self.assertEqual(call("PATCH", "/api/v1/alerts/t1/1", t, {"status": "escalated"})[0], 404)
        self.assertEqual(hxstore.get_alert("t1", 1)["soc_status"], "new")

    def test_revoked_and_expired(self):
        t = self.token()
        tid = call("GET", "/api/tokens", cookie=self.admin)[1][0]["id"]
        self.assertEqual(call("GET", "/api/v1/alerts", t)[0], 200)
        self.assertEqual(call("DELETE", f"/api/tokens/{tid}", cookie=self.admin)[0], 200)
        self.assertEqual(call("GET", "/api/v1/alerts", t)[0], 401)
        t = self.token()
        with store.db() as c:
            c.execute("UPDATE api_tokens SET expires=?", (time.time() - 1,))
        self.assertEqual(call("GET", "/api/v1/alerts", t)[0], 401)

    def test_change(self):
        self.assertEqual(call("PATCH", "/api/v1/alerts/t1/1", self.token(), {"status": "escalated"})[0], 403)
        t = self.token(can_write=True)
        st, d = call("PATCH", "/api/v1/alerts/t1/1", t, {"status": "closed: benign", "note": "INC-1"})
        self.assertEqual((st, d["status"], d["note"], d["assignee"]), (200, "closed: benign", "INC-1", None))
        self.assertEqual(call("PATCH", "/api/v1/alerts/t1/1", t, {"status": "nope"})[0], 422)
        self.assertEqual(call("PATCH", "/api/v1/alerts/t1/1", t, {"soc_status": "new"})[0], 422)
        self.assertIn("api:soar", str(hxstore.list_audit(action="alert.update")))

    def test_group_key_survives_a_status_change(self):
        t = self.token(can_write=True)
        call("PATCH", "/api/v1/alerts/t1/1", t, {"status": "escalated"})
        hxstore.insert_alerts("t1", [alert(7, agent="a2")])
        key = {(a["tenant"]["id"], a["id"]): a["group_key"] for a in call("GET", "/api/v1/alerts", t)[1]["alerts"]}
        self.assertEqual(key["t1", 1], key["t1", 2])
        self.assertEqual(len({key["t1", 1], key["t1", 7], key["t2", 1]}), 3)

    def test_openapi(self):
        st, d = call("GET", "/api/v1/openapi.json", self.token())
        self.assertEqual((st, set(d["paths"])), (200, {"/alerts", "/alerts/{tenant}/{alert_id}"}))
        self.assertIn("HTTPBearer", d["components"]["securitySchemes"])


if __name__ == "__main__":
    unittest.main()
