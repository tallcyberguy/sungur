"""Case record: numbers, closing, roles, and restricted cases, which must not show up anywhere for others.
Requests go through the whole app (sign-in, middleware, routes), because that is where the rules are.
python -m unittest tests.test_casefile"""
import asyncio
import datetime as dt
import json
import sqlite3
import threading
from unittest import mock
from urllib.parse import urlsplit

import duckdb

from . import test_iris

from app import access, auth, casefile, conclusions, hxstore, iocseen, main, responselog, store, ti  # noqa: E402

ROLES = {"ayse": "analyst", "mert": "analyst", "deniz": "viewer", "root": "admin", "other": "admin"}
SECRET = ("Quiet matter", "HOST-QUIET", "quiet.example.net", "0101-QUIETCO", "quiet-file.zip")


def account(user):
    return ROLES.get(user) and {"source": "env", "secret": "x", "role": ROLES[user], "disabled": False, "must_change": False,
                                "mfa_exempt": True, "mfa": False, "mfa_setup": False}


def call(user, method, url, body=None):
    """(status, body) of one request."""
    u, sent, out = urlsplit(url), [], {"body": b""}
    data = body if isinstance(body, bytes) else json.dumps(body).encode() if body is not None else b""

    async def receive():
        if sent:
            await asyncio.sleep(3600)
        sent.append(1)
        return {"type": "http.request", "body": data, "more_body": False}

    async def send(m):
        if m["type"] == "http.response.start":
            out["status"] = m["status"]
        elif m["type"] == "http.response.body":
            out["body"] += m.get("body", b"")
    scope = {"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": method, "path": u.path, "raw_path": u.path.encode(),
             "root_path": "", "scheme": "http", "query_string": u.query.encode(), "server": ("testserver", 80), "client": ("192.0.2.9", 1),
             "headers": [(b"host", b"testserver"), (b"content-type", b"application/json"),
                         (b"cookie", f"{auth.COOKIE}={auth.make_token(user)}".encode())]}
    asyncio.run(asyncio.wait_for(main.app(scope, receive, send), 30))
    text = out["body"].decode("utf-8", "replace")
    try:
        return out["status"], json.loads(text)
    except ValueError:
        return out["status"], text


class Base(test_iris.Base):
    def setUp(self):
        super().setUp()
        casefile.init(), conclusions.init(), responselog.init()
        with store.db() as c:
            for t in ("customers", "case_counters", "case_relations", "restricted_gone", "conclusions", "conclusion_rows", "hx_jobs", "ti_jobs", "hx_contain", "response_log", "response_times", "response_limits"):
                c.execute(f"DELETE FROM {t}")
        rank = {"viewer": 0, "analyst": 1, "admin": 2}
        for p in (mock.patch.object(auth, "account", account), mock.patch.object(auth, "accounts", lambda: dict.fromkeys(ROLES, "x")),
                  mock.patch.object(auth, "has_role", lambda u, r: u in ROLES and rank[ROLES[u]] >= rank[r])):
            p.start()
            self.addCleanup(p.stop)
        self.ok("root", "POST", "/api/customers", {"name": "Example Ltd", "code": "ACME"})

    def ok(self, user, method, url, body=None):
        status, d = call(user, method, url, body)
        self.assertEqual(status, 200, f"{method} {url}: {d}")
        return d

    def no(self, code, user, method, url, body=None):
        status, d = call(user, method, url, body)
        self.assertEqual(status, code, f"{method} {url}: {d}")
        return d["detail"]

    def open(self, user="ayse", **kw):
        return self.ok(user, "POST", "/api/investigations", {"name": "Test case", "customer": "ACME", **kw})

    def record(self, iid, user="ayse"): return self.ok(user, "GET", f"/api/investigations/{iid}/record")


class Numbers(Base):
    def at(self, *when):
        return mock.patch.object(casefile.time, "time", lambda: dt.datetime(*when, tzinfo=dt.timezone.utc).timestamp())

    def test_day_in_turkish_time_and_yearly_counter(self):
        with self.at(2027, 11, 20, 21, 30), mock.patch.object(auth, "read_token", lambda t: "ayse"):  # 00:30 on the 21st in Turkey
            self.assertEqual(self.open()["number"], "1121-ACME-2027-001")
        with self.at(2027, 12, 31, 20, 59), mock.patch.object(auth, "read_token", lambda t: "ayse"):
            self.assertEqual(self.open()["number"], "1231-ACME-2027-002")
        with self.at(2027, 12, 31, 21, 0), mock.patch.object(auth, "read_token", lambda t: "ayse"):
            self.assertEqual(self.open()["number"], "0101-ACME-2028-001")

    def test_opened_at_the_same_moment(self):
        got, start = [], threading.Barrier(12)

        def one():
            start.wait()
            with store.db() as c:
                c.execute("BEGIN IMMEDIATE")
                iid = hxstore.new_id()
                c.execute("INSERT INTO investigations(id, name) VALUES(?, 'x')", (iid,))
                got.append(casefile.give_number(c, iid, "ACME", 1_800_000_000))
                c.execute("COMMIT")
        threads = [threading.Thread(target=one) for _ in range(12)]
        [t.start() for t in threads], [t.join() for t in threads]
        self.assertEqual(sorted(int(n[-3:]) for n in got), list(range(1, 13)))

    def test_never_changes_and_never_comes_back(self):
        a = self.open()
        self.ok("root", "POST", "/api/customers", {"name": "Second Ltd", "code": "SECOND"})
        self.assertEqual(self.ok("ayse", "PATCH", f"/api/investigations/{a['id']}/record", {"customer": "SECOND"})["number"], a["number"])
        self.ok("root", "DELETE", f"/api/investigations/{a['id']}")
        self.assertEqual(self.open()["number"][-3:], "002")

    def test_older_investigation_gets_one_with_its_customer(self):
        r = self.record(self.iid)
        self.assertEqual((r["number"], r["status"], r["restricted"], r["owner"]), (None, "open", False, ""))
        self.ok("ayse", "PATCH", f"/api/investigations/{self.iid}/record", {"itsm": "INC-7"})
        self.assertIsNone(self.record(self.iid)["number"])
        r = self.ok("ayse", "PATCH", f"/api/investigations/{self.iid}/record", {"customer": "ACME"})
        self.assertRegex(r["number"], r"^\d{4}-ACME-\d{4}-001$")


class Customers(Base):
    def test_codes_and_roles(self):
        self.no(403, "ayse", "POST", "/api/customers", {"name": "New one", "code": "NEW"})
        for bad in ("A", "acme", "İST", "A-B", "A" * 13, ""):
            self.no(400, "root", "POST", "/api/customers", {"name": "New one", "code": bad})
        self.no(409, "root", "POST", "/api/customers", {"name": "Again", "code": "ACME"})
        self.ok("root", "PATCH", "/api/customers/ACME", {"name": "Example GmbH"})
        self.open()
        self.no(409, "root", "DELETE", "/api/customers/ACME")
        self.ok("root", "POST", "/api/customers", {"name": "Unused", "code": "UNUSED"})
        self.ok("root", "DELETE", "/api/customers/UNUSED")
        self.assertEqual([(u["code"], u["name"]) for u in self.ok("deniz", "GET", "/api/customers")["customers"]], [("ACME", "Example GmbH")])


class Closing(Base):
    def test_older_app_db_gets_the_columns(self):
        old = store.DATA / "old.db"
        old.unlink(missing_ok=True)
        with sqlite3.connect(old) as c:
            c.execute("CREATE TABLE investigations(id TEXT PRIMARY KEY, name TEXT, zip_name TEXT, created REAL, updated REAL, status TEXT, notes TEXT)")
            c.execute("INSERT INTO investigations VALUES('aaaaaaaaaaaa', 'Older', 'a.zip', 1, 1, 'closed', 'kept')")
        c.close()
        with mock.patch.object(store, "APP_DB", old):
            store.init(), store.init()  # the second start changes nothing
            inv = store.get_investigation("aaaaaaaaaaaa")
            casefile.init()
            r = casefile.public(inv)
        self.assertEqual((inv["name"], inv["status"], inv["notes"]), ("Older", "closed", "kept"))
        self.assertEqual((r["number"], r["restricted"], r["people"], r["owner"], r["closed_trt"]), (None, False, [], "", None))

    def test_checks(self):
        iid = self.open()["id"]
        url = f"/api/investigations/{iid}"
        for bad in ({"severity": "P5"}, {"phase": "x"}, {"customer": "NONE"}, {"customer": ""}, {"owner": "nobody"}, {"name": " "}, {"itsm": "x" * 61}):
            self.no(400, "ayse", "PATCH", f"{url}/record", bad)
        self.no(400, "ayse", "POST", "/api/investigations", {"name": "No customer"})
        self.no(400, "ayse", "PATCH", url, {"status": "closed"})
        self.no(400, "ayse", "POST", f"{url}/close", {"outcome": "x"})
        self.assertIn("severity", self.no(400, "ayse", "POST", f"{url}/close", {"outcome": "resolved"}))
        self.ok("ayse", "PATCH", f"{url}/record", {"severity": "P2"})
        self.assertIn("approval", self.no(400, "ayse", "POST", f"{url}/close", {"outcome": "resolved"}))
        r = self.ok("ayse", "POST", f"{url}/close", {"outcome": "resolved", "approver": "Test Manager", "note": "agreed"})
        self.assertEqual((r["status"], r["outcome"], r["approver"], r["closed_by"]), ("closed", "resolved", "Test Manager", "ayse"))

    def test_closed_case_refuses_changes(self):
        other = self.open()["id"]
        self.ok("ayse", "POST", f"/api/investigations/{self.iid}/close", {"outcome": "false_positive"})
        i, a = f"/api/investigations/{self.iid}", f"/api/cases/{self.a}"
        ways = [("PATCH", i, {"notes": "x"}), ("PATCH", f"{i}/record", {"itsm": "1"}), ("POST", f"{i}/close", {"outcome": "resolved"}),
                ("PATCH", a, {"notes": "x"}), ("DELETE", a, None), ("POST", f"{a}/rerun", None), ("POST", f"{a}/move", {"investigation": other}),
                ("PUT", f"{a}/marks", {}), ("POST", f"/api/iocs/{self.iid}", {"iocs": [{"value": "192.0.2.1"}]}), ("PUT", f"{i}/report", {"title": "x"})]
        for method, url, body in ways:
            self.assertIn("closed", self.no(409, "root", method, url, body), url)
        b = self.case("PC-2", "b" * 64, "pc-2", iid=other)  # and nothing comes in from outside
        self.no(409, "root", "POST", f"/api/cases/{b}/move", {"investigation": self.iid})
        (store.INBOX / "late.zip").write_bytes(b"x")
        self.no(409, "root", "POST", "/api/evidence/add", {"inbox": ["late.zip"], "investigation": self.iid})
        self.assertEqual(call("deniz", "GET", i)[0], 200)  # reading goes on
        self.no(403, "ayse", "POST", f"{i}/reopen", {"reason": "new evidence"})
        self.no(400, "root", "POST", f"{i}/reopen", {"reason": " "})
        self.ok("root", "POST", f"{i}/reopen", {"reason": "new evidence"})
        self.ok("ayse", "PATCH", i, {"notes": "x"})
        self.assertEqual((self.record(self.iid)["outcome"], self.record(self.iid)["closed_trt"]), ("", None))
        self.assertEqual([r["action"] for r in hxstore.list_audit(action="case.")["rows"]],
                         ["case.change", "case.reopen", "case.close", "case.open"])

    def test_who_may_write_and_delete(self):
        i = f"/api/investigations/{self.iid}"
        for method, url, body in (("POST", "/api/investigations", {"name": "x", "customer": "ACME"}), ("PATCH", f"{i}/record", {"itsm": "1"}),
                                  ("POST", f"{i}/close", {"outcome": "resolved"}), ("DELETE", i, None)):
            self.no(403, "deniz", method, url, body)
        self.no(403, "ayse", "DELETE", i)
        self.ok("ayse", "PATCH", f"{i}/record", {"severity": "P3"})
        self.ok("ayse", "DELETE", f"/api/cases/{self.a}")  # the last collection goes, the case stays
        self.assertEqual(self.record(self.iid)["severity"], "P3")
        self.ok("root", "DELETE", i)
        self.no(404, "root", "GET", f"{i}/record")
        self.assertEqual([r["action"] for r in hxstore.list_audit()["rows"]][:2], ["case.delete", "evidence.delete"])

    def test_case_without_evidence_opens_everywhere(self):
        i = f"/api/investigations/{self.open()['id']}"
        for url in (i, f"{i}/record", f"{i}/coverage", f"{i}/findings", f"{i}/timeline", f"{i}/timeline/facets", f"{i}/timeline/hist", f"{i}/connections",
                    f"{i}/report", f"{i}/report/file?format=html", f"{i}/report/file?format=json", f"{i}/export/findings", i.replace("investigations", "iocs"),
                    i.replace("investigations", "conclusions")):
            self.ok("deniz", "GET", url)

    def test_related(self):
        a, b = self.open(name="Mail"), self.open(name="Accounts")
        self.no(404, "ayse", "POST", f"/api/investigations/{a['id']}/related", {"other": "0101-ACME-2000-001"})
        self.no(400, "ayse", "POST", f"/api/investigations/{a['id']}/related", {"other": a["number"]})
        self.ok("ayse", "POST", f"/api/investigations/{a['id']}/related", {"other": b["number"].lower(), "reason": "opened in parallel"})
        self.assertEqual([(x["name"], x["reason"]) for x in self.record(b["id"])["related"]], [("Mail", "opened in parallel")])
        self.ok("ayse", "DELETE", f"/api/investigations/{b['id']}/related?other={a['id']}")
        self.assertEqual(self.record(a["id"])["related"], [])


class Restricted(Base):
    """ayse owns the secret case and deniz is named on it. mert (analyst) and other (admin) must not learn that it exists."""

    def setUp(self):
        super().setUp()
        self.ok("root", "POST", "/api/customers", {"name": "Quiet Co", "code": "QUIETCO"})
        with mock.patch.object(casefile.time, "time", lambda: 1_830_300_000.0), mock.patch.object(auth, "read_token", lambda t: "ayse"):  # 1 January 2028
            r = self.open(name=SECRET[0], customer="QUIETCO", restricted=True, people=["deniz"], severity="P3")
        self.secret, self.number = r["id"], r["number"]
        self.assertIn(SECRET[3], self.number)
        self.c = self.case(SECRET[1], "c" * 64, "quiet", SECRET[4], iid=self.secret)
        self.mark(self.c, ("confirmed", "beacon", "t1071", f"curl http://{SECRET[2]}/a and 198.51.100.7"))
        self.mark(self.a, ("confirmed", "beacon", "t1071", f"curl http://{SECRET[2]}/a and 198.51.100.7"))
        url = f"/api/investigations/{self.secret}"
        self.ok("ayse", "POST", f"/api/iocs/{self.secret}", {"iocs": [{"value": "198.51.100.7"}]})
        self.ok("ayse", "POST", f"/api/iocs/{self.iid}", {"iocs": [{"value": "198.51.100.7"}]})
        self.ok("ayse", "POST", f"{url}/related", {"other": self.iid, "reason": "same person"})
        self.ok("ayse", "PATCH", url, {"notes": "x"})
        with store.db() as c:
            c.execute("INSERT INTO hx_jobs(id, tenant_id, agent_id, kind, state, created, params, case_id) VALUES('jobjobjobjob','t','a','triage','COMPLETE',1,'{}',?)", (self.c,))
        self.job = ti.new_job(self.secret, "ioc", ["198.51.100.7"], "ayse")

    def words(self): return (*(w for w in SECRET if w != SECRET[2]), self.secret, self.c, self.number)

    def leaks(self, d):
        text = d if isinstance(d, str) else json.dumps(d, ensure_ascii=False)
        return [w for w in self.words() if w in text]

    def get(self, user, url):
        try:
            return call(user, "GET", url)
        except duckdb.Error:  # the small test databases do not have every table and column
            return 500, ""

    def routes(self):
        """Every GET route of the API with the ids of the secret case filled in, and of the open one."""
        def walk(routes, prefix=""):
            for r in routes:
                inner = getattr(r, "routes", None) or getattr(getattr(r, "original_router", None), "routes", None)
                if inner and not getattr(r, "methods", None):
                    yield from walk(inner, prefix)
                elif "GET" in (getattr(r, "methods", None) or ()):
                    yield r.path
        out = set()
        for path in walk(main.app.router.routes):
            if not path.startswith("/api/") or path.startswith("/api/hx/") and "{" in path:
                continue  # these name a controller, a job or a rule, and would call the controller
            for iid, cid in ((self.secret, self.c), (self.iid, self.a)):
                url = path
                for name, v in (("iid", iid), ("cid", cid), ("case", cid), ("node", "n"), ("row_id", "0"), ("jid", self.job), ("sid", "x"), ("key", "pb-x"),
                                ("pid", "x"), ("n", "1")):
                    url = url.replace("/{%s}" % name, f"/{v}")
                if path == "/api/investigations/{iid}/{cid}/next" or "conclusions" in path and "{cid}" in path:
                    url = url.replace(cid, "000000000000")
                out.add((path, url, iid == self.secret and url != path))
        return sorted(out)

    def test_no_page_shows_it(self):
        routes, seen = self.routes(), 0
        self.assertGreater(len(routes), 80)
        for path, url, inside in routes:
            q = "?" + "&".join(("q=quiet", f"v=198.51.100.7&case={self.c}", f"case_id={self.c}"))
            for user in ("mert", "other"):
                status, d = self.get(user, url + q)
                self.assertNotIn("{", url, path)
                self.assertEqual(self.leaks(d), [], f"{user} {url}")
                if inside:
                    self.assertEqual(status, 404, f"{user} {url}: {str(d)[:200]}")
            status, d = self.get("ayse", url + q)
            seen += status == 200 and bool(self.leaks(d))
        self.assertGreater(seen, 10)  # the owner does see it: the test looks in the right places

    def test_owner_named_people_and_others(self):
        self.assertEqual({u: self.secret in [i["id"] for i in self.ok(u, "GET", "/api/investigations")] for u in ROLES},
                         {"ayse": True, "deniz": True, "mert": False, "root": False, "other": False})
        self.no(403, "deniz", "PATCH", f"/api/investigations/{self.secret}", {"notes": "y"})  # named, but still a viewer
        also = lambda u: [x["name"] for e in self.ok(u, "GET", f"/api/iocs/{self.iid}")["iocs"] if e["value"] == "198.51.100.7" for x in e["also"]]  # noqa: E731
        self.assertEqual((also("ayse"), also("mert"), also("ayse")), ([SECRET[0]], [], [SECRET[0]]))
        self.assertEqual((len(self.record(self.iid)["related"]), self.record(self.iid, "mert")["related"]), (1, []))
        self.assertTrue(any(i["id"] == self.secret for i, *_ in iocseen.lists()[0]))  # the background work covers it

    def test_no_change_from_outside(self):
        i, c = f"/api/investigations/{self.secret}", f"/api/cases/{self.c}"
        for method, url, body in (("PATCH", i, {"notes": "x"}), ("DELETE", i, None), ("PATCH", f"{i}/record", {"people": ["mert"]}), ("DELETE", c, None),
                                  ("POST", f"{i}/close", {"outcome": "resolved"}), ("POST", f"/api/cases/{self.a}/move", {"investigation": self.secret}),
                                  ("POST", f"{c}/move", {"investigation": self.iid}), ("POST", f"/api/iocs/{self.secret}/parse", {"text": "198.51.100.7"}),
                                  ("DELETE", f"/api/ti/jobs/{self.job}", None), ("POST", f"/api/investigations/{self.iid}/related", {"other": self.number}),
                                  ("POST", "/api/iocs/lookup", {"values": ["198.51.100.7"], "investigation": self.secret}),
                                  ("POST", "/api/rules/test", {"case_id": self.c, "node": "n", "where": "1=1"})):
            self.assertEqual(self.leaks(self.no(404, "other", method, url, body)), [], url)

    def test_same_file_is_not_reported(self):
        self.assertEqual([x["investigation"] for x in store.find_evidence("c" * 64)], [self.secret])
        access.enter("mert")
        try:
            self.assertEqual(store.find_evidence("c" * 64), [])
            self.assertIsNone(hxstore.list_jobs()[0]["case_id"])
        finally:
            access._user.set(None)

    def test_only_the_owner_changes_access(self):
        url = f"/api/investigations/{self.secret}/record"
        self.ok("ayse", "PATCH", url, {"people": ["deniz", "mert"]})
        self.no(403, "mert", "PATCH", url, {"people": ["mert"]})
        self.no(403, "mert", "PATCH", url, {"restricted": False})
        self.no(403, "mert", "PATCH", url, {"owner": "mert"})
        self.ok("mert", "PATCH", url, {"itsm": "INC-1"})
        self.assertEqual(self.ok("ayse", "PATCH", url, {"owner": "mert", "people": []})["people"], ["ayse"])  # not out by accident
        self.assertEqual(self.ok("mert", "PATCH", url, {"people": []})["people"], [])
        self.no(404, "ayse", "GET", url)

    def test_restricting_an_open_case_hides_its_past(self):
        i = f"/api/investigations/{self.iid}"
        self.ok("mert", "PATCH", i, {"name": "Former name"})
        self.ok("mert", "PATCH", i, {"name": "Newer name"})
        text = lambda u: json.dumps(self.ok(u, "GET", "/api/hx/audit"))  # noqa: E731
        self.assertIn("Former name", text("other"))
        r = self.ok("mert", "PATCH", f"{i}/record", {"restricted": True})
        self.assertEqual((r["owner"], r["people"]), ("mert", []))
        self.assertNotIn("Former name", text("other"))
        self.assertNotIn("Newer name", text("other"))
        self.assertIn("Former name", text("mert"))
        self.assertEqual(self.ok("other", "GET", "/api/hx/audit")["total"], len(self.ok("other", "GET", "/api/hx/audit")["rows"]))

    def test_deleted_case_stays_out_of_the_log(self):
        self.ok("ayse", "PATCH", f"/api/investigations/{self.secret}/record", {"people": ["deniz", "root"]})
        self.ok("root", "DELETE", f"/api/investigations/{self.secret}")
        self.assertEqual(self.leaks(self.ok("other", "GET", "/api/hx/audit")), [])
        self.assertIn(SECRET[0], self.leaks(self.ok("ayse", "GET", "/api/hx/audit")))

    def test_never_to_iris(self):
        d = test_iris.irisapi.preview(self.secret, test_iris.req())
        picks = [{"key": x["key"], "hash": x["hash"]} for x in d["items"]]
        self.assertIn("restricted", self.no(409, "ayse", "POST", f"/api/iris/investigations/{self.secret}/send", {"items": picks, "new": self.NEW}))

    def test_someone_else_is_let_in_on_the_server(self):
        self.assertIn("no active account", casefile.allow(self.number, "nobody"))
        casefile.allow(self.number, "root")
        self.assertEqual(self.record(self.secret, "root")["people"], ["deniz", "root"])


