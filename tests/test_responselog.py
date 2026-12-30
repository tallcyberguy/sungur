"""The response log: entries, milestones, time limits, containment approved on HX, the report built from it, roles, restricted and closed cases.
python -m unittest tests.test_responselog"""
import json
import sqlite3
import time
from unittest import mock

from . import test_wordreport as tw

from app import hxapi, hxclient, hxstore, responselog as rl, store, wordreport as wr  # noqa: E402
from app.casefile import epoch, trt  # noqa: E402

HOUR = 3600


def at(hours=0): return trt(time.time() + hours * HOUR).replace(" ", "T")


class Base(tw.Base):
    def setUp(self):
        super().setUp()
        self.r = f"/api/investigations/{self.iid}/response"
        with store.db() as c:
            c.execute("DELETE FROM hx_tenants")
            c.execute("DELETE FROM audit")

    def log(self, kind="containment", text="Host isolated", when=None, user="ayse", **kw):
        return self.ok(user, "POST", self.r, {"kind": kind, "text": text, "at_trt": when or at(), **kw})

    def time(self, key, when): return self.ok("ayse", "PUT", f"{self.r}/times/{key}", {"at_trt": when})

    def limits(self, **p1): self.ok("root", "PUT", "/api/response-limits", {"limits": {"P1": p1}})

    def opened(self, hours):
        with store.db() as c:
            c.execute("UPDATE investigations SET created=? WHERE id=?", (time.time() + hours * HOUR, self.iid))

    def states(self): return {x["key"]: x["state"] for x in self.ok("ayse", "GET", self.r)["limits"]}


class Entries(Base):
    def test_add_change_delete(self):
        self.log(text="Second", when=at(-1), approver="Customer's manager")
        d = self.log("notification", "First", at(-2), contact="IT manager, phone")
        self.assertEqual([(e["text"], e["who"], e["approver"], e["contact"], e["auto"]) for e in d["entries"]],
                         [("First", "ayse", "", "IT manager, phone", False), ("Second", "ayse", "Customer's manager", "", False)])
        self.assertEqual(d["informed_trt"].replace(" ", "T"), at(-2))
        url = f"{self.r}/{d['entries'][1]['id']}"
        self.ok("mert", "PATCH", url, {"text": "Second, corrected", "who": "Network team"})
        d = self.ok("mert", "DELETE", f"{self.r}/{d['entries'][0]['id']}")
        self.assertEqual([(e["text"], e["who"], e["updated_by"]) for e in d["entries"]], [("Second, corrected", "Network team", "mert")])
        self.assertIsNone(d["informed"])
        rows = {r["action"]: r for r in hxstore.list_audit()["rows"]}
        self.assertEqual(json.loads(rows["response.change"]["detail"])["from"], {"text": "Second", "who": "ayse"})
        self.assertEqual(json.loads(rows["response.delete"]["detail"])["text"], "First")

    def test_refuses(self):
        good = {"kind": "containment", "text": "x", "at_trt": at()}
        for bad in ({"text": "  "}, {"kind": "party"}, {"at_trt": ""}, {"at_trt": "0202-01-01T10:00"}, {"at_trt": "soon"}, {"at_trt": at(2)}, {"text": "x" * 2001}, {"who": "x" * 201}):
            self.no(400, "ayse", "POST", self.r, good | bad)
        self.no(400, "ayse", "POST", self.r, {"text": "x"})
        self.no(400, "ayse", "PUT", f"{self.r}/times/detected", {"at_trt": at(5)})
        self.no(404, "ayse", "PUT", f"{self.r}/times/informed", {"at_trt": at()})  # comes from the log
        self.no(404, "ayse", "PATCH", f"{self.r}/nothere", {"text": "x"})
        self.assertEqual(self.ok("ayse", "GET", self.r)["entries"], [])

    def test_an_entry_of_another_case_stays(self):
        e = self.log()["entries"][0]["id"]
        other = self.ok("ayse", "POST", "/api/investigations", {"name": "Other", "customer": "ACME"})["id"]
        for method in ("PATCH", "DELETE"):
            self.no(404, "ayse", method, f"/api/investigations/{other}/response/{e}", {"text": "y"})

    def test_roles_and_closed(self):
        e = self.log()["entries"][0]["id"]
        body = {"kind": "other", "text": "x", "at_trt": at()}
        self.assertEqual(len(self.ok("deniz", "GET", self.r)["entries"]), 1)
        for method, url, b in (("POST", self.r, body), ("PATCH", f"{self.r}/{e}", {"text": "y"}), ("DELETE", f"{self.r}/{e}", None), ("PUT", f"{self.r}/times/detected", {"at_trt": at()})):
            self.no(403, "deniz", method, url, b)
        self.no(403, "ayse", "PUT", "/api/response-limits", {"limits": {}})
        with store.db() as c:
            c.execute("UPDATE investigations SET status='closed', closed=? WHERE id=?", (time.time(), self.iid))
        for method, url, b in (("POST", self.r, body), ("PATCH", f"{self.r}/{e}", {"text": "y"}), ("DELETE", f"{self.r}/{e}", None), ("PUT", f"{self.r}/times/detected", {"at_trt": at()})):
            self.no(409, "ayse", method, url, b)

    def test_deleted_with_the_case(self):
        self.log(), self.time("detected", at(-1))
        self.ok("root", "DELETE", f"/api/investigations/{self.iid}")
        with store.db() as c:
            self.assertEqual([c.execute(f"SELECT count(*) FROM {t}").fetchone()[0] for t in ("response_log", "response_times")], [0, 0])


class Limits(Base):
    def test_none_come_with_sungur(self):
        self.opened(-100)
        self.assertEqual((self.states(), self.ok("ayse", "GET", self.r)["limits_set"]), ({}, False))
        self.assertEqual(self.ok("ayse", "GET", "/api/investigations")[0]["limits_overdue"], [])

    def test_from_opening_then_from_detection(self):
        self.limits(response=30, notice=120)
        self.opened(-1)
        self.assertEqual(self.states(), {"response": "overdue", "notice": "running"})
        self.time("detected", at(-3))
        self.assertEqual(self.states(), {"response": "overdue", "notice": "overdue"})
        self.time("responded", at(-2.75))
        self.log("notification", "told", at(-0.5))
        self.assertEqual(self.states(), {"response": "met", "notice": "late"})
        self.time("detected", "")
        self.assertEqual(self.states()["notice"], "met")

    def test_update_runs_from_the_last_word(self):
        self.limits(update=120)
        self.assertEqual(self.states(), {})
        self.log("notification", "first", at(-5))
        self.assertEqual(self.states(), {"update": "overdue"})
        self.log("containment", "an action is not a word to the customer")
        self.assertEqual(self.states(), {"update": "overdue"})
        self.log("notification", "second", at(-1))
        self.assertEqual(self.states(), {"update": "running"})
        self.time("recovered", at())
        self.assertEqual(self.states(), {})

    def test_list_and_dashboard_say_the_same(self):
        self.limits(response=30, notice=30, update=60)
        self.opened(-2)
        listed = lambda: self.ok("mert", "GET", "/api/investigations")[0]["limits_overdue"]  # noqa: E731
        self.assertEqual(listed(), ["First response", "First notification"])
        self.assertEqual(self.ok("mert", "GET", "/api/dashboard")["kpis"]["limits_overdue"], 1)
        self.log("notification", "told", at(-1.9))
        self.time("responded", at(-1.9))
        self.assertEqual(listed(), ["Status update"])
        self.ok("ayse", "PATCH", f"/api/investigations/{self.iid}/record", {"severity": "P4"})
        self.assertEqual(listed(), [])

    def test_a_closed_case_has_nothing_to_chase(self):
        self.limits(response=30, notice=30, update=60)
        self.opened(-5)
        self.log("notification", "told", at(-4))
        with store.db() as c:
            c.execute("UPDATE investigations SET status='closed', closed=? WHERE id=?", (time.time(), self.iid))
        self.assertEqual(self.states(), {"notice": "late"})
        self.assertEqual(self.ok("ayse", "GET", "/api/investigations")[0]["limits_overdue"], [])

    def test_bad_limits(self):
        for bad in ({"P9": {}}, {"P1": {"party": 1}}, {"P1": {"notice": 0}}, {"P1": {"notice": -5}}, {"P1": {"notice": 10**9}}):
            self.no(400, "root", "PUT", "/api/response-limits", {"limits": bad})
        self.ok("root", "PUT", "/api/response-limits", {"limits": {"P1": {"notice": 5, "update": None}, "P2": {}}})
        self.assertEqual(self.ok("deniz", "GET", "/api/response-limits")["limits"], {"P1": {"notice": 5}})

    def test_order_and_spans(self):
        self.time("started", at(-10)), self.time("detected", at(-8)), self.time("confirmed", at(-7))
        self.assertEqual(self.time("contained", at(-5))["spans"], [{"label": "Attack start to detection", "minutes": 120}, {"label": "Confirmation to containment", "minutes": 120}])
        self.assertEqual(self.time("recovered", at(-6))["odd"], ["“Back in service” is before “Contained”"])


class Hx(Base):
    """Approvals go through the real route; only the controller is a stand-in."""
    def setUp(self):
        super().setUp()
        self.reply = {"contain": "contained", "release": "normal"}
        self.state = "normal"
        tenant = {"id": "t1", "name": "T1", "admin_user": "a", "admin_secret": "s"}

        def act(kind):
            def f(s, aid):
                self.state = self.reply[kind]
                return 202, None
            return f
        for p in (mock.patch.object(hxapi, "tenant_or_404", lambda tid: {**tenant, "id": tid}), mock.patch.object(hxapi, "_hostname", lambda t, a: "SRV-7"),
                  mock.patch.object(hxclient, "session", lambda t, admin=False: None), mock.patch.object(hxclient, "contain", act("contain")),
                  mock.patch.object(hxclient, "approve_contain", act("contain")), mock.patch.object(hxclient, "release", act("release")),
                  mock.patch.object(hxclient, "containment", lambda s, a: {"state": self.state})):
            p.start()
            self.addCleanup(p.stop)

    def ask(self, iid=None, action="contain", user="ayse", code=200, tenant="t1"):
        s, d = tw.tc.call(user, "POST", "/api/hx/containment", {"tenant_id": tenant, "agent_id": "agent1", "action": action, "reason": "ticket 1", "investigation": iid or ""})
        self.assertEqual(s, code, d)
        return d.get("id")

    def approve(self, cid, user="root"): return self.ok(user, "POST", f"/api/hx/containment/{cid}/approve")
    def rows(self, user="ayse"): return self.ok(user, "GET", self.r)["entries"]

    def test_both_names_in_the_log_and_the_report(self):
        cid = self.ask(self.iid)
        self.assertEqual(self.rows(), [])  # asked for is not done
        self.assertEqual(self.approve(cid)["logged"], True)
        e = self.rows()[0]
        self.assertEqual((e["kind"], e["who"], e["approver"], e["auto"], e["text"]), ("containment", "ayse", "root", True, "SRV-7: Trellix HX ile ağdan izole edildi."))
        self.assertEqual(e["at_trt"], trt(hxstore.get_contain(cid)["decided_at"]))
        text = tw.words(self.preview())
        for w in (e["at_trt"], e["text"], "root"):
            self.assertIn(w, text)
        self.approve(self.ask(self.iid, "release"))
        self.assertEqual([(x["kind"], x["text"]) for x in self.rows()][1:], [("recovery", "SRV-7: Trellix HX izolasyonu kaldırıldı.")])

    def test_not_contained_yet_is_said(self):
        self.reply["contain"] = "containing"
        self.approve(self.ask(self.iid))
        self.assertIn("komutu gönderildi (denetleyicideki durum: containing)", self.rows()[0]["text"])

    def test_facts_stay_text_can_change(self):
        self.approve(self.ask(self.iid))
        e = self.rows()[0]
        url = f"{self.r}/{e['id']}"
        for bad in ({"who": "mert"}, {"approver": ""}, {"at_trt": at(-3)}):
            self.no(400, "ayse", "PATCH", url, bad)
        d = self.ok("ayse", "PATCH", url, {"text": "Better words", "kind": "eradication"})
        self.assertEqual((d["entries"][0]["text"], d["entries"][0]["at"]), ("Better words", e["at"]))

    def test_no_entry_without_success(self):
        cid = self.ask(self.iid)
        with mock.patch.object(hxclient, "contain", side_effect=hxclient.HXError(500, "no answer")):
            self.no(502, "root", "POST", f"/api/hx/containment/{cid}/approve")
        self.ok("root", "POST", f"/api/hx/containment/{self.ask(self.iid)}/reject", {"reason": "no"})
        self.assertEqual(self.rows(), [])
        self.assertIsNone(self.approve(self.ask())["logged"])  # no case named

    def test_a_problem_with_the_log_does_not_fail_the_approval(self):
        cid = self.ask(self.iid)
        with mock.patch.object(rl, "from_hx", side_effect=sqlite3.OperationalError("locked")), self.assertLogs("uvicorn.error"):
            self.assertEqual(self.approve(cid)["logged"], False)
        self.assertEqual(hxstore.get_contain(cid)["state"], "done")
        cid = self.ask(self.iid)
        with store.db() as c:
            c.execute("UPDATE investigations SET status='closed' WHERE id=?", (self.iid,))
        self.assertEqual(self.approve(cid)["logged"], False)  # a closed case stays as it is
        self.assertEqual(self.rows(), [])
        self.ask(self.iid, code=409)

    def test_not_into_the_case_of_another_customer(self):
        with store.db() as c:
            c.execute("UPDATE customers SET tenant_id='t2' WHERE code='ACME'")
        self.ask(self.iid, code=400)
        cases = lambda t: self.ok("ayse", "GET", f"/api/hx/containment/cases?tenant_id={t}&agent_id=agent1")["cases"]  # noqa: E731
        self.assertEqual((cases("t1"), [c["id"] for c in cases("t2")]), ([], [self.iid]))
        self.ask(self.iid, tenant="t2")

    def test_likely_case(self):
        likely = lambda: self.ok("ayse", "GET", "/api/hx/containment/cases?tenant_id=t1&agent_id=agent1")["likely"]  # noqa: E731
        self.assertIsNone(likely())
        with store.db() as c:
            c.execute("INSERT INTO hx_jobs(id, tenant_id, agent_id, kind, state, created, params, case_id) VALUES('j1','t1','agent1','triage','COMPLETE',1,'{}',?)", (self.a,))
        self.assertEqual(likely(), self.iid)
        other = self.ok("ayse", "POST", "/api/investigations", {"name": "Other", "customer": "ACME"})["id"]
        self.approve(self.ask(other))
        self.assertEqual(likely(), other)  # the release belongs where the containment was
        self.no(403, "deniz", "GET", "/api/hx/containment/cases?tenant_id=t1&agent_id=agent1")

    def test_restricted_case(self):
        quiet = self.ok("ayse", "POST", "/api/investigations", {"name": "Quiet matter", "customer": "ACME", "restricted": True})["id"]
        self.ask(quiet, user="mert", code=404)
        cid = self.ask(quiet)
        d = self.approve(cid)
        self.assertIsNone(d["logged"])  # root may not know the case, so nothing is said
        for user in ("root", "mert"):
            for url in ("/api/hx/containment", "/api/hx/audit", "/api/hx/containment/cases?tenant_id=t1&agent_id=agent1"):
                text = json.dumps(self.ok(user, "GET", url))
                self.assertFalse("Quiet matter" in text or quiet in text, (user, url))
            self.no(404, user, "GET", f"/api/investigations/{quiet}/response")
        self.assertIn("containment.contain.approve", json.dumps(self.ok("root", "GET", "/api/hx/audit")))  # the containment itself is no secret
        self.assertEqual([(e["who"], e["approver"]) for e in self.ok("ayse", "GET", f"/api/investigations/{quiet}/response")["entries"]], [("ayse", "root")])
        self.assertEqual(self.ok("ayse", "GET", "/api/hx/containment")["requests"][0]["case"]["id"], quiet)

    def test_overdue_restricted_case_is_not_counted_for_others(self):
        quiet = self.ok("ayse", "POST", "/api/investigations", {"name": "Quiet matter", "customer": "ACME", "restricted": True, "severity": "P1"})["id"]
        self.limits(notice=1)
        with store.db() as c:
            c.execute("UPDATE investigations SET created=created-9999 WHERE id=?", (quiet,))
            from app import access
            for user, seen in (("mert", False), ("ayse", True)):
                access.enter(user)
                self.assertEqual(quiet in rl.overdue(c), seen)
            access._user.set(None)


class Report(Base):
    def test_sections_come_from_the_log(self):
        self.time("started", at(-6)), self.time("detected", at(-5)), self.time("contained", at(-2.5))
        self.log("notification", "Told about 198.51.100.7", at(-4), contact="Manager, phone")
        self.log("containment", "Blocked http://bad.example.net/x", at(-3), approver="Manager")
        self.log("other", "Internal decision")
        self.ok("ayse", "POST", f"/api/iocs/{self.iid}", {"iocs": [{"value": "198.51.100.7"}]})
        text = tw.words(self.preview())
        for w in ("Told about 198[.]51[.]100[.]7", "Manager, phone", "Blocked hxxp://", "Tespitten itibaren", "2 sa 30 dk", at(-4).replace("T", " ")):
            self.assertIn(w, text)
        self.time("confirmed", at())
        text = tw.words(self.preview())
        table = text[text.index("Tespitten itibaren"):]
        order = [table.index(w) for w in ("İlk şüpheli etkinlik", "Tespit\n", "Müşteriye ilk bildirim", "Sınırlandırma tamamlandı", "Vaka açılışı", "Olayın doğrulanması")]
        self.assertEqual(order, sorted(order))  # by time, not by name
        self.assertNotIn("Internal decision", text)
        self.assertNotIn("Hizmete dönüş", text)  # no time, no row
        d = self.page()
        by = {s["key"]: s for s in d["sections"]}
        self.assertEqual({k for k, s in by.items() if s.get("logged")}, {"notifications", "containment", "response_times"})
        self.assertEqual((by["containment"]["draft"], bool(by["eradication"]["draft"])), ("", True))
        self.assertTrue(any("back in service" in k for k in d["know"]))

    def test_final_needs_no_text_where_the_log_speaks(self):
        self.write_all()
        for k in ("containment", "notifications"):
            self.write(k, "", base=wr.texts(self.iid)[k]["updated"])
        self.assertEqual(len(self.page()["stop"]), 2)
        self.log("notification", "told"), self.log()
        self.assertEqual(self.page()["stop"], [])
        self.write("containment", "| typed | table |\n«gap»", base=wr.texts(self.iid)["containment"]["updated"])
        d = self.page()
        self.assertTrue("gap" in d["stop"][0] and any("said twice" in k for k in d["know"]))

    def test_text_and_log_both_stay(self):
        self.write("containment", "Why it was done this way.")
        self.log(text="Isolated {{ customer }}")
        text = tw.words(self.preview())
        self.assertLess(text.index("Why it was done"), text.index("Isolated {{ customer }}"))


class Upgrade(Base):
    def test_old_containment_table(self):
        with store.db() as c:
            c.execute("ALTER TABLE hx_contain DROP COLUMN investigation")
            c.execute("INSERT INTO hx_contain(id,tenant_id,agent_id,hostname,action,reason,requested_by,requested_at,state) VALUES('old','t','agent1','H','contain','r','x',1,'pending')")
        hxstore.init(), hxstore.init()
        self.assertEqual([(r["id"], r["case"]) for r in self.ok("ayse", "GET", "/api/hx/containment")["requests"]], [("old", None)])

    def test_epoch(self):
        self.assertIsNone(epoch("", "x"))
        self.assertEqual(trt(epoch("2027-01-31T14:30", "x")), "2027-01-31 14:30")
