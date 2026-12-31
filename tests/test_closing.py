"""Closing a case: open points, criteria of the playbook, lessons learned, the closing note, roles, restricted and closed cases.
python -m unittest tests.test_closing"""
import json
import time

from . import test_wordreport as tw

from app import closing, custody, hxstore, playbooks, store  # noqa: E402
from app.casefile import trt  # noqa: E402

BOOK = {"key": "pb-c", "title": "Closing book", "tasks": [{"title": "Isolate"}, {"title": "Clean"}], "closing": ["Nothing new for 72 hours", "Way in is closed"]}


class Base(tw.Base):
    def setUp(self):
        super().setUp()
        custody.init(), closing.init(), hxstore.init()
        with store.db() as c:
            for t in ("closing_marks", "lessons", "closings", "custody_items", "custody_moves", "hx_hosts", "hx_contain"):
                c.execute(f"DELETE FROM {t}")
        self.i = f"/api/investigations/{self.iid}"
        self.c = f"{self.i}/closing"

    def points(self, user="ayse"): return {p["key"]: p for p in self.ok(user, "GET", self.c)["points"]}
    def open(self): return {k for k, p in self.points().items() if not p["ok"]}

    def book(self):
        playbooks.save(playbooks.checked(BOOK), "root")
        return self.ok("ayse", "POST", f"{self.i}/playbooks", {"playbook": "pb-c"})

    def tick(self, key, done=True, user="ayse"): return self.ok(user, "PUT", f"{self.c}/criteria/{key}", {"done": done})
    def shut(self, outcome="resolved", user="ayse", **kw): return self.ok(user, "POST", f"{self.i}/close", {"outcome": outcome, "approver": "A. Manager", **kw})
    def severity(self, s): self.ok("ayse", "PATCH", f"{self.i}/record", {"severity": s})
    def card(self): return self.ok("ayse", "GET", self.i)["record"]

    def contained(self, state, agent="agent01", ask="approved"):
        with store.db() as c:
            c.execute("INSERT OR REPLACE INTO hx_hosts(tenant_id, agent_id, hostname, containment_state) VALUES('t1', ?, ?, ?)", (agent, agent.upper(), state))
            if ask:
                c.execute("INSERT INTO hx_contain(id, tenant_id, agent_id, hostname, action, state, investigation) VALUES(?, 't1', ?, ?, 'contain', ?, ?)",
                          (hxstore.new_id(), agent, agent.upper(), ask, self.iid))

    def all_done(self):
        for t in self.ok("ayse", "GET", f"{self.i}/tasks")["tasks"]:
            self.ok("ayse", "PATCH", f"{self.i}/tasks/{t['id']}", {"status": "done"})
        for x in self.ok("ayse", "GET", self.c)["criteria"]:
            self.tick(x["key"])
        for x in self.ok("ayse", "GET", f"{self.i}/custody")["items"]:
            self.ok("ayse", "PATCH", f"{self.i}/custody/{x['id']}", {"who": "Mert"})
        for n, k in enumerate(closing.TIMES):
            self.ok("ayse", "PUT", f"{self.i}/response/times/{k}", {"at_trt": trt(time.time() - 9000 + n * 60).replace(" ", "T")})
        self.ok("ayse", "PUT", f"{self.c}/lessons", {"held": trt(time.time())[:10], "people": "Ayşe, Mert", "improve": "Faster"})
        with store.db() as c:
            c.execute("INSERT INTO report_versions(investigation, n, label, final, note, author, sha256, data, made, made_by) VALUES(?,1,'1.0',1,'','ayse','x',x'00',1,'ayse')", (self.iid,))


class Points(Base):
    def test_everything_open_then_nothing(self):
        self.book()
        self.conclude(status="open")
        self.assertEqual(self.open(), {"tasks", "conclusions", "custody", "report", "times", "lessons"})
        p = self.points()
        self.assertEqual((p["tasks"]["text"], p["tasks"]["more"], p["tasks"]["tab"]), ("2 of 2 tasks are not finished", "Isolate, Clean", "tasks"))
        self.assertIn("E01", p["custody"]["text"])
        self.all_done()
        with store.db() as c:
            c.execute("UPDATE conclusions SET status='supported'")
        self.assertEqual(self.open(), set())
        self.shut()  # nothing open: no note needed
        self.assertEqual(self.card()["closing"], {"note": "", "points": []})

    def test_a_draft_is_not_a_final_report(self):
        self.assertEqual(self.points()["report"]["more"], "No version was made yet")
        self.write_all()
        self.ok("ayse", "POST", f"{self.url}/versions", {"final": False, "note": "first"})
        self.assertEqual(self.points()["report"]["more"], "The latest version is 0.1, a draft")
        self.ok("ayse", "POST", f"{self.url}/versions", {"final": True, "note": "sent"})
        self.ok("ayse", "POST", f"{self.url}/versions", {"final": False, "note": "a correction"})
        self.assertTrue(self.points()["report"]["ok"])

    def test_severity_decides_what_is_asked(self):
        ask = {"P1": {"report", "times", "lessons"}, "P2": {"report", "times", "lessons"}, "P3": {"report"}, "P4": set()}
        for s, keys in ask.items():
            self.severity(s)
            self.assertEqual(set(self.points()) & ask["P1"], keys, s)

    def test_an_investigation_without_a_number(self):
        iid = store.new_investigation("Quick look", "q.zip")
        self.case("PC-9", "9" * 64, "pc-9", name="q.zip", iid=iid)
        self.assertEqual([p["key"] for p in self.ok("ayse", "GET", f"/api/investigations/{iid}/closing")["points"]], ["evidence", "contained", "conclusions"])
        self.ok("ayse", "POST", f"/api/investigations/{iid}/close", {"outcome": "resolved"})

    def test_contained_hosts(self):
        self.contained("contained")
        self.contained("contained", "other01", ask=None)  # a host of somebody else's case
        self.assertEqual(self.points()["contained"]["text"], "Still contained on HX: AGENT01")
        self.contained("normal", ask=None)
        self.assertTrue(self.points()["contained"]["ok"])
        self.contained(None, "agent02", ask="pending")
        self.assertIn("AGENT02", self.points()["asked"]["text"])
        self.contained("contained", "agent03", ask=None)
        with store.db() as c:  # collected from HX into this case
            c.execute("INSERT INTO hx_jobs(id, tenant_id, agent_id, case_id) VALUES('job000000001', 't1', 'agent03', ?)", (self.a,))
        self.assertIn("AGENT03", self.points()["contained"]["text"])

    def test_failed_and_running_collections(self):
        store.update_case(self.a, status="failed")
        self.assertEqual(self.points()["evidence"]["text"], "1 collection could not be processed")
        store.update_case(self.a, status="running")
        self.no(409, "ayse", "POST", f"{self.i}/close", {"outcome": "resolved", "approver": "A", "note": "x"})


class Closing(Base):
    def test_open_points_need_a_note_and_stay_with_the_case(self):
        self.book()
        bad = self.no(400, "mert", "POST", f"{self.i}/close", {"outcome": "resolved", "approver": "A. Manager", "note": "  "})
        self.assertIn("closing note", bad)
        self.assertEqual(store.get_investigation(self.iid)["status"], "open")
        self.shut(user="mert", note="Customer stopped the work")  # any analyst, not only the owner
        got = self.card()["closing"]
        self.assertEqual(got["note"], "Customer stopped the work")
        for t in ("2 of 2 tasks are not finished (Isolate, Clean)", "No final report", "Not confirmed: Way in is closed"):
            self.assertIn(t, got["points"])
        row = hxstore.list_audit(action="case.close")["rows"][0]
        self.assertEqual((row["user"], json.loads(row["detail"])["note"], json.loads(row["detail"])["open"]), ("mert", got["note"], got["points"]))

    def test_nothing_came_of_it(self):
        """A false positive needs no report, lessons learned or criteria; unfinished tasks and a contained host still count."""
        self.assertIn("lessons", self.open())
        self.shut("false_positive")
        self.assertEqual(self.card()["closing"]["points"], [])
        self.ok("root", "POST", f"{self.i}/reopen", {"reason": "it was real"})
        self.book()
        self.contained("contained")
        self.no(400, "ayse", "POST", f"{self.i}/close", {"outcome": "not_confirmed", "approver": "A"})
        self.shut("not_confirmed", note="known tool")
        self.assertEqual(self.card()["closing"]["points"], ["Still contained on HX: AGENT01", "2 of 2 tasks are not finished (Isolate, Clean)"])

    def test_what_still_stops_it(self):
        for body in ({"outcome": "x", "approver": "A", "note": "n"}, {"outcome": "resolved", "note": "n"}, {"outcome": "resolved", "approver": "A", "note": "n" * 2001}):
            self.no(400, "ayse", "POST", f"{self.i}/close", body)

    def test_closed_again(self):
        self.shut(note="first")
        self.ok("root", "POST", f"{self.i}/reopen", {"reason": "more"})
        self.assertIsNone(self.ok("ayse", "GET", f"{self.i}/record")["closed_trt"])
        self.shut(note="second")
        self.assertEqual(self.card()["closing"]["note"], "second")

    def test_roles_and_closed(self):
        self.book()
        key = self.ok("deniz", "GET", self.c)["criteria"][0]["key"]
        ways = (("PUT", f"{self.c}/criteria/{key}", {"done": True}), ("PUT", f"{self.c}/lessons", {"people": "x"}), ("POST", f"{self.i}/close", {"outcome": "resolved"}))
        for w in ways:
            self.no(403, "deniz", *w)
        self.shut(note="agreed")
        for w in ways:
            self.no(409, "root", *w)
        self.ok("deniz", "GET", self.c)

    def test_restricted(self):
        quiet = self.ok("ayse", "POST", "/api/investigations", {"name": "Quiet matter", "customer": "ACME", "restricted": True, "severity": "P4"})["id"]
        url = f"/api/investigations/{quiet}"
        self.ok("ayse", "PUT", f"{url}/closing/lessons", {"improve": "Quiet lesson"})
        for user in ("mert", "root"):
            self.no(404, user, "GET", f"{url}/closing")
            self.no(404, user, "POST", f"{url}/close", {"outcome": "resolved"})
        self.ok("ayse", "POST", f"{url}/close", {"outcome": "resolved"})
        self.assertNotIn("Quiet", json.dumps(self.ok("root", "GET", "/api/hx/audit")))


class People(Base):
    def test_criteria(self):
        self.book()
        a, b = self.ok("ayse", "GET", self.c)["criteria"]
        self.assertEqual((a["text"], a["playbook"], a["done"]), ("Nothing new for 72 hours", "Closing book", False))
        a = self.tick(a["key"], user="mert")["criteria"][0]
        self.assertEqual((a["done"], a["by"]), (True, "mert"))
        self.assertEqual(self.tick(a["key"])["criteria"][0]["by"], "mert")  # ticked already: keeps the first name
        self.assertFalse(self.tick(a["key"], False)["criteria"][0]["done"])
        self.no(404, "ayse", "PUT", f"{self.c}/criteria/{'0' * 20}", {"done": True})
        self.assertEqual([json.loads(r["detail"])["confirmed"] for r in hxstore.list_audit(action="case.criterion")["rows"]], [False, True])

    def test_lessons(self):
        day = trt(time.time())[:10]
        self.assertEqual(self.points()["lessons"]["text"], "No lessons learned")
        self.assertIsNone(self.card()["lessons"])
        self.ok("ayse", "PUT", f"{self.c}/lessons", {"people": "Ayşe", "good": "Fast"})
        self.assertEqual(self.points()["lessons"]["text"], "Lessons learned: date, what to improve missing")
        self.assertEqual(self.card()["lessons"], {"held": "", "complete": False})
        self.ok("ayse", "PUT", f"{self.c}/lessons", {"held": day, "people": "Ayşe", "improve": "secret-lesson"})
        self.assertTrue(self.points()["lessons"]["ok"])
        self.assertEqual(self.card()["lessons"], {"held": day, "complete": True})
        for bad in ({"held": "soon"}, {"held": "2099-01-01"}, {"held": "0202-01-01"}, {"people": "x" * 1001}, {"good": "x" * 5001}):
            self.no(400, "ayse", "PUT", f"{self.c}/lessons", bad)
        self.assertNotIn("secret-lesson", tw.words(self.preview()))  # not for the customer

    def test_deleting_the_case(self):
        self.book()
        self.tick(self.ok("ayse", "GET", self.c)["criteria"][0]["key"])
        self.ok("ayse", "PUT", f"{self.c}/lessons", {"people": "x"})
        self.shut(note="n")
        self.ok("root", "DELETE", self.i)
        with store.db() as c:
            self.assertEqual([c.execute(f"SELECT count(*) FROM {t}").fetchone()[0] for t in ("closing_marks", "lessons", "closings")], [0, 0, 0])

    def test_an_unnamed_case_with_lessons_stays(self):
        iid = store.new_investigation("Dropped", "d.zip")
        cid = self.case("PC-9", "9" * 64, "pc-9", name="d.zip", iid=iid)
        self.ok("ayse", "PUT", f"/api/investigations/{iid}/closing/lessons", {"improve": "x"})
        self.ok("ayse", "DELETE", f"/api/cases/{cid}")
        self.assertIsNotNone(store.get_investigation(iid))
