"""A case from HX alerts: opening, adding, what the case keeps, the triage package, closing with the case, roles, restricted cases.
python -m unittest tests.test_casealerts"""
import json
import time
import zipfile
from unittest import mock

from . import test_closing as tcl, test_wordreport as tw
from .test_alert_groups import alert

from app import hxapi, hxclient, hxstore, hxsync, store, wordreport as wr  # noqa: E402
from app.casefile import trt  # noqa: E402

T, T2 = "tenant-a", "tenant-b"


class Base(tcl.Base):
    def setUp(self):
        super().setUp()
        hxapi._IND.clear()
        with store.db() as c:
            for t in ("case_alerts", "hx_alerts", "hx_jobs", "hx_tenants"):
                c.execute(f"DELETE FROM {t}")
            for t in (T, T2):
                c.execute("INSERT INTO hx_tenants(id, name) VALUES(?,?)", (t, t))
            c.execute("UPDATE customers SET tenant_id=? WHERE code='ACME'", (T,))
        hxstore.insert_alerts(T, [alert(i) for i in range(1, 6)])
        with store.db() as c:
            c.execute("UPDATE hx_hosts SET hostname='SRV-1' WHERE agent_id='agent1'")

    def draft(self, ids=(1, 2, 3, 4, 5), tid=T, user="ayse"): return self.ok(user, "POST", "/api/hx/case-draft", {"tenant_id": tid, "ids": list(ids)})

    def start(self, ids=(1, 2, 3, 4, 5), user="ayse", tid=T, detected="2026-12-01T03:01", triage=False, **case):
        return self.ok(user, "POST", "/api/hx/case", {"tenant_id": tid, "ids": list(ids), "detected_trt": detected, "triage": triage, "case": {"name": "From HX", "customer": "ACME", **case}})

    def rows(self, user="ayse", **f): return self.ok(user, "GET", "/api/hx/alerts?group=true" + "".join(f"&{k}={v}" for k, v in f.items()))["rows"]

    def status(self):
        with store.db() as c:
            return {r["alert_id"]: (r["soc_status"], r["assignee"]) for r in c.execute("SELECT * FROM hx_alerts WHERE tenant_id=?", (T,))}

    def groups(self, iid, user="ayse"): return self.ok(user, "GET", f"/api/investigations/{iid}/alerts")["groups"]


class Opening(Base):
    def test_draft(self):
        d = self.draft((5, 3, 4))
        self.assertEqual((d["n"], d["name"], d["customer"], d["host"], d["likely"]), (3, "RULE A on SRV-1", "ACME", "SRV-1", None))
        self.assertEqual(d["detected_trt"], "2026-12-01 03:03")  # the first one, 00:03 UTC
        self.assertEqual([x["id"] for x in d["cases"]], [self.iid])

    def test_open(self):
        with store.db() as c:
            c.execute("UPDATE hx_alerts SET soc_status='escalated', assignee='mert' WHERE alert_id=2")
            c.execute("UPDATE hx_alerts SET assignee='mert' WHERE alert_id=3")
        r = self.start(severity="P2")
        rec = self.ok("ayse", "GET", f"/api/investigations/{r['id']}/record")
        self.assertEqual((rec["name"], rec["owner"], rec["severity"], rec["number"]), ("From HX", "ayse", "P2", r["number"]))
        self.assertEqual({k: self.status()[k] for k in (1, 2, 3)}, {1: ("investigating", "ayse"), 2: ("escalated", "mert"), 3: ("investigating", "mert")})
        g, = self.groups(r["id"])
        self.assertEqual((g["n"], g["host"], g["title"], g["first_trt"], g["last_trt"], g["alert_id"]), (5, "SRV-1", "RULE A", "2026-12-01 03:01", "2026-12-01 03:05", 5))
        self.assertEqual((g["what"], g["status"]), (["powershell -enc AAAA"], {"investigating": 4, "escalated": 1}))
        t = {m["key"]: m["at_trt"] for m in self.ok("ayse", "GET", f"/api/investigations/{r['id']}/response")["milestones"]}
        self.assertEqual(t["detected"], "2026-12-01 03:01")
        self.assertEqual(self.ok("ayse", "GET", f"/api/investigations/{r['id']}")["alerts"][0]["n"], 5)
        self.assertEqual(r["message"], "")

    def test_refuses_before_there_is_a_case(self):
        with store.db() as c:
            c.execute("INSERT INTO customers(code, name, tenant_id) VALUES('BETA', 'Beta', ?)", (T2,))
            before = c.execute("SELECT count(*) FROM investigations").fetchone()[0]
        hxstore.insert_alerts(T, [alert(20, agent="agent2")])
        good = {"tenant_id": T, "ids": [1], "case": {"name": "x", "customer": "ACME"}}
        late = trt(time.time() + 9000).replace(" ", "T")
        for code, bad in ((400, {"ids": []}), (404, {"ids": [1, 99]}), (400, {"ids": [1, 20]}), (404, {"tenant_id": T2}), (404, {"tenant_id": "none"}), (400, {"detected_trt": late}),
                          (400, {"detected_trt": "soon"}), (400, {"case": {"name": "x", "customer": "BETA"}}), (400, {"case": {"name": "", "customer": "ACME"}}),
                          (400, {"case": {"name": "x", "customer": "ACME", "playbook": "nope"}})):
            self.no(code, "ayse", "POST", "/api/hx/case", good | bad)
        with store.db() as c:
            self.assertEqual(c.execute("SELECT count(*) FROM investigations").fetchone()[0], before)
        self.assertEqual(self.status()[1], ("new", None))

    def test_no_detected_time(self):
        r = self.start(detected="")
        self.assertNotIn("detected", {m["key"] for m in self.ok("ayse", "GET", f"/api/investigations/{r['id']}/response")["milestones"] if m["at"]})

    def test_alert_without_a_host(self):
        hxstore.insert_alerts(T, [alert(30, agent=None), alert(31, agent=None)])
        self.assertEqual(self.draft((30,))["name"], "RULE A")
        r = self.start((30,), triage=True)
        self.assertIn("no host", r["message"])
        by = {x["alert_id"]: x["cases"] for x in self.rows()}
        self.assertEqual((len(by[30]), by[31]), (1, []))

    def test_add_to_an_open_case(self):
        self.ok("ayse", "PUT", f"{self.i}/response/times/detected", {"at_trt": "2026-12-02T10:00"})
        r = self.ok("mert", "POST", f"{self.i}/alerts", {"tenant_id": T, "ids": [1, 2]})
        self.assertEqual((r["id"], r["added"]), (self.iid, 2))
        self.assertEqual(self.ok("mert", "POST", f"{self.i}/alerts", {"tenant_id": T, "ids": [2, 3]})["added"], 1)
        self.assertEqual(self.groups(self.iid)[0]["n"], 3)
        at = {m["key"]: m["at_trt"] for m in self.ok("ayse", "GET", f"{self.i}/response")["milestones"]}
        self.assertEqual(at["detected"], "2026-12-02 10:00")  # stays
        self.assertEqual(self.draft((4,))["likely"], self.iid)
        hxstore.insert_alerts(T2, [alert(1)])
        self.no(400, "ayse", "POST", f"{self.i}/alerts", {"tenant_id": T2, "ids": [1]})

    def test_remove(self):
        hxstore.insert_alerts(T, [alert(40, title="RULE B")])
        r = self.start((1, 2, 40))
        left = self.ok("ayse", "POST", f"/api/investigations/{r['id']}/alerts/remove", {"tenant_id": T, "alert_id": 1})["groups"]
        self.assertEqual([(g["title"], g["n"]) for g in left], [("RULE B", 1)])
        self.assertEqual(self.status()[1][0], "investigating")
        self.no(404, "ayse", "POST", f"/api/investigations/{r['id']}/alerts/remove", {"tenant_id": T, "alert_id": 1})

    def test_the_case_keeps_what_the_alert_said(self):
        r = self.start((1,))
        with store.db() as c:
            c.execute("DELETE FROM hx_alerts")
        self.assertEqual([(g["title"], g["what"], g["status"]) for g in self.groups(r["id"])], [("RULE A", ["powershell -enc AAAA"], {"no longer in Sungur": 1})])

    def test_on_the_alert_list(self):
        r = self.start((1, 2))
        hxstore.insert_alerts(T, [alert(50, agent="agent2")])
        by = {(x["agent_id"], x["soc_status"]): x["cases"] for x in self.rows()}
        self.assertEqual([(x["number"], x["repeat"]) for x in by["agent1", "investigating"]], [(r["number"], False)])
        self.assertEqual([(x["number"], x["repeat"]) for x in by["agent1", "new"]], [(r["number"], True)])  # 3 to 5 were not picked
        self.assertEqual(by["agent2", "new"], [])
        self.assertEqual([x["repeat"] for x in self.ok("ayse", "GET", f"/api/hx/alerts/{T}/1")["cases"]], [False])
        self.end(r["id"], "handed_over")
        by = {x["soc_status"]: x["cases"] for x in self.rows() if x["agent_id"] == "agent1"}
        self.assertEqual((len(by["investigating"]), by["new"]), (1, []))  # repeats after a closed case are news

    def end(self, iid, outcome, **kw):
        self.ok("ayse", "PATCH", f"/api/investigations/{iid}/record", {"severity": "P4"})
        return self.ok("ayse", "POST", f"/api/investigations/{iid}/close", {"outcome": outcome, "note": "agreed", **kw})


class Package(Base):
    def ask(self, **kw):
        with mock.patch.object(hxclient, "session", lambda t, admin=False: None), mock.patch.object(hxclient, "request_triage", lambda s, a, ts: {"_id": 77, "state": "NEW"}):
            return self.start(triage=True, **kw)

    def arrive(self, n=1):
        def download(s, kind, hx_id, part):
            with zipfile.ZipFile(part, "w") as z:
                z.writestr("metadata.json", json.dumps({"n": n}))
                z.writestr("manifest.json", "{}")
            return part.stat().st_size
        seen = {}

        def add(files, investigation="", title="", **kw):
            seen.update(investigation=investigation, title=title)
            return investigation or "new", [self.case("SRV-1", str(n) * 64, "srv-1", iid=investigation or self.iid)]
        with mock.patch.object(hxclient, "session", lambda t, admin=False: None), mock.patch.object(hxclient, "job_status", lambda s, k, i: {"state": "COMPLETE"}), \
                mock.patch.object(hxclient, "download_job", download), mock.patch.object(store, "add_evidence", add):
            hxsync.sync_jobs()
        return seen

    def test_it_goes_into_the_case(self):
        r = self.ask()
        self.assertIn("was requested", r["message"])
        points = self.ok("ayse", "GET", f"/api/investigations/{r['id']}/closing")["points"]
        self.assertIn("still on its way: SRV-1", " ".join(p["text"] for p in points))
        self.assertEqual(self.arrive()["investigation"], r["id"])
        self.assertNotIn("coming", {p["key"] for p in self.ok("ayse", "GET", f"/api/investigations/{r['id']}/closing")["points"]})

    def test_the_case_is_closed_or_gone_by_then(self):
        for n, end in ((1, lambda i: Opening.end(self, i, "resolved")), (2, lambda i: self.ok("root", "DELETE", f"/api/investigations/{i}"))):
            r = self.ask()
            end(r["id"])
            if n == 1:
                self.assertEqual(self.arrive(n), {})
                j = hxstore.list_jobs(T)[0]
                self.assertIn("not open any more", j["message"])
                self.assertEqual((j["case_id"], j["investigation"], bool(j["local_path"])), (None, None, True))  # by hand it still opens
            else:
                j = hxstore.list_jobs(T)[0]
                self.assertEqual((j["investigation"], j["auto_case"]), (None, 0))  # downloaded, but no new case by itself

    def test_by_hand_when_the_case_is_restricted(self):
        from app import hxstore as hs
        r = self.ask(restricted=True, name="Quiet matter")
        folder = hs.HX_DIR / T
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "x.mans").write_bytes(b"PK")
        with store.db() as c:
            jid = c.execute("SELECT id FROM hx_jobs").fetchone()[0]
            c.execute("UPDATE hx_jobs SET local_path=?, state='COMPLETE'", (str(folder / "x.mans"),))
        said = self.no(400, "mert", "POST", f"/api/hx/jobs/{jid}/case")
        self.assertNotIn("requested for", json.dumps(said, default=str))
        self.assertNotIn(r["id"], json.dumps(said, default=str))

    def test_the_controller_says_no(self):
        def fail(s, a, ts): raise hxclient.HXError(503, "host is offline")
        with mock.patch.object(hxclient, "session", lambda t, admin=False: None), mock.patch.object(hxclient, "request_triage", fail):
            r = self.start(triage=True)
        self.assertIn("host is offline", r["message"])
        self.assertEqual(self.groups(r["id"])[0]["n"], 5)  # the case is there


class ClosingToo(Base):
    end = Opening.end

    def test_the_box(self):
        for outcome, status in (("resolved", "closed: true positive"), ("false_positive", "closed: false positive"), ("handed_over", "investigating"), ("not_confirmed", "investigating")):
            with store.db() as c:
                c.execute("UPDATE hx_alerts SET soc_status='new'")
                c.execute("UPDATE hx_alerts SET soc_status='closed: benign' WHERE alert_id=2")
            r = self.start((1, 2))
            self.assertEqual(self.ok("ayse", "GET", f"/api/investigations/{r['id']}/closing")["alerts"], 1)
            self.end(r["id"], outcome, alerts=True)
            self.assertEqual([self.status()[k][0] for k in (1, 2, 3)], [status, "closed: benign", "new"], outcome)

    def test_unticked(self):
        r = self.start((1,))
        self.end(r["id"], "resolved")
        self.assertEqual(self.status()[1][0], "investigating")

    def test_contained_host_of_an_alert(self):
        r = self.start((1,))
        with store.db() as c:
            c.execute("UPDATE hx_hosts SET containment_state='contained' WHERE agent_id='agent1'")
        points = {p["key"]: p for p in self.ok("ayse", "GET", f"/api/investigations/{r['id']}/closing")["points"]}
        self.assertEqual(points["contained"]["text"], "Still contained on HX: SRV-1")


class InReport(Base):
    """Section 3.2 of the Word report."""
    def setUp(self):
        super().setUp()
        with store.db() as c:
            c.execute("UPDATE hx_hosts SET ip='192.0.2.10' WHERE agent_id='agent1'")

    def add(self, *ids): self.ok("ayse", "POST", f"{self.i}/alerts", {"tenant_id": T, "ids": list(ids)})
    def tick(self, on, aid=1, user="ayse"): return self.ok(user, "POST", f"{self.i}/alerts/report", {"tenant_id": T, "alert_id": aid, "on": on})["groups"]
    def text(self): return tw.words(self.preview())
    def part(self): return next(s for s in self.page()["sections"] if s["key"] == "notifications")

    def test_what_a_box_says(self):
        hxstore.insert_alerts(T, [alert(20, title="RULE B", cmd="whoami\n/all")])
        self.add(1, 2, 3), self.add(20)
        text = self.text()
        text = text[text.index("3.2."):text.index("3.3.")]
        for w in ("Alarm 1: RULE A", "Trellix HX (IOC)", "SRV-1 (192.0.2.10)", "2026-12-01 03:01 (ilk), 2026-12-01 03:03 (son)", ": 3", "LAB\\svc", "powershell -enc AAAA",
                  "Alarm 2: RULE B", ": 2026-12-01 03:20", "whoami /all"):
            self.assertIn(w, text)
        self.assertEqual(text.count("Tekrar"), 1)  # one alert is no repeat

    def test_taken_out_and_put_back(self):
        hxstore.insert_alerts(T, [alert(20, title="RULE B")])
        self.add(1, 2), self.add(20)
        self.assertEqual([g["in_report"] for g in self.groups(self.iid)], [True, True])
        self.assertEqual([g["in_report"] for g in self.tick(False)], [False, True])
        text = self.text()
        self.assertTrue("Alarm 1: RULE B" in text and "RULE A" not in text)
        self.add(3)  # a later repeat follows its group
        self.assertNotIn("RULE A", self.text())
        self.tick(True, aid=2)
        self.assertIn("RULE A", self.text())
        with store.db() as c:
            rows = [json.loads(r[0]) for r in c.execute("SELECT detail FROM audit WHERE action='case.alerts.report' AND investigation=? ORDER BY id", (self.iid,))]
        self.assertEqual([(r["title"], r["in_report"]) for r in rows], [("RULE A", False), ("RULE A", True)])

    def test_alert_without_a_host(self):
        hxstore.insert_alerts(T, [alert(30, agent=None, title="NO HOST"), alert(31, agent=None, title="NO HOST")])
        self.add(30), self.add(31)
        self.tick(False, aid=30)
        self.assertEqual({g["alert_id"]: g["in_report"] for g in self.groups(self.iid)}, {30: False, 31: True})
        self.assertNotIn("Sistem      :", self.text())

    def test_final_version(self):
        self.write_all()
        self.write("notifications", "", base=wr.texts(self.iid)["notifications"]["updated"])
        self.assertEqual(len(self.page()["stop"]), 1)
        self.add(1)
        self.assertEqual((self.page()["stop"], self.part()["draft"], self.part()["logged"]), ([], "", False))
        self.tick(False)
        self.assertEqual(len(self.page()["stop"]), 1)
        self.assertIn("Alarm", self.part()["draft"])

    def test_text_stands_above_and_is_not_said_twice(self):
        self.add(1)
        self.write("notifications", "From the SIEM as well.")
        text = self.text()
        self.assertLess(text.index("From the SIEM"), text.index("Alarm 1: RULE A"))
        self.assertFalse(any("said twice" in k for k in self.page()["know"]))
        self.write("notifications", "```\nRULE A\n```", base=wr.texts(self.iid)["notifications"]["updated"])
        self.assertTrue(any("1 HX alert of the case" in k for k in self.page()["know"]))

    def test_hostile_and_known_addresses(self):
        self.ok("ayse", "POST", f"/api/iocs/{self.iid}", {"iocs": [{"value": "198.51.100.7"}]})
        hxstore.insert_alerts(T, [alert(20, title=tw.EVIL, cmd="curl http://198.51.100.7/a " + "x" * 900)])
        self.add(20)
        text = self.text()
        self.assertIn("{{ customer }} <w:p>", text)
        self.assertIn("hxxp://198[.]51[.]100[.]7/a", text)
        self.assertTrue("x..." in text and "x" * 600 not in text)

    def test_roles_closed_and_other_cases(self):
        self.add(1)
        way = ("POST", f"{self.i}/alerts/report", {"tenant_id": T, "alert_id": 1, "on": False})
        self.no(403, "deniz", *way)
        self.no(404, "ayse", "POST", f"{self.i}/alerts/report", {"tenant_id": T, "alert_id": 2, "on": False})
        other = self.start((1,))["id"]
        self.tick(False)
        self.assertEqual(self.groups(other)[0]["in_report"], True)  # of this case only
        self.shut(note="agreed")
        self.no(409, "ayse", *way)

    def test_upgrade(self):
        self.add(1)
        with store.db() as c:
            c.execute("ALTER TABLE case_alerts DROP COLUMN in_report")
        hxstore.init(), hxstore.init()
        self.assertEqual(self.groups(self.iid)[0]["in_report"], True)


class Access(Base):
    def test_roles_and_closed(self):
        pick = {"tenant_id": T, "ids": [1]}
        self.ok("ayse", "POST", f"{self.i}/alerts", pick)
        ways = (("POST", f"{self.i}/alerts", pick), ("POST", f"{self.i}/alerts/remove", {"tenant_id": T, "alert_id": 1}))
        for w in (*ways, ("POST", "/api/hx/case-draft", pick), ("POST", "/api/hx/case", {**pick, "case": {"name": "x", "customer": "ACME"}})):
            self.no(403, "deniz", *w)
        self.assertEqual(self.groups(self.iid, "deniz")[0]["n"], 1)
        self.shut(note="agreed")
        for w in ways:
            self.no(409, "ayse", *w)

    def test_restricted(self):
        r = self.start(restricted=True, name="Quiet matter")
        for user in ("mert", "root", "deniz"):
            self.no(404, user, "GET", f"/api/investigations/{r['id']}/alerts")
            self.assertEqual([x["cases"] for x in self.rows(user)], [[]])
            self.assertEqual(self.ok(user, "GET", f"/api/hx/alerts/{T}/1")["cases"], [])
        d = self.draft(user="mert")
        self.assertNotIn(r["id"], json.dumps(d))
        self.assertIsNone(d["likely"])
        with store.db() as c:
            c.execute("INSERT INTO hx_jobs(id, tenant_id, agent_id, kind, state, created, investigation) VALUES('j00000000001', ?, 'agent1', 'triage', 'NEW', 1, ?)", (T, r["id"]))
        self.assertNotIn(r["id"], json.dumps(self.ok("mert", "GET", "/api/hx/jobs")))
        log = json.dumps(self.ok("root", "GET", "/api/hx/audit"))
        for word in ("Quiet", r["id"], r["number"], "case.alerts.add", "response.time"):
            self.assertNotIn(word, log)
        self.assertEqual(self.rows("ayse")[0]["cases"][0]["id"], r["id"])

    def test_a_restricted_playbook(self):
        from app import playbooks
        playbooks.save(playbooks.checked({**tcl.BOOK, "restricted": True}), "root")
        r = self.start(playbook="pb-c")
        self.no(404, "mert", "GET", f"/api/investigations/{r['id']}/alerts")

    def test_deleting_the_case(self):
        r = self.start()
        self.ok("root", "DELETE", f"/api/investigations/{r['id']}")
        with store.db() as c:
            self.assertEqual(c.execute("SELECT count(*) FROM case_alerts").fetchone()[0], 0)
        self.assertEqual(self.rows()[0]["cases"], [])
