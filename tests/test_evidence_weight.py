"""Evidence strength of a conclusion, and what a collection can answer. python -m unittest tests.test_evidence_weight"""
import unittest

import duckdb

from .test_conclusions import ROW, Base
from .test_iris import req

from app import conclusions as con, evidence as ev, main, store  # noqa: E402

PF, UA, SHIM = "windows_prefetch_execution", "windows_registry_userassist", "windows_registry_appcompatcache"


class Strength(unittest.TestCase):
    def level(self, kind, *rows):
        s = ev.strength(kind, [r if isinstance(r, tuple) else ("A", r) for r in rows])
        return s and s["level"]

    def test_levels(self):
        self.assertEqual(self.level("execution", SHIM), "weak")
        self.assertEqual(self.level("execution", SHIM, "windows_registry_amcache"), "weak")  # neither proves a run
        self.assertEqual(self.level("execution", PF, PF), "single")
        self.assertEqual(self.level("execution", PF, UA), "strong")
        self.assertIsNone(self.level("other", PF))
        self.assertIsNone(self.level("execution"))

    def test_same_source_counts_once(self):
        self.assertEqual(self.level("persistence", "tasks_xml", "task_scheduler_task_cache_entry"), "single")
        self.assertEqual(self.level("logon", "systemd_journal", "syslog_ssh_login"), "single")
        self.assertEqual(self.level("lateral-movement", "conn_events", "evtx_security"), "single")  # made from that log
        self.assertEqual(self.level("lateral-movement", "conn_events"), "single")

    def test_hosts(self):
        s = ev.strength("execution", [("A", PF), ("A", UA), ("B", PF)])
        self.assertEqual((s["level"], s["by_host"]), ("single", {"A": "strong", "B": "single"}))
        self.assertEqual(self.level("execution", ("A", PF), ("B", UA)), "single")
        self.assertEqual(self.level("lateral-movement", ("A", "evtx_security"), ("B", "evtx_security")), "strong")  # both ends

    def test_what_would_help(self):
        s = ev.strength("execution", [("A", PF), ("A", SHIM)])
        self.assertEqual((s["sources"], s["supports"]), (["Prefetch"], ["Shimcache"]))
        self.assertIn("UserAssist", s["raise"])
        self.assertNotIn("Prefetch", s["raise"])
        self.assertNotIn("Linux audit log", s["raise"])
        self.assertEqual(ev.strength("logon", [("L", "systemd_journal")])["raise"], ["Logon records (wtmp, btmp, lastlog)", "Linux audit log"])


class Rules(unittest.TestCase):
    def test_names(self):
        used = {k for ks in ev.CONF["strength"].values() for k in ks}
        used |= {k for q in ev.CONF["coverage"].values() for need in q.values() for x in need for k in x.split("|")}
        self.assertEqual(used - set(ev.CLASSES), set())
        self.assertEqual(set(con.TYPES) - set(ev.CONF["strength"]), {"other"})


class Linked(Base):
    def test_channel_and_override(self):
        db = duckdb.connect(str(store.case_dir(self.a) / "case.duckdb"))
        db.execute("INSERT INTO nodes(id, \"table\", label) VALUES('windows_evtx_record', 'ev', 'All event records'), ('tasks_xml', 'rows', 'Tasks')")
        db.execute("CREATE TABLE ev AS SELECT 1 AS row_id, 'Security' AS channel UNION ALL SELECT 2, 'Security' UNION ALL SELECT 3, 'Application'")
        db.close()
        i = self.make(type="persistence", row=ROW(case=self.a, node="windows_evtx_record", row=1))
        for n in (2, 3):
            con.link(self.iid, i, ROW(case=self.a, node="windows_evtx_record", row=n), req())
        self.assertEqual((self.one()["strength"]["level"], self.one()["strength"]["supports"]), ("single", ["Other event logs"]))
        con.link(self.iid, i, ROW(case=self.a, node="tasks_xml", row=0), req())
        self.assertEqual(self.one()["strength"]["level"], "strong")
        self.refused(400, con.change, self.iid, i, con.Req(strength_set="weak"), req())
        con.change(self.iid, i, con.Req(strength_set="weak", strength_reason="the log was edited"), req())
        c = self.one()
        self.assertEqual((c["strength_set"], c["strength_reason"], c["strength"]["level"]), ("weak", "the log was edited", "strong"))
        con.change(self.iid, i, con.Req(strength_set=""), req())
        self.assertEqual(self.one()["strength_reason"], "")


class Coverage(Base):
    def collection(self, cid, info=(), nodes=(), files=(), times=(), events=()):
        store.close_case_db(cid)
        db = duckdb.connect(str(store.case_dir(cid) / "case.duckdb"))
        for k, v in info:
            db.execute("INSERT INTO case_info VALUES(?, ?)", (k, v))
        db.execute("CREATE TABLE health_files(path VARCHAR, state VARCHAR)")
        db.execute("CREATE TABLE timeline(ts TIMESTAMP, node VARCHAR)")
        db.execute('CREATE TABLE p_windows_evtx_record("Creation Time" TIMESTAMP, channel VARCHAR)')
        for sql, rows in (("INSERT INTO nodes(id, count) VALUES(?, ?)", nodes), ("INSERT INTO health_files VALUES(?, ?)", files),
                          ("INSERT INTO timeline VALUES(?, ?)", times), ("INSERT INTO p_windows_evtx_record VALUES(?, ?)", events)):
            for r in rows:
                db.execute(sql, r)
        db.close()

    def host(self, i=0):
        d = ev.coverage(self.iid)["hosts"][i]["coverage"]
        return {s["name"]: s for s in d["sources"]}, {a["question"]: a for a in d["answers"]}

    def test_windows(self):
        self.collection(self.a, info=[("os", '"windows"')],
                        nodes=[("evtx_security", 3), (PF, 0), (UA, 5), ("mft", 9), ("usn", 4)],
                        files=[("C:\\Windows\\System32\\winevt\\Logs\\System.evtx", "not_uploaded"),
                               ("C:\\Windows\\System32\\wbem\\Repository\\OBJECTS.DATA", "complete")],
                        times=[("2026-12-01 10:00", "usn"), ("1601-01-01", "usn"), ("2026-12-02 10:00", "usn")],
                        events=[("2026-12-02 08:00", "Security"), ("2026-12-02 09:00", "Security")])
        src, ans = self.host()
        self.assertEqual((src["Security event log"]["first"], src["Security event log"]["last"]), ("2026-12-02 08:00:00", "2026-12-02 09:00:00"))
        self.assertEqual(src["USN journal"]["first"], "2026-12-01 10:00:00")  # not 1601
        self.assertEqual([src[n]["state"] for n in ("System event log", "WMI subscriptions", "Services", "Prefetch")], ["failed", "empty", "none", "empty"])
        self.assertEqual((ans["Logons"]["state"], ans["Logons"]["missing"], ans["Logons"]["since"]), ("partly", ["Remote desktop logs"], "2026-12-02 08:00:00"))
        self.assertEqual((ans["Program starts"]["state"], ans["Program starts"]["missing"]), ("partly", ["Prefetch or Sysmon"]))
        self.assertEqual(ans["Files created or deleted"]["state"], "checked")
        self.assertNotIn("WMI subscriptions", ans["Persistence"]["missing"])  # collected and empty is an answer
        self.assertEqual(ans["Data leaving the computer"]["state"], "no")

    def test_empty_log_is_no_answer(self):
        self.collection(self.a, info=[("os", '"linux"')], nodes=[("systemd_journal", 0), ("linux_utmp_event", 0)])
        self.assertEqual(self.host()[1]["Logons"]["state"], "no")

    def test_two_collections_of_a_host(self):
        c = self.case("PC-1", "d" * 64, "pc-1")
        self.fill(c, [])
        self.collection(self.a, nodes=[("evtx_security", 1)], events=[("2026-12-01 08:00", "Security")])
        self.collection(c, nodes=[("evtx_security", 1), ("usn", 1)], events=[("2026-12-05 08:00", "Security")])
        s = self.host()[0]["Security event log"]
        self.assertEqual((s["first"], s["last"]), ("2026-12-01 08:00:00", "2026-12-05 08:00:00"))

    def test_hx_package_is_not_judged(self):
        self.collection(self.a, info=[("source", '{"format": "mans"}')])
        self.assertIsNone(ev.coverage(self.iid)["hosts"][0]["coverage"])
        self.assertIsNone(ev.of_case(self.a)["coverage"])
        self.assertTrue(main.info(store.case_db(self.a)))
