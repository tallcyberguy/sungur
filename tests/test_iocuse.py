"""Using the IOC list: threat intel for the whole list, the same IOC in other investigations, HX sweeps.
python -m unittest tests.test_iocuse"""
import json
import os
import sqlite3
from unittest import mock

from fastapi import HTTPException

from . import test_iocseen  # first: it sets the data folder that app reads when it is imported
from .test_iris import req

from app import hxapi, hxclient, hxstore, hxsync, iocapi, main, store, ti

SHA = "ab" * 32


class Base(test_iocseen.Base):
    def setUp(self):
        super().setUp()
        with store.db() as c:
            for t in ("ti_jobs", "ti_queue", "ti_calls", "ti_settings", "hx_tenants", "hx_sweeps", "hx_sweep_runs"):
                c.execute(f"DELETE FROM {t}")
        keys = mock.patch.dict(os.environ, {"SUNGUR_VT_KEY": "", "SUNGUR_ABUSEIPDB_KEY": ""})  # other test modules set them
        keys.start()
        self.addCleanup(keys.stop)


class Lookup(Base):
    def queue(self):
        with store.db() as c:
            return sorted((r["value"], r["kind"]) for r in c.execute("SELECT * FROM ti_queue WHERE state='pending'"))

    def test_only_public_addresses_and_hashes_are_queued(self):
        ti.set_key("virustotal", "k" * 32)
        r = iocapi.lookup(iocapi.LookupReq(investigation=self.iid, values=[
            "1.1.1.1", " 1.1.1.1", SHA.upper(), "10.0.0.5", "100.64.0.1", "evil.com", "https://evil.com/a?t=secret", "a.exe", "bad@evil.com"]), req())
        self.assertEqual((r["queued"], r["over_cap"], r["recent"]), (2, 0, 0))
        self.assertEqual(self.queue(), [("1.1.1.1", "ip"), (SHA, "hash")])
        self.assertEqual(iocapi.listing(self.iid)["job"]["id"], r["job"])
        self.assertIsNone(iocapi.everywhere()["job"])
        self.assertTrue(iocapi.lookup(iocapi.LookupReq(investigation=self.iid, values=["8.8.8.8"]), req())["existing"])
        self.assertEqual(len(self.queue()), 2)

    def test_answers_reach_the_list_and_are_not_asked_again(self):
        ti.set_key("virustotal", "k" * 32)
        self.add("1.1.1.1", SHA)
        iocapi.lookup(iocapi.LookupReq(investigation=self.iid, values=["1.1.1.1", SHA]), req())
        asked = []

        def fetch(source, kind, value, detail=False):
            asked.append((source, kind, value))
            return {"source": source, "found": True, "detections": {"malicious": 9}, "detection_rate": "9/70"}
        with mock.patch.object(ti, "_fetch", fetch):
            for _ in range(4):
                ti.work_once()
        self.assertEqual(sorted(asked), [("virustotal", "hash", SHA), ("virustotal", "ip", "1.1.1.1")])
        d = iocapi.listing(self.iid)
        self.assertIsNone(d["job"])
        self.assertEqual([e["ti"]["vt"] for e in d["iocs"]], ["9/70", "9/70"])
        r = iocapi.lookup(iocapi.LookupReq(investigation=self.iid, values=["1.1.1.1", SHA]), req())
        self.assertEqual((r["job"], r["queued"], r["recent"]), (None, 0, 2))

    def test_limits_and_roles(self):
        ask = iocapi.LookupReq(investigation=self.iid, values=["1.1.1.1", "8.8.8.8", "9.9.9.9"])
        for who, change, code in (("ayse", {}, 409), ("viewer", {}, 403), ("ayse", {"investigation": "nope"}, 404), ("ayse", {"values": []}, 400)):
            with self.assertRaises(HTTPException) as e:
                iocapi.lookup(ask.model_copy(update=change), req(who))
            self.assertEqual(e.exception.status_code, code)
        ti.set_key("abuseipdb", "k" * 80)
        ti._set("bulk_cap", 2)
        r = iocapi.lookup(ask, req())
        self.assertEqual((r["queued"], r["over_cap"]), (2, 1))
        main.delete_investigation(self.iid, req("root"))  # what is still queued is not sent
        self.assertEqual((ti.get_job(r["job"])["state"], self.queue()), ("cancelled", []))


class Also(Base):
    def test_other_investigations_with_the_same_ioc(self):
        two, three = store.new_investigation("Case two", "b.zip"), store.new_investigation("Case three", "c.zip")
        self.add("Evil.com", "only-here.com")
        self.add("hxxp://evil[.]com/a", "evil[.]com", iid=two, verdict="benign")
        self.add("evil.com.tr", iid=three)
        got = {e["value"]: [(x["id"], x["name"], x["verdict"]) for x in e["also"]] for e in iocapi.listing(self.iid)["iocs"]}
        self.assertEqual(got, {"evil.com": [(two, "Case two", "benign")], "only-here.com": []})
        everywhere = {(e["case"], e["value"]): [x["name"] for x in e["also"]] for e in iocapi.everywhere()["iocs"]}
        self.assertEqual(everywhere[("Case two", "evil.com")], ["Case one"])
        self.assertEqual(everywhere[("Case three", "evil.com.tr")], [])


class Sweep(Base):
    def setUp(self):
        super().setUp()
        with store.db() as c:
            c.executemany("INSERT INTO hx_tenants(id,name,controller,sweep_host_set,enabled) VALUES(?,?,?,?,1)",
                          [("t1", "One", "hx1.example", "7"), ("t2", "Two", "hx2.example", None)])
        self.sent, self.refuse = [], ""
        for p in (mock.patch.object(hxclient, "session", lambda t: t["id"]), mock.patch.object(hxclient, "start_search", self.start)):
            p.start()
            self.addCleanup(p.stop)

    def start(self, s, host_set, query, exhaustive=True):
        if query[0]["field"] == self.refuse:
            raise hxclient.HXError(422, "unknown field")
        self.sent.append((s, host_set, query))
        return {"_id": 100 + len(self.sent), "state": "RUNNING"}

    def sweep(self, *terms, tenants=("t1",)):
        return hxapi.sweep_start(hxapi.SweepReq(name="s", tenants=list(tenants), terms=[hxapi.Term(field=f, value=v) for f, v in terms]), req())

    def test_one_search_per_field(self):
        """HX wants all fields of a search on the same host (AND): together, two unrelated IOCs would find nothing."""
        terms = [("File MD5 Hash", "a" * 32), ("DNS Hostname", "evil.com"), ("File MD5 Hash", "b" * 32), ("URL", "http://evil.com/a")]
        r = self.sweep(*terms)
        self.assertEqual([[(t["field"], t["value"]) for t in q] for _, _, q in self.sent],
                         [[terms[0], terms[2]], [terms[1]], [terms[3]]])
        runs = hxstore.get_sweep(r["id"])["runs"]
        self.assertEqual([(x["part"], x["field"], x["search_id"], x["state"]) for x in runs],
                         [(0, "File MD5 Hash", 101, "RUNNING"), (1, "DNS Hostname", 102, "RUNNING"), (2, "URL", 103, "RUNNING")])
        self.assertEqual(set(hxstore.sweep_search_ids()), {("t1", 101), ("t1", 102), ("t1", 103)})

    def test_at_most_25_terms_per_search(self):
        self.sweep(*[("DNS Hostname", f"e{i}.com") for i in range(30)])
        self.assertEqual([len(q) for _, _, q in self.sent], [25, 5])
        self.assertEqual([t["value"] for _, _, q in self.sent for t in q], [f"e{i}.com" for i in range(30)])

    def test_a_refused_field_does_not_stop_the_others(self):
        self.refuse = "URL"
        r = self.sweep(("URL", "http://evil.com/a"), ("DNS Hostname", "evil.com"), tenants=("t1", "t2"))
        self.assertEqual([(x["tenant_id"], x["field"], x["state"], x["message"][:13]) for x in hxstore.get_sweep(r["id"])["runs"] if x["tenant_id"] == "t1"],
                         [("t1", "URL", "FAILED", "unknown field"), ("t1", "DNS Hostname", "RUNNING", "")])
        self.assertEqual({x["state"] for x in hxstore.get_sweep(r["id"])["runs"] if x["tenant_id"] == "t2"}, {"FAILED"})  # no host set

    def test_every_search_is_followed_and_stopped(self):
        r = self.sweep(("URL", "http://evil.com/a"), ("DNS Hostname", "evil.com"))
        info = {101: {"state": "RUNNING", "stats": {"hosts": 4, "search_state": {"NOT_MATCHED": 1, "PENDING": 3}}},
                102: {"state": "STOPPED", "stats": {"hosts": 4, "search_state": {"MATCHED": 1, "NOT_MATCHED": 3}}}}
        with mock.patch.object(hxclient, "search_info", lambda s, sid: info[sid]), \
             mock.patch.object(hxclient, "search_results", lambda s, sid: [{"host": {"hostname": "PC"}, "results": []}]):
            hxsync.sync_sweeps()
        s = hxstore.get_sweep(r["id"])
        self.assertEqual([(x["state"], x["matched"], x["hosts_done"], len(x["results"])) for x in s["runs"]], [("RUNNING", 0, 1, 0), ("STOPPED", 1, 4, 1)])
        self.assertEqual(s["status"], "running")
        stopped = []
        with mock.patch.object(hxclient, "stop_search", lambda s, sid: stopped.append(sid)):
            hxapi.sweep_stop(r["id"], req())
        self.assertEqual((stopped, hxstore.get_sweep(r["id"])["status"]), ([101, 102], "done"))

    def test_sweeps_of_older_versions_are_kept(self):
        with store.db() as c:
            c.execute("DROP TABLE hx_sweep_runs")
            c.execute("CREATE TABLE hx_sweep_runs(sweep_id TEXT, tenant_id TEXT, host_set TEXT, search_id INTEGER, state TEXT, matched INTEGER DEFAULT 0,"
                      " hosts_done INTEGER DEFAULT 0, hosts_total INTEGER DEFAULT 0, results TEXT, message TEXT, updated REAL, PRIMARY KEY(sweep_id, tenant_id))")
            c.execute("INSERT INTO hx_sweeps(id,name,terms,status) VALUES('old','Old','[]','done')")
            c.execute("INSERT INTO hx_sweep_runs(sweep_id,tenant_id,search_id,state,matched,results) VALUES('old','t1',5,'COMPLETE',1,?)", (json.dumps([{"host": {}}]),))
        hxstore.init()
        hxstore.init()
        run = hxstore.get_sweep("old")["runs"][0]
        self.assertEqual((run["search_id"], run["state"], run["matched"], run["part"], run["field"], len(run["results"])), (5, "COMPLETE", 1, 0, "", 1))
        with store.db() as c:
            self.assertEqual([r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE name LIKE 'hx_sweep_runs%'")], ["hx_sweep_runs"])
            with self.assertRaises(sqlite3.IntegrityError):
                c.execute("INSERT INTO hx_sweep_runs(sweep_id,tenant_id) VALUES('old','t1')")
