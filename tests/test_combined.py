"""All hosts of an investigation together: the timeline with repeated rows once, and jumps between computers.
python -m unittest tests.test_combined"""
import json
import os
import random
import time
import unittest
from collections import Counter
from unittest import mock

import duckdb

from . import test_iris  # first: it sets the data folder that app reads when it is imported

from fastapi import HTTPException

from app import combined, jumps, main, store, twins

T = "2026-12-10 10:%02d:%02d"


def at(minute, second=0): return T % (minute, second)


class Base(test_iris.Base):
    def setUp(self):
        super().setUp()
        twins._failed.clear()

    def facts(self, cid, collected=None, kind=None, names=()):
        f = {"facts": json.dumps({"collected": collected, "names": list(names)})}
        store.update_case(cid, **f, **({"source_format": kind} if kind else {}))

    def con(self, cid):
        store.close_case_db(cid)
        return duckdb.connect(str(store.case_dir(cid) / "case.duckdb"))

    def timeline(self, cid, rows):
        """rows: [(time, summary)] or [(time, summary, level)]"""
        con = self.con(cid)
        con.execute('CREATE OR REPLACE TABLE nodes(id VARCHAR, "table" VARCHAR, label VARCHAR)')
        con.execute("INSERT INTO nodes VALUES('n', 'p_n', 'Things')")
        con.execute("CREATE OR REPLACE TABLE p_n(row_id BIGINT, what VARCHAR)")
        con.execute("CREATE OR REPLACE TABLE tl(ts TIMESTAMP, descs VARCHAR, node VARCHAR, row_id BIGINT, grp VARCHAR, sub VARCHAR, "
                    "summary VARCHAR, fcount BIGINT, flevel VARCHAR)")
        for i, (ts, text, *lv) in enumerate(rows):
            con.execute("INSERT INTO p_n VALUES(?, ?)", [i, text])
            con.execute("INSERT INTO tl VALUES(?, 'Created', 'n', ?, 'g', NULL, ?, ?, ?)", [ts, i, text, len(lv), lv[0] if lv else None])
        con.execute("CREATE OR REPLACE TABLE tl AS SELECT * FROM tl ORDER BY ts, node, row_id")
        con.close()
        os.utime(store.case_dir(cid) / "case.duckdb", ns=(time.time_ns(), time.time_ns()))

    def verdict(self, cid, **rows):
        main.save_analyst(cid, {"marks": {f"n:{r[1:]}": {"node": "n", "row_id": int(r[1:]), "verdict": v, "tags": [], "note": "",
                                                         "db": main.db_stamp(cid)} for r, v in rows.items()}, "promoted": []})

    def compare_all(self):
        n = 0
        while twins.work_once():
            n += 1
            self.assertLess(n, 50)
        return n

    def ask(self, **kw): return combined.timeline(self.iid, **kw)

    def shown(self, **kw): return [(r["host"], r["summary"], r["case"]) for r in self.ask(**kw)["rows"]]


class Together(Base):
    def setUp(self):
        super().setUp()
        self.b = self.case("PC-1", "b" * 64, "pc-1")     # the same host, collected again
        self.c = self.case("SRV-2", "c" * 64, "srv-2")
        self.facts(self.a, "2026-12-10T08:00:00Z"), self.facts(self.b, "2026-12-10 12:00:00 UTC"), self.facts(self.c, "2026-12-10 12:00:00 UTC")

    def small(self):
        self.timeline(self.a, [(at(1), "one"), (at(2), "two"), (at(3), "gone later")])
        self.timeline(self.b, [(at(1), "one"), (at(2), "two"), (at(9), "fresh")])
        self.timeline(self.c, [(at(2), "two"), (at(5), "other host")])

    def test_rows_of_two_collections_are_shown_once(self):
        self.small()
        self.assertEqual(self.ask()["total"], 8)  # not compared yet: nothing is left out
        self.assertEqual(combined.overview(self.iid)["comparing"], 1)
        self.assertEqual(self.compare_all(), 1)
        d = self.ask()
        self.assertEqual((d["total"], [(r["summary"], r["case"], r["also"]) for r in d["rows"]]), (6, [
            ("one", self.b, [self.a]), ("two", self.b, [self.a]), ("two", self.c, []), ("gone later", self.a, []),
            ("other host", self.c, []), ("fresh", self.b, [])]))
        o = combined.overview(self.iid)
        self.assertEqual(o["comparing"], 0)
        self.assertEqual({c["id"]: (c["timeline"]["rows"], c["timeline"]["repeated"], c["timeline"]["new"]) for x in o["hosts"] for c in x["cases"]},
                         {self.a: (3, 2, None), self.b: (3, 0, 1), self.c: (2, 0, None)})

    def test_a_hidden_collection_brings_back_the_rows_of_the_other(self):
        self.small(), self.compare_all()
        self.assertEqual([x[2] for x in self.shown(off=self.b)], [self.a, self.a, self.c, self.a, self.c])
        self.assertEqual({x[2] for x in self.shown(off=self.a)}, {self.b, self.c})
        self.assertEqual(self.ask(off=f"{self.a},{self.b},{self.c}")["total"], 0)

    def test_new_since_the_last_collection(self):
        self.small(), self.compare_all()
        self.assertEqual(self.shown(new=1), [("PC-1", "fresh", self.b)])
        self.assertEqual(self.shown(new=1, off=self.a), [("PC-1", "fresh", self.b)])
        self.facts(self.b, "2026-12-10 12:00:00 UTC", kind="mans")  # another tool describes everything differently
        self.assertEqual(self.shown(new=1), [])

    def test_a_marked_row_is_never_the_one_left_out(self):
        self.small(), self.compare_all()
        self.verdict(self.a, r0="confirmed")
        rows = {r["case"]: r["verdict"] for r in self.ask()["rows"] if r["summary"] == "one"}
        self.assertEqual((rows, self.ask()["total"]), ({self.a: "confirmed"}, 6))
        self.verdict(self.b, r0="benign")  # both copies have a verdict: both are shown
        rows = {r["case"]: r["verdict"] for r in self.ask()["rows"] if r["summary"] == "one"}
        self.assertEqual((rows, self.ask()["total"]), ({self.a: "confirmed", self.b: "benign"}, 7))
        self.assertEqual(self.shown(filters='[{"f": "verdict", "v": "confirmed"}]'), [("PC-1", "one", self.a)])

    def test_findings_and_marked_rows(self):
        self.timeline(self.a, [(at(1), "bad", "high"), (at(2), "detected by a later version"), (at(3), "marked"), (at(4), "plain")])
        self.timeline(self.b, [(at(1), "bad", "high"), (at(2), "detected by a later version", "medium"), (at(4), "low", "low")])
        self.timeline(self.c, [(at(2), "nothing")])
        self.compare_all()
        self.verdict(self.a, r2="suspicious")
        self.assertEqual([x[1:] for x in self.shown(only_findings=1, min_level="medium")],
                         [("bad", self.b), ("detected by a later version", self.b), ("marked", self.a)])
        self.assertEqual(self.ask()["total"], 7)  # one copy has a finding, the other not: both stay

    def test_random_collections_against_plain_counting(self):
        rnd = random.Random(4)
        d = self.case("PC-1", "d" * 64, "pc-1")
        self.facts(d, None)  # no time: counts as the oldest
        host = [d, self.a, self.b]
        data = {c: [(at(rnd.randrange(6)), rnd.choice("abcdef")) for _ in range(60)] for c in [*host, self.c]}
        for c, rows in data.items():
            self.timeline(c, rows)
        self.assertEqual(self.compare_all(), 3)

        def expected(ticked):
            want = Counter()
            for c in host:
                if c in ticked:
                    want |= Counter(data[c])  # the most copies any one collection has
            return want + (Counter(data[self.c]) if self.c in ticked else Counter())
        for off in ([], [d], [self.a], [self.b], [d, self.b], [self.c], [self.a, self.c]):
            want = expected([c for c in data if c not in off])
            for order in ("asc", "desc"):
                rows, n = [], 0
                while page := self.ask(off=",".join(off), offset=n, limit=17, order=order)["rows"]:
                    rows += page
                    n += 17
                self.assertEqual(Counter((r["ts"], r["summary"]) for r in rows), want)
                self.assertEqual([r["ts"] for r in rows], sorted((r["ts"] for r in rows), reverse=order == "desc"))
                self.assertEqual(len({(r["case"], r["row_id"]) for r in rows}), len(rows))
                for r in rows:
                    self.assertEqual(data[r["case"]][r["row_id"]], (r["ts"], r["summary"]))
            total = sum(want.values())
            self.assertEqual(self.ask(off=",".join(off))["total"], total)
            self.assertEqual(sum(b[0] for b in combined.hist(self.iid, off=",".join(off), start=at(0), end=at(59))["bins"]), total)
            self.assertEqual(sum(g["count"] for g in combined.facets(self.iid, off=",".join(off))["groups"]), total)

    def test_a_new_parse_is_compared_again(self):
        self.small(), self.compare_all()
        self.timeline(self.a, [(at(1), "one")])
        self.assertEqual((combined.facets(self.iid)["comparing"], self.ask()["total"]), (1, 6))
        store.update_case(self.a, status="running")
        self.assertFalse(twins.work_once())
        store.update_case(self.a, status="done")
        self.assertEqual((self.compare_all(), self.ask()["total"]), (1, 5))
        self.assertEqual(len(list(store.case_dir(self.b).glob("twins-*"))), 1)

    def test_a_failed_comparison_waits_and_leaves_nothing_behind(self):
        self.small()
        with mock.patch.object(twins, "compare", side_effect=RuntimeError("disk full")), self.assertLogs(twins.log):
            self.assertFalse(twins.work_once())
        self.assertFalse(twins.work_once())
        twins._failed.clear()
        self.assertEqual(self.compare_all(), 1)
        self.assertEqual([p.suffix for p in store.case_dir(self.b).glob("twins-*")], [".parquet"])

    def test_an_unreadable_collection_does_not_hide_the_others(self):
        self.small()
        con = self.con(self.c)
        con.execute("ALTER TABLE tl RENAME ts TO other")
        con.close()
        with self.assertLogs(combined.log):
            d = self.ask()
        self.assertEqual((d["total"], len(d["failed"])), (6, 1))

    def test_unknown_investigation_and_far_offset(self):
        for f, code in ((lambda: combined.timeline("nope"), 404), (lambda: combined.overview("nope"), 404), (lambda: combined.connections("nope"), 404),
                        (lambda: self.ask(offset=combined.MAX_OFFSET + 1), 400), (lambda: self.ask(start="yesterday"), 400),
                        (lambda: combined.connections(self.iid, end="10 Dec"), 400)):
            with self.assertRaises(HTTPException) as e:
                f()
            self.assertEqual(e.exception.status_code, code)


class Jumps(Base):
    ADDR = {"PC-1": "10.0.0.1", "SRV-2": "10.0.0.2", "SRV-3": "10.0.0.3", "DC-4": "10.0.0.4"}

    def setUp(self):
        super().setUp()
        self.ids = {"PC-1": self.a}
        for n, name in enumerate(("SRV-2", "SRV-3", "DC-4")):
            self.ids[name] = self.case(name, str(n) * 64, name.lower())
        for name, cid in self.ids.items():
            self.events_of(cid, self.ADDR[name], [])

    def events_of(self, cid, ip, rows):
        """rows: (time, direction, service, result, remote address, remote name, account)"""
        self.timeline(cid, [])
        con = self.con(cid)
        con.execute("UPDATE case_info SET value = ? WHERE key = 'host'", [json.dumps({"ip_address": f"{ip}:49698"})])
        con.execute('CREATE OR REPLACE TABLE conn_events(row_id BIGINT, "Event Time" TIMESTAMP, direction VARCHAR, service VARCHAR, result VARCHAR, '
                    "remote_ip VARCHAR, remote_host VARCHAR, local_ip VARCHAR, account VARCHAR, scope VARCHAR, noise BOOLEAN, source VARCHAR, "
                    "evidence_node VARCHAR, evidence_row BIGINT)")
        for i, (ts, d, svc, res, rip, name, account) in enumerate(rows):
            con.execute("INSERT INTO conn_events VALUES(?, ?, ?, ?, ?, ?, ?, NULL, ?, 'private', FALSE, 'masstin:4624', 'n', ?)", [i, ts, d, svc, res, rip, name, account, i])
        con.close()

    def go(self, **kw):
        d = combined.connections(self.iid, **kw)
        return d, [(j["n"], d["places"][j["from"]]["label"], d["places"][j["to"]]["label"], j["user"], j["via"], j["count"]) for j in d["jumps"]]

    def test_the_way_of_one_user_over_several_computers(self):
        self.events_of(self.ids["PC-1"], "10.0.0.1", [
            (at(0, 58), "out", "RDP", "connect", None, "SRV-2.corp.example", "PC-1\\John.Doe")])
        self.events_of(self.ids["SRV-2"], "10.0.0.2", [
            (at(1, 0), "in", "Network logon", "success", "10.0.0.1", "PC-1", "CORP\\john.doe"),
            (at(1, 2), "in", "RDP", "success", "::ffff:10.0.0.1", None, "john.doe@corp.example"),
            (at(1, 3), "in", "RDP", "connect", "10.0.0.1", None, None),
            (at(30), "in", "RDP", "logoff", "10.0.0.1", None, "CORP\\john.doe"),
            (at(20), "in", "RDP", "success", "10.0.0.1", None, "CORP\\ayse"),
            (at(5), "out", "RDP", "connect", "10.0.0.3", None, "CORP\\john.doe")])
        self.events_of(self.ids["SRV-3"], "10.0.0.3", [
            (at(5, 1), "in", "RDP", "success", "10.0.0.2", "SRV-2", "CORP\\john.doe"),
            (at(9), "out", "SSH", "connect", "203.0.113.9", None, "CORP\\john.doe")])
        self.events_of(self.ids["DC-4"], "10.0.0.4", [
            (at(1), "in", "Network logon", "success", "10.0.0.1", None, "CORP\\john.doe"),
            (at(2), "in", "WinRM", "connect", "10.0.0.2", None, "CORP\\SRV-2$"),
            (at(40), "in", "RDP", "failed", "10.0.0.3", None, "CORP\\john.doe")])
        d, jumps_ = self.go(user="john.doe")
        self.assertEqual(jumps_, [(1, "PC-1", "SRV-2", "john.doe", None, 4), (2, "SRV-2", "SRV-3", "john.doe", 1, 2),
                                  (3, "SRV-3", "203.0.113.9", "john.doe", 2, 1)])
        first = d["jumps"][0]
        self.assertEqual((first["services"], first["result"], first["accounts"]), (["RDP"], "success", ["CORP\\john.doe", "PC-1\\John.Doe", "john.doe@corp.example"]))
        self.assertEqual({(s["host"], s["node"]) for s in first["seen"]}, {("PC-1", "n"), ("SRV-2", "n")})
        self.assertEqual(d["hidden"], {"network": 1, "machines": 1})
        self.assertEqual([(u["user"], u["jumps"], u["hosts"]) for u in d["users"]], [("john.doe", 3, 3), ("ayse", 1, 1)])
        self.assertEqual([p["label"] for p in d["places"].values() if not p["inside"]], ["203.0.113.9"])
        self.assertEqual(len(self.go(user="john.doe", inside=1)[1]), 2)
        self.assertEqual(len(self.go(user="john.doe", network=1)[1]), 4)
        self.assertEqual([j["result"] for j in self.go(user="john.doe", failed=1)[0]["jumps"]], ["success", "success", "connection", "failed"])
        self.assertEqual([x[3] for x in self.go(machines=1)[1]], ["john.doe", "srv-2$", "john.doe", "john.doe", "ayse"])
        self.assertEqual([x[2] for x in self.go(q="srv-3")[1]], ["SRV-3", "203.0.113.9"])
        self.assertEqual([x[2] for x in self.go(service="SSH")[1]], ["203.0.113.9"])
        self.assertEqual([x[2] for x in self.go(start=at(4), end=at(8))[1]], ["SRV-3"])

    def test_sessions_with_a_pause_are_separate_jumps(self):
        rdp = lambda *t: (at(*t), "in", "RDP", "success", "10.0.0.1", None, "x")  # noqa: E731
        self.events_of(self.ids["SRV-2"], "10.0.0.2", [rdp(1), rdp(5), rdp(9), rdp(14, 1), rdp(30)])
        self.assertEqual([x[5] for x in self.go()[1]], [3, 1, 1])

    def test_a_host_collected_twice_is_one_host(self):
        rows = [(at(1), "in", "RDP", "success", "10.0.0.1", None, "x"), (at(2), "in", "RDP", "success", "10.0.0.1", None, "x")]
        again = self.case("SRV-2", "e" * 64, "srv-2")
        self.events_of(self.ids["SRV-2"], "10.0.0.2", rows), self.events_of(again, "10.0.0.2", rows + [(at(3), *rows[0][1:])])
        self.assertEqual(self.go()[1], [(1, "PC-1", "SRV-2", "x", None, 3)])

    def test_an_address_of_two_hosts_decides_nothing(self):
        self.events_of(self.ids["SRV-3"], "10.0.0.1", [])
        self.events_of(self.ids["SRV-2"], "10.0.0.2", [(at(1), "in", "RDP", "success", "10.0.0.1", None, "x"), (at(20), "in", "RDP", "success", "10.0.0.1", "PC-1", "x")])
        self.assertEqual([x[1] for x in self.go()[1]], ["10.0.0.1", "PC-1"])

    def test_old_names_and_names_seen_with_an_address(self):
        self.facts(self.ids["SRV-3"], names=["old-name", "srv-3"])
        self.events_of(self.ids["PC-1"], "10.0.0.1", [(at(1), "out", "RDP", "connect", None, "OLD-NAME", "x"), (at(10), "out", "RDP", "connect", None, "laptop", "x"),
                                                     (at(20), "in", "RDP", "success", "10.9.9.9", "LAPTOP", "x"), (at(30), "out", "RDP", "connect", None, "pc-1", "x")])
        self.assertEqual([x[1:3] for x in self.go()[1]], [("PC-1", "SRV-3"), ("PC-1", "10.9.9.9"), ("10.9.9.9", "PC-1")])

    def test_an_event_without_a_user_stays_alone_when_two_users_fit(self):
        row = lambda u: (at(1), "in", "RDP", "success", "10.0.0.1", None, u)  # noqa: E731
        self.events_of(self.ids["SRV-2"], "10.0.0.2", [row("x"), row("y"), row(None)])
        self.assertEqual([x[3] for x in self.go()[1]], ["", "x", "y"])

    def test_addresses(self):
        self.assertEqual([jumps.address(x) for x in ("::ffff:10.1.1.1", "10.1.1.1:445", "fe80::1%12", "127.0.0.1", "::", "srv", None)],
                         ["10.1.1.1", "10.1.1.1", "fe80::1", "", "", "", ""])


if __name__ == "__main__":
    unittest.main()
