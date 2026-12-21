"""The search for IOCs in all tables of all collections. python -m unittest tests.test_iocseen"""
import json
import os
import subprocess
import sys
import time
import unittest
from unittest import mock

import duckdb

from . import test_iris  # first: it sets the data folder that app reads when it is imported
from .test_iris import req

from app import ioc, iocapi, iocseen, iris, main, store


class Base(test_iris.Base):
    def setUp(self):
        super().setUp()
        with store.db() as c:
            c.execute("DELETE FROM ioc_searched")
            c.execute("DELETE FROM ioc_seen")
        iocseen._done.clear(), iocseen._failed.clear(), iocseen._lists.clear()

    def tables(self, cid, **tables):
        """tables: name = [(time, plain text, value stored as JSON text, structure)]"""
        store.close_case_db(cid)
        con = duckdb.connect(str(store.case_dir(cid) / "case.duckdb"))
        con.execute('CREATE OR REPLACE TABLE nodes(id VARCHAR, "table" VARCHAR, label VARCHAR, "group" VARCHAR, hide VARCHAR, status VARCHAR, note VARCHAR, count BIGINT)')
        con.execute("CREATE OR REPLACE TABLE tl(ts TIMESTAMP, descs VARCHAR, node VARCHAR, row_id BIGINT)")
        for name, rows in tables.items():
            con.execute(f"CREATE OR REPLACE TABLE p_{name}(row_id BIGINT, seen_at TIMESTAMP, n BIGINT, cmd VARCHAR, data VARCHAR, info STRUCT(a VARCHAR, b VARCHAR[]))")
            for i, (ts, cmd, data, info) in enumerate(rows):
                con.execute(f"INSERT INTO p_{name} VALUES(?, ?, 1, ?, ?, ?)", [i, ts, cmd, data, info])
                con.execute("INSERT INTO tl VALUES(?, 'Created', ?, ?)", [ts, name, i])
                con.execute("INSERT INTO tl VALUES('1970-01-02', 'Link Time', ?, ?)", [name, i])
            con.execute("INSERT INTO nodes VALUES(?, ?, ?, 'g', '[]', 'ok', '', ?)", [name, f"p_{name}", name.title(), len(rows)])
        con.close()

    def add(self, *values, iid=None, **f):
        iocapi.save(iid or self.iid, iocapi.SaveReq(iocs=[iocapi.Entry(value=v) for v in values], **f), req())

    def run_all(self):
        n = 0
        while iocseen.work_once():
            n += 1
            self.assertLess(n, 20)
        return n

    def seen(self, iid=None):
        return {e["value"]: [(s["host"], s["node"], s["rows"]) for s in e["seen"]] for e in iocapi.listing(iid or self.iid)["iocs"]}


class Search(Base):
    def test_same_rows_as_the_whole_value_rule(self):
        values = ["evil.com", "1.2.3.4", "evil.exe", r"c:\temp\evil.exe", r"HKLM\Software\Run", "http://evil.com/a", "http://evil.com/a.exe",
                  "bad@evil.com", "/tmp/.x/run", "d" * 32, "2001:db8::1", "a+b(1).exe", "ölpreis.exe"]
        texts = ["evil.com", "notevil.com", "www.evil.com", "evil.com.", "evil.com.tr", "evil.com/x", "x=evil.com;y", "-evil.com", "evil.com-a", "evil_com",
                 "1.2.3.4", "11.2.3.4", "1.2.3.40", "1.2.3.4:443", "1.2.3.4.5", "(1.2.3.4)", "EVIL.EXE", "my evil.exe", "nevil.exe", "evil.exe.config",
                 "C:\\Temp\\evil.exe -a", "C:\\Temp\\nevil.exe", "C:\\new\\test\\evil.exe", "line\nevil.exe\tx", "line\r\n1.2.3.4\r\n", '"evil.exe"', "\u00f6evil.com",
                 "HKEY_LOCAL_MACHINE\\Software\\Run\\x", "hklm\\software\\run", "HKLM\\Software\\Running", "GET http://evil.com/a HTTP", "http://evil.com/a.exe",
                 "http://evil.com/ab", "to bad@evil.com now", "xbad@evil.com", "/tmp/.x/run", "/tmp/.x/runner", "MD5=" + "D" * 32, "d" * 33, "[2001:db8::1]:80",
                 "a+b(1).exe", "aab1.exe", "\u00d6lpreis.exe", "", None]
        rows = []
        for t in texts:
            rows += [(None, t, None, None), (None, None, json.dumps({"k": [t, "z"], "m": 1}, ensure_ascii=False), None), (None, None, None, {"a": t, "b": ["q", t]})]
        self.tables(self.a, t=rows)
        got = {k: (n, first) for k, _, _, n, first, _, _ in iocseen.search(self.a, {v: v for v in values})}
        cur = store.case_db(self.a)
        for v in values:
            want = [i for i, (_, cmd, data, info) in enumerate(rows) if ioc.mentions(v, ioc.row_text({"cmd": cmd, "data": data, "info": info}))]
            self.assertTrue(want, v)
            self.assertEqual(got.get(v), (len(want), want[0]), v)
            cond, p = iocseen.where(cur, "p_t", v)  # what the page shows when it is opened from the list
            self.assertEqual([r for (r,) in cur.execute(f"SELECT row_id FROM p_t WHERE {cond} ORDER BY 1", p).fetchall()], want, v)
            self.assertEqual(main.rows(self.a, "t", ioc=v)["total"], len(want), v)

    def test_many_values(self):
        self.tables(self.a, t=[("2026-01-01", f"ping h{i}.evil.com", None, None) for i in range(700)])
        got = iocseen.search(self.a, {f"h{i}.evil.com": f"h{i}.evil.com" for i in range(300, 1200)})
        self.assertEqual({h[0]: h[4] for h in got}, {f"h{i}.evil.com": i for i in range(300, 700)})

    def test_views_are_not_counted_twice(self):
        self.tables(self.a, t=[("2026-01-01", "evil.exe", None, None)])
        con = duckdb.connect(str(store.case_dir(self.a) / "case.duckdb"))
        con.execute("CREATE VIEW v_t AS SELECT * FROM p_t")
        con.execute("INSERT INTO nodes VALUES('v', 'v_t', 'View', 'g', '[]', 'ok', '', 1)")
        con.close()
        self.assertEqual([h[1] for h in iocseen.search(self.a, {"evil.exe": "evil.exe"})], ["t"])
        store.close_case_db(self.a)
        self.assertEqual(main.rows(self.a, "v", ioc="evil.exe")["total"], 1)

    def test_times_come_from_the_timeline(self):
        self.tables(self.a, t=[("2026-01-02 10:00:00", "evil.exe", None, None), ("2026-01-01 09:00:00", "evil.exe", None, None), (None, "evil.exe", None, None)],
                    u=[(None, "evil.exe", None, None)])
        got = {h[1]: h[3:] for h in iocseen.search(self.a, {"evil.exe": "evil.exe"})}
        self.assertEqual(got, {"t": (3, 0, "2026-01-01 09:00:00", "2026-01-02 10:00:00"), "u": (1, 0, None, None)})


class Work(Base):
    def setUp(self):
        super().setUp()
        self.b = self.case("PC-2", "b" * 64, "pc-2")
        self.tables(self.a, t=[(None, "run evil.exe", None, None), (None, "evil.exe to 9.9.9.9", None, None)])
        self.tables(self.b, u=[(None, "ping 9.9.9.9", None, None)])

    def test_hosts_of_each_ioc(self):
        self.add("evil.exe", "9.9.9.9", "nothing.example")
        self.assertEqual((iocapi.listing(self.iid)["searching"], self.preview()["searching"]), (2, 2))
        self.assertEqual(self.run_all(), 2)
        self.assertEqual(iocapi.listing(self.iid)["searching"], 0)
        self.assertEqual(self.seen(), {"evil.exe": [("PC-1", "t", 2)], "9.9.9.9": [("PC-1", "t", 1), ("PC-2", "u", 1)], "nothing.example": []})
        e = {e["value"]: e["hosts"] for e in iocapi.everywhere()["iocs"]}
        self.assertEqual(e, {"evil.exe": ["PC-1"], "9.9.9.9": ["PC-1", "PC-2"], "nothing.example": []})
        note = next(i for i in iris.build(self.iid)[1] if i["title"] == "Summary: Case one")["body"]["content"]
        self.assertIn("- `9.9.9.9`: ip, suspicious, on `PC-1`, `PC-2`", note)

    def test_only_what_is_missing_is_searched(self):
        calls, real = [], iocseen.search
        with mock.patch.object(iocseen, "search", side_effect=lambda cid, v: calls.append((cid, sorted(v))) or real(cid, v)):
            self.add("evil.exe")
            self.run_all()
            self.add("evil.exe", note="changed")  # a note needs no search
            self.assertEqual(self.run_all(), 0)
            calls.clear()
            self.add("9.9.9.9")
            self.add("harmless.exe", verdict="benign")
            self.run_all()
            self.assertEqual(sorted(calls), sorted([(self.a, ["9.9.9.9"]), (self.b, ["9.9.9.9"])]))
            calls.clear()  # a new collection is searched for all of them
            c = self.case("PC-3", "c" * 64, "pc-3")
            self.tables(c, t=[(None, "EVIL.exe", None, None)])
            store.update_case(c, status="running")
            self.assertEqual(self.run_all(), 0)
            store.update_case(c, status="done")
            self.run_all()
            self.assertEqual(calls, [(c, ["9.9.9.9", "evil.exe"])])
            calls.clear()  # and so is one that was parsed again
            self.tables(self.b, u=[(None, "evil.exe", None, None)])
            self.assertNotIn(("PC-2", "u", 1), self.seen()["9.9.9.9"])
            self.run_all()
            self.assertEqual(calls, [(self.b, ["9.9.9.9", "evil.exe"])])
        self.assertEqual(self.seen()["evil.exe"], [("PC-1", "t", 2), ("PC-2", "u", 1), ("PC-3", "t", 1)])

    def test_a_failed_collection_waits_and_the_others_go_on(self):
        self.add("evil.exe")
        real = iocseen.search
        with mock.patch.object(iocseen, "search", side_effect=lambda cid, v: 1 / 0 if cid == self.a else real(cid, v)) as s, self.assertLogs(iocseen.log, "WARNING"):
            self.run_all()
            self.run_all()
            self.assertEqual(s.call_count, 2)
        self.assertEqual(iocapi.listing(self.iid)["searching"], 1)  # the page says that it is not complete
        iocseen._failed.clear()
        self.run_all()
        self.assertEqual((iocapi.listing(self.iid)["searching"], self.seen()["evil.exe"]), (0, [("PC-1", "t", 2)]))

    def test_nothing_stays_of_a_deleted_case(self):
        self.add("evil.exe")
        self.run_all()
        store.delete_case(self.a)
        ioc.save_seen(self.a, 1.0, ["evil.exe"], [("evil.exe", "t", "T", 1, 0, None, None)])  # a search that ends after the deletion
        with store.db() as c:
            self.assertEqual([c.execute(f"SELECT count(*) FROM {t} WHERE case_id=?", (self.a,)).fetchone()[0] for t in ("ioc_seen", "ioc_searched")], [0, 0])

    def test_it_runs_as_its_own_process(self):
        """Started the way worker.py does it: without the settings of the web server."""
        self.add("evil.exe")
        env = {k: v for k, v in os.environ.items() if k not in ("SUNGUR_ADMIN_PASSWORD", "SUNGUR_ALLOW_DEFAULT_PASSWORD", "SUNGUR_SECRET")}
        env["SUNGUR_DATA"] = str(store.DATA)  # other test modules change the variable
        store.close_case_db(self.a), store.close_case_db(self.b)
        p = subprocess.Popen([sys.executable, "-m", "app.iocseen"], env=env, stderr=subprocess.PIPE, text=True)
        try:
            end = time.time() + 40
            while iocapi.listing(self.iid)["searching"] and p.poll() is None and time.time() < end:
                time.sleep(.3)
        finally:
            p.kill()
            log = p.communicate()[1]
        self.assertEqual(iocapi.listing(self.iid)["searching"], 0, log)
        self.assertEqual(self.seen()["evil.exe"], [("PC-1", "t", 2)])

    def test_the_search_never_writes_the_marks(self):
        self.mark(self.b, ("suspicious", "x", "", "ping 8.8.4.4"))
        a = main.analyst(self.b)
        a["marks"]["n:0"]["db"] = 1  # from before a new parse: the pages write this file again, the search must not
        main.save_analyst(self.b, a)
        before = (store.case_dir(self.b) / "analyst.json").read_bytes()
        self.run_all()
        self.assertEqual((store.case_dir(self.b) / "analyst.json").read_bytes(), before)


if __name__ == "__main__":
    unittest.main()
