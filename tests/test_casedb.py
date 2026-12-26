"""Case databases are let go when nobody uses them, and never during a request. python -m unittest tests.test_casedb"""
import hashlib
import os
import threading
import time
from unittest import mock

import duckdb

from . import test_combined  # first: it sets the data folder that app reads when it is imported

from app import main, store


class CaseDb(test_combined.Base):
    def setUp(self):
        super().setUp()
        self.ids = [self.a, self.case("PC-2", "b" * 64, "pc-2"), self.case("PC-3", "c" * 64, "pc-3")]
        for i, cid in enumerate(self.ids):
            self.build(cid, i)
        for cid in list(store._open):
            store.close_case_db(cid)

    def build(self, cid, value):
        """A finished parse: a new file that replaces the old one, as the worker does it."""
        p = store.case_dir(cid) / "case.duckdb"
        new = p.with_name("case.duckdb.building")
        new.unlink(missing_ok=True)
        con = duckdb.connect(str(new))
        con.execute(f"CREATE TABLE v AS SELECT {value} AS v")
        con.close()
        new.replace(p)
        os.utime(p, ns=(time.time_ns(), time.time_ns()))

    def read(self, cur): return cur.execute("SELECT v FROM v").fetchone()[0]

    def age(self, cid, seconds): store._open[cid].used -= seconds

    def close_unused(self):
        with store._lock:
            store._close_unused()

    def test_an_idle_case_is_let_go_and_opens_again(self):
        p = store.case_dir(self.a) / "case.duckdb"
        before = hashlib.sha256(p.read_bytes()).hexdigest()
        self.assertEqual(self.read(store.case_db(self.a)), 0)
        self.age(self.a, store.CASE_IDLE - 30)
        self.close_unused()
        self.assertIn(self.a, store._open)       # not yet
        self.age(self.a, 60)
        self.close_unused()
        self.assertNotIn(self.a, store._open)
        self.assertEqual(hashlib.sha256(p.read_bytes()).hexdigest(), before)
        self.assertEqual(self.read(store.case_db(self.a)), 0)

    def test_the_limit_lets_go_of_the_longest_unused(self):
        with mock.patch.object(store, "CASES_OPEN", 2):
            for i, cid in enumerate(self.ids[:2]):
                store.case_db(cid)
                self.age(cid, 20 - i)
            store.case_db(self.ids[0])            # used again: now the second one is the oldest
            store.case_db(self.ids[2])
            self.assertEqual(set(store._open), {self.ids[0], self.ids[2]})

    def test_a_case_in_use_stays(self):
        with mock.patch.object(store, "CASES_OPEN", 1):
            curs = [store.case_db(cid) for cid in self.ids]
            for cid in self.ids:
                self.age(cid, 10 * store.CASE_IDLE)
            self.close_unused()
            self.assertEqual(set(store._open), set(self.ids))      # over the limit rather than breaking a request
            self.assertEqual([self.read(c) for c in curs], [0, 1, 2])
            del curs
            self.close_unused()
            self.assertEqual(len(store._open), 1)

    def test_the_sweeper_closes_without_a_request(self):
        with mock.patch.object(store, "CASE_IDLE", 0.05), mock.patch.object(store, "_sweeper", None):
            store.case_db(self.a)
            end = time.time() + 5
            while self.a in store._open and time.time() < end:
                time.sleep(0.02)
            self.assertNotIn(self.a, store._open)

    def test_a_rebuilt_case_waits_for_the_request_that_reads_it(self):
        cur, old = store.case_db(self.a), main.db_stamp(self.a)
        self.build(self.a, 7)
        # the reading request keeps its version, also when it asks again, and marks it saves carry that version
        self.assertEqual((self.read(store.case_db(self.a)), main.db_stamp(self.a)), (0, old))
        got = []
        t = threading.Thread(target=lambda: got.append(self.read(store.case_db(self.a))))
        t.start()
        time.sleep(0.3)
        self.assertEqual((got, self.read(cur)), ([], 0))
        del cur
        t.join(4)
        self.assertEqual(got, [7])
        self.assertGreater(main.db_stamp(self.a), old)

    def test_a_reader_that_never_ends_does_not_block_a_rebuilt_case(self):
        cur = store.case_db(self.a)
        self.build(self.a, 7)
        got = []
        with mock.patch.object(store, "REBUILD_WAIT", 0.2):
            t = threading.Thread(target=lambda: got.append(self.read(store.case_db(self.a))))
            t.start()
            t.join(4)
        self.assertEqual(got, [7])
        with self.assertRaises(duckdb.Error):
            self.read(cur)

    def test_many_users_while_cases_close_all_the_time(self):
        errors = []

        def user(n):
            try:
                for i in range(40):
                    k = (n + i) % 3
                    if self.read(store.case_db(self.ids[k])) != k:
                        errors.append("wrong case")
            except Exception as e:  # noqa: BLE001
                errors.append(repr(e))
        with mock.patch.object(store, "CASES_OPEN", 1):
            ts = [threading.Thread(target=user, args=(n,)) for n in range(5)]
            [t.start() for t in ts], [t.join(30) for t in ts]
        self.assertEqual(errors, [])

    def test_settings(self):
        for text, want in (("", 5), ("20", 20), ("0", 1), ("x", 5)):
            with mock.patch.dict(os.environ, {"SUNGUR_T": text}):
                self.assertEqual(store._env_number("SUNGUR_T", 5), want)
