"""Conclusions of an investigation: evidence rows of several hosts, rows after a new parse, questions, roles; artifact notes.
python -m unittest tests.test_conclusions"""
import unittest

import duckdb
import yaml
from fastapi import HTTPException

from . import test_iris
from .test_iris import req

from app import conclusions as con, hxstore, main, store  # noqa: E402

ROW = con.RowReq


class Base(test_iris.Base):
    def setUp(self):
        super().setUp()
        con.init()
        with store.db() as c:
            for t in ("conclusions", "conclusion_rows", "case_questions"):
                c.execute(f"DELETE FROM {t}")
        self.fill(self.a, [("", "", "", "evil.exe -run"), ("", "", "", "whoami")])
        self.b = self.case("SRV-1", "b" * 64, "srv-1")
        self.fill(self.b, [("", "", "", "evil.exe on the server")])

    def make(self, title="Malware ran", **kw):
        return con.create(self.iid, con.Req(title=title, **kw), req())["id"]

    def one(self, i=0): return con.listing(self.iid)["conclusions"][i]

    def refused(self, code, fn, *a):
        with self.assertRaises(HTTPException) as e:
            fn(*a)
        self.assertEqual(e.exception.status_code, code)

    def renumber(self, cid, rows):
        """The case is parsed again: same table, other row numbers."""
        import os
        store.close_case_db(cid)
        p = store.case_dir(cid) / "case.duckdb"
        db = duckdb.connect(str(p))
        db.execute("DELETE FROM rows")
        for i, cmd in rows:
            db.execute("INSERT INTO rows VALUES(?, ?, NULL)", (i, cmd))
        db.close()
        os.utime(p, (p.stat().st_atime, p.stat().st_mtime + 5))


class Rows(Base):
    def test_rows_of_two_hosts(self):
        i = self.make(type="execution", technique="t1204.002", row=ROW(case=self.a, node="n", row=0))
        con.link(self.iid, i, ROW(case=self.b, node="n", row=0), req())
        con.link(self.iid, i, ROW(case=self.b, node="n", row=0), req())  # twice: still one row
        c = self.one()
        self.assertEqual((c["type"], c["technique"], c["status"], c["created_by"]), ("execution", "T1204.002", "open", "ayse"))
        self.assertEqual([(r["host"], r["state"]) for r in c["rows"]], [("PC-1", "ok"), ("SRV-1", "ok")])
        self.assertIn("evil.exe -run", c["rows"][0]["summary"])
        self.assertEqual([x["linked"] for x in con.for_row(self.a, "n", 0)["conclusions"]], [True])
        self.assertEqual([x["linked"] for x in con.for_row(self.a, "n", 1)["conclusions"]], [False])
        con.unlink(self.iid, i, c["rows"][0]["id"], req())
        self.assertEqual([r["host"] for r in self.one()["rows"]], ["SRV-1"])

    def test_new_parse(self):
        self.make(row=ROW(case=self.a, node="n", row=0))
        self.renumber(self.a, [(0, "new first row"), (7, "evil.exe -run")])
        self.assertEqual([(r["row_id"], r["state"]) for r in self.one()["rows"]], [(7, "ok")])
        self.renumber(self.a, [(0, "new first row")])
        r = self.one()["rows"][0]
        self.assertEqual(r["state"], "lost")
        self.assertIn("evil.exe -run", r["summary"])  # what it was based on stays readable
        self.renumber(self.a, [(3, "evil.exe -run")])
        self.assertEqual([(r["row_id"], r["state"]) for r in self.one()["rows"]], [(3, "ok")])

    def test_collection_leaves(self):
        i = self.make(row=ROW(case=self.a, node="n", row=0))
        con.link(self.iid, i, ROW(case=self.b, node="n", row=0), req())
        other = store.new_investigation("Case two", "x.zip")
        store.update_case(self.b, investigation=other)
        store.delete_case(self.a)
        self.assertEqual([r["state"] for r in self.one()["rows"]], ["gone", "gone"])

    def test_refused(self):
        other = store.new_investigation("Case two", "x.zip")
        x = self.case("PC-9", "c" * 64, "pc-9", iid=other)
        self.fill(x, [("", "", "", "foreign")])
        self.refused(400, con.create, self.iid, con.Req(title="t", row=ROW(case=x, node="n", row=0)), req())
        self.refused(404, con.create, self.iid, con.Req(title="t", row=ROW(case=self.a, node="n", row=99)), req())
        self.assertEqual(con.listing(self.iid)["conclusions"], [])  # nothing half saved
        i = self.make()
        self.refused(404, con.change, other, i, con.Req(title="t"), req())
        self.refused(404, con.link, other, i, ROW(case=x, node="n", row=0), req())
        for bad in ({"title": " "}, {"type": "x"}, {"status": "x"}, {"technique": "TA0001"}, {"text": "x" * 10_001}):
            self.refused(400, con.change, self.iid, i, con.Req(**bad), req())


class Pages(Base):
    def test_questions(self):
        q = con.ask(self.iid, con.QuestionReq(text="How did they get in?"), req())["id"]
        i = self.make(question=q)
        self.assertEqual(self.one()["question"], q)
        self.refused(404, con.change, self.iid, i, con.Req(question="nope"), req())
        con.drop_question(self.iid, q, req())
        self.assertEqual((con.listing(self.iid)["questions"], self.one()["question"]), ([], ""))

    def test_only_sent_fields_change(self):
        i = self.make(text="first")
        con.change(self.iid, i, con.Req(status="supported"), req("root"))
        c = self.one()
        self.assertEqual((c["text"], c["status"], c["updated_by"], c["created_by"]), ("first", "supported", "root", "ayse"))
        change = hxstore.list_audit(action="conclusion.change")["rows"][0]
        self.assertIn("supported", str(change["detail"]))

    def test_viewer_only_reads(self):
        i = self.make()
        self.assertEqual(len(con.listing(self.iid)["conclusions"]), 1)
        for fn, a in ((con.create, (con.Req(title="t"),)), (con.change, (i, con.Req(title="t"))), (con.remove, (i,)),
                      (con.link, (i, ROW(case=self.a, node="n", row=0))), (con.unlink, (i, 1)),
                      (con.ask, (con.QuestionReq(text="q"),)), (con.drop_question, ("q",))):
            self.refused(403, fn, self.iid, *a, req("viewer"))

    def test_deleted_with_the_investigation(self):
        self.make(row=ROW(case=self.a, node="n", row=0))
        con.ask(self.iid, con.QuestionReq(text="q"), req())
        main.delete_investigation(self.iid, req("root"))
        with store.db() as c:
            for t in ("conclusions", "conclusion_rows", "case_questions"):
                self.assertEqual(c.execute(f"SELECT count(*) FROM {t}").fetchone()[0], 0, t)


class Notes(unittest.TestCase):
    def test_shape(self):
        for n in main._artifact_notes():
            self.assertLessEqual(set(n), {"nodes", "title", "proves", "not", "time", "note"}, n["title"])
            self.assertTrue(n["proves"] and n["not"], n["title"])
            for text in [*n["proves"], *n["not"], n.get("time", ""), n.get("note", "")]:
                self.assertIsInstance(text, str, n["title"])

    def test_every_id_exists(self):
        """A renamed artifact must not lose its note unnoticed."""
        from app.pipeline import slug
        code = "".join(p.read_text() for p in (main.STATIC.parent / "pipeline").glob("*.py"))
        plaso = {slug(k) for k in yaml.safe_load((main.STATIC.parent / "nodes.yaml").read_text())["plaso"]}
        for n in main._artifact_notes():
            for node in n["nodes"]:
                base = node.rstrip("*").rstrip("_")
                self.assertTrue(any(p.startswith(base) for p in plaso) or f'"{base}"' in code or f'"{base}_' in code or f'f"{base}_' in code
                                or base.startswith("evtx"), node)

    def test_match(self):
        self.assertEqual(main.about("windows_prefetch_execution")["title"], "Prefetch")
        self.assertEqual(main.about("evtx_security")["title"], "Security event log")
        self.assertEqual(main.about("evtx_application")["title"], "Event logs")
        self.assertEqual(main.about("usn_d")["title"], "USN journal")
        self.assertIsNone(main.about("docker_container_log_entry"))
