"""The investigation report: what is in it, what stays out, and hostile text. python -m unittest tests.test_report"""
import json
import re
from html.parser import HTMLParser
from unittest import mock

import duckdb

from .test_conclusions import ROW, Base
from .test_iris import req

from app import conclusions as con, hxstore, main, report, store, ti  # noqa: E402

EVIL = "<script>alert(1)</script>\"'><img src=x onerror=alert(2)>\u202egpj.exe\x00\x1b[2J"


class Tags(HTMLParser):
    def __init__(self, text):
        super().__init__()
        self.tags, self.attrs = set(), set()
        self.feed(text)

    def handle_starttag(self, tag, attrs):
        self.tags.add(tag)
        self.attrs |= {k for k, _ in attrs}


class Report(Base):
    def setUp(self):
        super().setUp()
        report.init()
        with store.db() as c:
            c.execute("DELETE FROM investigation_reports")
        for cid in (self.a, self.b):  # the columns that findings by rule needs
            store.close_case_db(cid)
            db = duckdb.connect(str(store.case_dir(cid) / "case.duckdb"))
            db.execute("DROP TABLE findings")
            db.execute("CREATE TABLE findings(finding_id BIGINT, source VARCHAR, rule_id VARCHAR, rule_title VARCHAR, level VARCHAR, mitre VARCHAR, "
                       "ts TIMESTAMP, summary VARCHAR, node VARCHAR, row_id BIGINT, details VARCHAR, author VARCHAR, rule_group VARCHAR, suppressed BOOLEAN)")
            for i, (title, level, sup) in enumerate([("Seen rule", "high", False), ("Low rule", "low", False), ("Quiet rule", "high", True)]):
                db.execute("INSERT INTO findings VALUES(?, 'hayabusa', 'r', ?, ?, 'T1059', '2026-12-10 10:00', 's', 'n', 0, '', '', '', ?)", (i, title, level, sup))
            db.close()

    def file(self, fmt="html", sections="", who="ayse"):
        r = report.export(self.iid, req(who), format=fmt, sections=sections)
        text = r.body.decode()
        return json.loads(text) if fmt == "json" else text

    def test_content(self):
        q = con.ask(self.iid, con.QuestionReq(text="Did it run?"), req())["id"]
        con.ask(self.iid, con.QuestionReq(text="Did data leave?"), req())
        i = self.make(question=q, type="execution", row=ROW(case=self.a, node="n", row=0))
        self.make(title="It was a test", status="rejected", text="no ticket for it")
        report.save(self.iid, report.Head(title="Report 7", author="Team", summary="Short"), req())
        text = self.file()
        for s in ("Report 7", "Prepared by Team", "Short", "Did it run?", "Did data leave?", "not answered", "Malware ran", "evil.exe -run", "Seen rule",
                  "a" * 64, "PC-1", "SRV-1", "Considered and rejected", "no ticket for it"):
            self.assertIn(s, text)
        d = self.file("json")
        self.assertEqual([(c["id"] == i, c["status"], len(c["rows"])) for c in d["conclusions"]], [(True, "open", 1), (False, "rejected", 0)])
        self.assertEqual([g["title"] for g in d["findings"]["groups"]], ["Seen rule"])  # not low, not suppressed
        self.assertEqual(hxstore.list_audit(action="report.export")["total"], 2)

    def test_marks_and_iocs(self):
        h, clean = "1" * 32, "2" * 32
        main.save_analyst(self.a, {"marks": {f"n:{i}": dict(node="n", row_id=i, label="Commands", level="high", tags=[], note="", ts="2026-12-10 10:00:00", summary=s,
                                                            title=s, verdict=v, hash=f"h{i}", db=main.db_stamp(self.a)) for i, (v, s) in enumerate((("confirmed", "bad row"), ("benign", "fine row")))}, "promoted": []})
        with store.db() as c:
            for v, verdict, kind in ((h, "confirmed", "md5"), (clean, "benign", "md5"), ("evil.example", "suspicious", "domain")):
                c.execute("INSERT OR REPLACE INTO iocs(investigation,key,value,type,verdict,tlp,created_by,created) VALUES(?,?,?,?,?,'amber','ayse',1)", (self.iid, v, v, kind, verdict))
            other = store.new_investigation("Other customer", "x.zip")
            c.execute("INSERT INTO iocs(investigation,key,value,type,verdict,tlp,created_by,created) VALUES(?,?,?,'md5','confirmed','amber','ayse',1)", (other, h, h))
        with mock.patch.object(ti, "new_job", side_effect=AssertionError("no lookups")):
            text, d = self.file(), self.file("json")
        self.assertIn("bad row", text)
        self.assertNotIn("fine row", text)
        self.assertIn("evil[.]example", text)
        self.assertEqual({e["value"] for e in d["iocs"]["iocs"]}, {h, "evil.example"})
        self.assertNotIn("Other customer", text + json.dumps(d))

    def test_hostile_text_stays_text(self):
        self.fill(self.a, [("", "", "", EVIL)])
        i = self.make(title=EVIL.replace("\x00", "")[:200], text=EVIL, row=ROW(case=self.a, node="n", row=0))
        con.change(self.iid, i, con.Req(status="supported"), req())
        store.update_investigation(self.iid, name=EVIL, notes=EVIL)
        report.save(self.iid, report.Head(title=EVIL, author=EVIL, summary=EVIL), req())
        text = self.file(sections=",".join(report.SECTIONS))
        t = Tags(text)
        self.assertEqual(t.tags & {"script", "img", "a", "iframe", "link", "object", "svg", "form"}, set())
        self.assertLessEqual(t.attrs, {"lang", "charset", "name", "content", "http-equiv", "class"})
        self.assertIsNone(re.search("[\x00\x1b\u202e]", text))
        self.assertIn("[U+202E]gpj.exe", text)
        r = report.export(self.iid, req())
        self.assertRegex(r.headers["content-disposition"], r'^attachment; filename="report_[\w.-]+\.html"$')

    def test_sections_and_roles(self):
        store.update_investigation(self.iid, notes="internal phone number")
        self.assertNotIn("internal phone number", self.file())
        self.assertIn("internal phone number", self.file(sections="notes"))
        self.assertEqual(set(self.file("json", "hosts")) & set(report.SECTIONS), {"hosts"})
        self.file(who="viewer")
        self.refused(403, report.save, self.iid, report.Head(), req("viewer"))
        for a in ({"format": "docx"}, {"sections": "x"}):
            with self.assertRaises(report.HTTPException):
                report.export(self.iid, req(), **a)

    def test_deleted_with_the_investigation(self):
        report.save(self.iid, report.Head(title="t"), req())
        main.delete_investigation(self.iid, req("root"))
        with store.db() as c:
            self.assertEqual(c.execute("SELECT count(*) FROM investigation_reports").fetchone()[0], 0)
