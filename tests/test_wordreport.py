"""The Word report: what gets in, hostile text, templates that must not be taken, versions, roles, restricted and closed cases.
python -m unittest tests.test_wordreport"""
import io
import json
import re
import struct
import zipfile
import zlib
from unittest import mock

from docx import Document

from . import test_casefile as tc
from .test_conclusions import ROW
from .test_iris import req

from app import casetasks, conclusions as con, ioc, playbooks, report, store, wordfile, wordreport as wr  # noqa: E402

EVIL = "cmd {{ 7*7 }} {{ customer }} <w:p>&amp;</w:p> \x00\x1b[2J\u202egpj.exe {% for x in y %}"


def png(w=40, h=20):
    def part(kind, data): return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))
    return b"\x89PNG\r\n\x1a\n" + part(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)) + part(b"IDAT", zlib.compress((b"\0" + b"\x40\x80\xc0" * w) * h)) + part(b"IEND", b"")


def words(data):
    """All text of the file, one line per paragraph."""
    doc = Document(io.BytesIO(data))
    return "\n".join("".join(t.text or "" for t in p.iter(wordfile.qn("w:t"))) for p in doc.element.body.iter(wordfile.qn("w:p")))


def changed(data, edit):
    """The .docx with edit(name, bytes) applied to each part; None drops it. Extra parts: edit(None, None) gives {name: bytes}."""
    out = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(data)) as z, zipfile.ZipFile(out, "w") as new:
        for n in z.namelist():
            new.writestr(n, edit(n, z.read(n)))
        for n, raw in (edit(None, None) or {}).items():
            new.writestr(n, raw)
    return out.getvalue()


class Base(tc.Base):
    def setUp(self):
        super().setUp()
        playbooks.init(), casetasks.init(), report.init(), wr.init()
        with store.db() as c:
            for t in ("report_texts", "report_pictures", "report_versions", "report_template", "case_playbooks", "case_tasks", "playbooks", "playbook_versions"):
                c.execute(f"DELETE FROM {t}")
        self.ok("ayse", "PATCH", f"/api/investigations/{self.iid}/record", {"customer": "ACME", "reviewer": "mert", "severity": "P1"})
        self.fill(self.a, [("", "", "", "evil.exe -run"), ("", "", "", "whoami")])
        self.url = f"/api/investigations/{self.iid}/word"

    def raw(self, user, method, url, body=b""): return tc.call(user, method, url, body)

    def page(self, user="ayse"): return self.ok(user, "GET", self.url)
    def write(self, key, text, base=None, user="ayse"): return self.ok(user, "PUT", f"{self.url}/texts/{key}", {"text": text, "base": base})
    def preview(self): return wr.preview(self.iid, req("ayse")).body

    def conclude(self, title="Malware ran", status="supported", type="execution", **kw):
        return con.create(self.iid, con.Req(title=title, status=status, type=type, row=ROW(case=self.a, node="n", row=0), **kw), req())["id"]

    def write_all(self):
        for k in wr.WRITTEN:
            self.write(k, f"Text of {k}")


class File(Base):
    def test_sections_and_turkish_time(self):
        self.conclude(technique="T1059", text="Because of the row")
        self.assertIn("zaman bilgisi yok | PC-1", words(self.preview()))
        with store.db() as c:
            c.execute("UPDATE conclusion_rows SET ts='2026-12-10 22:30:05'")
        self.conclude("Not sure yet", "open")
        self.conclude("Was a backup", "rejected")
        self.write("summary", "First line\nsame paragraph\n\n- one\n- two\n\n| A | B |\n|---|---|\n| 1 | 2 |\n\n```\nraw | text\n```")
        text = words(self.preview())
        for s in ("Example Ltd", "Yürütme (Execution)    T1059", "Malware ran", "Because of the row", "First line", "one", "raw | text", "0.1 (taslak)", "Bu bölüm henüz yazılmadı"):
            self.assertIn(s, text)
        for s in ("Not sure yet", "Was a backup", "{{", "|---|"):
            self.assertNotIn(s, text)
        self.assertIn("2026-12-11 01:30:05 TRT | PC-1", text)
        self.assertEqual(wr.local("2026-12-10 22:30:05.123"), "2026-12-11 01:30:05")
        self.assertEqual((wr.local("2026-12-10T22:30:05Z"), wr.local("9999-12-31 23:59:59"), wr.local("bad"), wr.local(None)), ("2026-12-11 01:30:05", "", "", ""))
        self.assertIn("1 open conclusion is not in the kill chain: only supported ones are", self.page()["know"])

    def test_every_conclusion_type_has_a_place(self):
        self.assertEqual(set(wr.TACTICS), set(con.TYPES))
        self.assertEqual((set(wr.IOC_TYPES), set(wr.VERDICTS) | {"benign"}), (set(ioc.TYPES), {*ioc.VERDICTS, ""}))
        self.assertLessEqual(set(wr.NARROW), set(ioc.TLPS))
        self.assertEqual(set(con.TYPES) - {"other"}, set(con.evidence.CONF["strength"]))

    def test_hostile_text(self):
        self.conclude(EVIL, text=EVIL)
        self.write("summary", EVIL + "\n| " + EVIL + " | x |\n- " + EVIL)
        self.ok("ayse", "PATCH", f"/api/investigations/{self.iid}/record", {"name": EVIL.replace("\x00", "")})
        data = self.preview()
        text = words(data)
        self.assertGreaterEqual(text.count("{{ 7*7 }} {{ customer }} <w:p>&amp;</w:p>"), 5)
        self.assertIn("[U+202E]gpj.exe", text)
        self.assertFalse(re.search("[\x00\x1b\u202e]", text))
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            self.assertIsNone(z.testzip())

    def test_addresses_are_defanged(self):
        self.ok("ayse", "POST", f"/api/iocs/{self.iid}", {"iocs": [{"value": "192.0.2.77"}, {"value": "bad.example.net"}], "verdict": "confirmed", "tlp": "red"})
        text = words(self.preview())
        self.assertIn("doğrulandı\nTLP:RED", text.replace("doğrulandıTLP", "doğrulandı\nTLP"))
        self.assertIn("TLP:RED", " ".join(self.page()["know"]))
        self.assertIn("192[.]0[.]2[.]77", text)
        self.assertIn("bad[.]example[.]net", text)
        self.assertNotIn("192.0.2.77", text)
        d = {s["key"]: s["draft"] for s in self.page()["sections"]}
        self.assertIn("192[.]0[.]2[.]77", d["diamond"])

    def test_addresses_inside_text(self):
        f = wr._harmless([{"value": "1.2.3.4", "type": "ip"}, {"value": "bad.example.net", "type": "domain"}, {"value": "http://x.example/a", "type": "url"}, {"value": "evil.exe", "type": "filename"}])
        for a, b in (("curl http://BAD.example.net/x to 1.2.3.4:80", "curl hxxp://BAD[.]example[.]net/x to 1[.]2[.]3[.]4:80"), ("11.2.3.45 1.2.3.45", "11.2.3.45 1.2.3.45"),
                     ("evil.exe", "evil.exe"), ("https://good.example", "hxxps://good.example"), ("HTTP://X.example/a", "hxxp://X[.]example/a"), ("", ""), (None, None)):
            self.assertEqual(f(a), b)

    def test_drafts_come_from_the_case(self):
        self.conclude("Mail opened", type="initial-access", technique="T1566.001")
        t = self.ok("ayse", "POST", f"/api/investigations/{self.iid}/tasks", {"title": "Host | isolated", "phase": "containment", "status": "done", "note": "with HX"})["tasks"][0]
        d = {s["key"]: s["draft"] for s in self.page()["sections"]}
        self.assertIn("| İlk erişim | Mail opened |", d["classification"])
        self.assertIn("T1566.001", d["classification"])
        self.assertIn(f"| {t['finished_trt']} | Host / isolated: with HX | ayse |", d["containment"])
        self.assertIn("«Saatler", d["containment"])  # the time of the tick is not the time of the action: has to be checked
        self.assertIsNone(d["kill_chain"])

    def test_pictures(self):
        def add(data, section="kill_chain", user="ayse"): return self.raw(user, "POST", f"{self.url}/pictures?section={section}&caption=Shot", data)
        self.assertEqual(add(png())[0], 200)
        self.assertEqual(add(png(4000, 9000), "summary")[0], 200)
        for bad in (b"<svg/>", b"\x89PNG\r\n\x1a\nxx", b"", b"GIF89a"):
            self.assertEqual(add(bad)[0], 400, bad)
        self.assertEqual((add(png(), "nope")[0], add(png(), user="deniz")[0]), (404, 403))
        with mock.patch.object(wr, "MAX_PICTURE", 50):
            self.assertEqual(add(png())[0], 413)
        data = self.preview()
        text = words(data)
        self.assertLess(text.index("Şekil 1. Shot"), text.index("Şekil 2. Shot"))
        for w, h in [(int(x.get("cx")), int(x.get("cy"))) for x in Document(io.BytesIO(data)).element.body.iter(wordfile.qn("wp:extent"))]:
            self.assertTrue(w <= wordfile.PICTURE_WIDTH and h <= wordfile.PICTURE_HEIGHT)
        p = self.page()["pictures"]
        self.assertEqual([x["section"] for x in p], ["kill_chain", "summary"])
        self.ok("ayse", "DELETE", f"{self.url}/pictures/{p[0]['id']}")
        self.no(404, "ayse", "GET", f"{self.url}/pictures/{p[0]['id']}")

    def test_navigator_layer(self):
        self.conclude(technique="T1059.001"), self.conclude("Again", technique="T1059.001"), self.conclude("Open", "open", technique="T1003")
        layer = self.ok("deniz", "GET", f"{self.url}/navigator")
        self.assertEqual([(t["techniqueID"], t["score"], t["comment"]) for t in layer["techniques"]], [("T1059.001", 2, "Malware ran\nAgain")])


class Versions(Base):
    def test_versions(self):
        make = lambda **kw: self.ok("ayse", "POST", f"{self.url}/versions", kw)  # noqa: E731
        make(note="first"), make(author="Team")
        self.assertIn("not written yet", self.no(400, "ayse", "POST", f"{self.url}/versions", {"final": True}))
        self.write_all()
        self.write("scope", "Hosts: «which»", self.page_text("scope")["updated"])
        self.assertIn("1 «gap» to fill in", self.no(400, "ayse", "POST", f"{self.url}/versions", {"final": True}))
        self.write("scope", "Hosts: all", self.page_text("scope")["updated"])
        make(final=True, note="sent"), make(), make()
        v = make(final=True)
        self.assertEqual([(x["label"], x["final"]) for x in v], [("0.1", False), ("0.2", False), ("1.0", True), ("1.1", False), ("1.2", False), ("2.0", True)])
        r = wr.version(self.iid, 3, req("deniz"))
        self.assertEqual(wr.hashlib.sha256(r.body).hexdigest(), v[2]["sha256"])
        text = words(r.body)
        self.assertIn("0.2 (taslak)", text)
        self.assertIn("sent", text)
        self.assertNotIn("1.0 (taslak)", text)
        self.write("summary", "Something else", self.page_text("summary")["updated"])  # a version stays as it was
        self.assertEqual(wr.version(self.iid, 3, req()).body, r.body)

    def page_text(self, key): return next(s for s in self.page()["sections"] if s["key"] == key)

    def test_final_needs_a_reviewer(self):
        self.write_all()
        self.ok("ayse", "PATCH", f"/api/investigations/{self.iid}/record", {"reviewer": ""})
        self.assertIn("no reviewer", self.no(400, "ayse", "POST", f"{self.url}/versions", {"final": True}))

    def test_two_people_in_one_section(self):
        first = self.write("summary", "mine")
        self.assertIn("ayse changed this section", self.no(409, "mert", "PUT", f"{self.url}/texts/summary", {"text": "theirs", "base": None}))
        self.write("summary", "theirs", first["updated"], "mert")

    def test_roles_closed_and_restricted(self):
        writes = [("PUT", "/texts/summary", {"text": "x"}), ("POST", "/versions", {}), ("POST", "/pictures?section=summary", {}), ("DELETE", "/pictures/x", None)]
        self.no(404, "ayse", "PUT", f"{self.url}/texts/kill_chain", {"text": "x"})
        self.ok("ayse", "POST", f"{self.url}/versions", {})
        for m, u, b in writes:
            self.no(403, "deniz", m, self.url + u, b)
        self.page("deniz")
        with store.db() as c:
            c.execute("UPDATE investigations SET status='closed' WHERE id=?", (self.iid,))
        for m, u, b in writes:
            self.no(409, "ayse", m, self.url + u, b)
        self.assertEqual(tc.call("deniz", "GET", f"{self.url}/versions/1")[0], 200)
        with store.db() as c:
            c.execute("UPDATE investigations SET status='open', restricted=1, owner='ayse', people='[]' WHERE id=?", (self.iid,))
        for u in ("", "/preview", "/versions/1", "/navigator"):
            self.no(404, "root", "GET", self.url + u)
        self.assertNotIn("report.", json.dumps(self.ok("root", "GET", "/api/hx/audit?action=report.version")["rows"]))

    def test_deleting_the_case_takes_the_report_along(self):
        self.write("summary", "x"), self.ok("ayse", "POST", f"{self.url}/versions", {})
        wr.forget(self.iid)
        self.assertEqual((wr.texts(self.iid), wr.versions(self.iid)), ({}, []))


class Template(Base):
    def put(self, data, user="root"): return self.raw(user, "PUT", "/api/report-template?name=own.docx", data)

    def make(self, *paragraphs):
        doc = Document()
        for p in paragraphs:
            doc.add_paragraph(p)
        out = io.BytesIO()
        doc.save(out)
        return out.getvalue()

    def test_own_template(self):
        doc = Document()
        p = doc.add_paragraph("Report for {{ cus")  # Word splits names like this
        p.add_run("tomer }} no {{case_").bold = True
        p.add_run("number}} end")
        doc.add_table(1, 1).cell(0, 0).paragraphs[0].text = "{{ iocs }}"
        doc.sections[0].header.paragraphs[0].text = "{{ version }}"
        out = io.BytesIO()
        doc.save(out)
        status, d = self.put(out.getvalue())
        self.assertEqual(status, 200, d)
        self.assertIn("1. Yönetici özeti", d["missing"])
        self.ok("ayse", "POST", f"/api/iocs/{self.iid}", {"iocs": [{"value": "192.0.2.77"}]})
        got = Document(io.BytesIO(self.preview()))
        self.assertRegex(got.paragraphs[0].text, r"^Report for Example Ltd no \d{4}-ACME-\d{4}-001 end$")
        self.assertEqual(got.sections[0].header.paragraphs[0].text, "0.1 (taslak)")
        cell = got.tables[0].cell(0, 0)
        self.assertEqual(cell._tc[-1].tag, wordfile.qn("w:p"))  # Word calls a cell without a last paragraph damaged
        self.assertIn("192[.]0[.]2[.]77", cell.tables[0].cell(1, 1).text)
        sections = {s["key"]: s["in_template"] for s in self.page()["sections"]}
        self.assertEqual([k for k, v in sections.items() if v], ["iocs"])
        self.assertEqual(self.page()["stop"], [])  # what the template does not ask for does not stop it
        self.no(403, "ayse", "DELETE", "/api/report-template")
        self.assertFalse(self.ok("root", "DELETE", "/api/report-template")["own"])

    def test_breaks_of_the_template_are_kept_once(self):
        doc = Document()
        doc.add_paragraph("{{ summary }}").paragraph_format.page_break_before = True
        doc.add_paragraph("{{ customer }}")
        doc.add_paragraph("{{ scope }}")
        doc.add_section()  # its break is in the paragraph before it
        doc.add_paragraph("after")
        out = io.BytesIO()
        doc.save(out)
        data = wordfile.fill(out.getvalue(), {"customer": "C"}, {"summary": [("text", "one"), ("text", "two")], "scope": [("text", "three"), ("bullet", "four")]})
        got = Document(io.BytesIO(data))
        self.assertEqual(len(got.sections), 2)
        self.assertEqual([p.text for p in got.paragraphs if p.text], ["one", "two", "C", "three", "•  four" if "•" in words(data) else "four", "after"])
        self.assertEqual([p.text for p in got.paragraphs if p.paragraph_format.page_break_before], [""])

    def test_the_bundled_template_can_be_uploaded_again(self):
        status, d = self.put(wr.template()["data"])
        self.assertEqual((status, d["missing"], d["own"]), (200, [], True))

    def test_refused(self):
        good = self.make("{{ customer }}")
        self.assertEqual(self.put(good, "ayse")[0], 403)
        rel = lambda kind, mode="": b'<Relationship Id="rX" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/' + kind + b'" Target="http://192.0.2.1/x"' + mode + b"/></Relationships>"  # noqa: E731
        out = b' TargetMode="External"'
        def rels(kind, mode=out): return changed(good, lambda n, b: b.replace(b"</Relationships>", rel(kind, mode)) if n == "word/_rels/document.xml.rels" else b)
        def body(new): return changed(good, lambda n, b: b.replace(b"<w:body>", b"<w:body>" + new) if n == "word/document.xml" else b)
        cases = {
            "not a Word file": b"hello", "no {{ name }}": self.make("nothing"), "unknown name {{ os }}": self.make("{{ os }}"),
            "has to stand alone": self.make("See {{ iocs }}"), "not a name Sungur knows": self.make("{{ customer }} {{ 7*7 }}"),
            "not a name Sungur knows: {%": self.make("{{ customer }} {% for a in b %}"),
            "outside the file (attachedTemplate)": rels(b"attachedTemplate"), "outside the file (image)": rels(b"image"),
            "not allowed (aFChunk)": rels(b"aFChunk", b""), "macros": changed(good, lambda n, b: b if n else {"word/vbaProject.bin": b"x"}),
            "document type": changed(good, lambda n, b: b.replace(b"<w:document", b'<!DOCTYPE x [<!ENTITY a "b">]><w:document', 1) if n == "word/document.xml" else b),
            "loads other files (DDEAUTO)": body(b'<w:p><w:r><w:instrText>DDEAUTO c:\\x</w:instrText></w:r></w:p>'),
            "loads other files (INCLUDEPICTURE)": body(b'<w:p><w:fldSimple w:instr="INCLUDEPICTURE http://192.0.2.1/a.png"/></w:p>'),
            "cannot be read": changed(good, lambda n, b: b[:200] if n == "word/document.xml" else b)}
        for why, data in cases.items():
            status, d = self.put(data)
            self.assertEqual(status, 400, why)
            self.assertIn(why, d["detail"])
        with mock.patch.object(wordfile, "MAX_UNPACKED", 1000):
            self.assertIn("too large", self.put(good)[1]["detail"])
        self.assertEqual(self.put(changed(good, lambda n, b: b.replace(b"</Relationships>", rel(b"hyperlink", out)) if n == "word/_rels/document.xml.rels" else b))[0], 200)
