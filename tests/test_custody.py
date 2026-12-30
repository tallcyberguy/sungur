"""Chain of custody: numbers, files that come and go, evidence outside Sungur, handovers, the report, roles, restricted and closed cases.
python -m unittest tests.test_custody"""
import json
import threading
import time

from . import test_wordreport as tw

from app import custody, hxstore, store, wordreport as wr  # noqa: E402
from app.casefile import trt  # noqa: E402

A, B, C = "a" * 64, "b" * 64, "c" * 64


def at(hours=0): return trt(time.time() + hours * 3600).replace(" ", "T")


class Base(tw.Base):
    def setUp(self):
        super().setUp()
        custody.init()
        with store.db() as c:
            for t in ("custody_items", "custody_moves"):
                c.execute(f"DELETE FROM {t}")
        self.u = f"/api/investigations/{self.iid}/custody"

    def items(self, user="ayse"): return self.ok(user, "GET", self.u)["items"]
    def item(self, no): return next(x for x in self.items() if x["no"] == no)
    def add(self, user="ayse", **kw): return self.ok(user, "POST", self.u, {"name": "Disk of the file server", **kw})["items"][-1]
    def edit(self, x, **kw): return self.ok("ayse", "PATCH", f"{self.u}/{x['id']}", kw)

    def give(self, x, giver, taker, when=None, **kw):
        return self.ok("ayse", "POST", f"{self.u}/{x['id']}/moves", {"at_trt": when or at(), "giver": giver, "taker": taker, **kw})

    def shut(self):
        with store.db() as c:
            c.execute("UPDATE investigations SET status='closed', closed=? WHERE id=?", (time.time(), self.iid))


class Files(Base):
    def test_a_file_gets_a_number_by_itself(self):
        x, = self.items("deniz")  # also when a viewer is the first to look
        self.assertEqual((x["no"], x["name"], x["sha256"], x["size"], x["kind"], x["host"], x["tool"], x["file"], x["here"]),
                         ("E01", "a.zip", A, 1000, "triage", "PC-1", "Velociraptor", True, True))
        self.assertEqual(x["at_trt"], "2026-12-10 14:57")  # 11:57 UTC
        self.assertEqual((x["who"], x["written"]), ("", []))
        self.assertEqual([i["id"] for i in self.items()], [x["id"]])

    def test_hunt_with_two_hosts_is_one_piece(self):
        self.case("PC-2", A, "pc-2")
        self.case("PC-3", B, "pc-3", name="b.zip")
        self.assertEqual([(x["no"], x["host"]) for x in self.items()], [("E01", "PC-1, PC-2"), ("E02", "PC-3")])

    def test_host_known_later(self):
        store.update_case(self.a, host=None, facts=None)
        self.assertEqual([(x["host"], x["at_trt"]) for x in self.items()], [("", None)])
        store.update_case(self.a, host="PC-1", facts=json.dumps({"collected": "2026-12-10 11:57:02 UTC"}))
        self.assertEqual([(x["host"], x["at_trt"]) for x in self.items()], [("PC-1", "2026-12-10 14:57")])

    def test_odd_collection_times(self):
        for bad in ("0001-01-01 00:00:00 UTC", "1601-01-01T00:00:00Z", "9999-12-31T23:59:59Z", "soon", 5, None):
            store.update_case(self.a, facts=json.dumps({"collected": bad}))
            self.assertIsNone(self.items()[0]["at_trt"], bad)

    def test_deleted_file_leaves_its_entry(self):
        """Nobody looked at the tab before the collection was deleted."""
        self.case("PC-3", B, "pc-3", name="b.zip")
        self.ok("ayse", "DELETE", f"/api/cases/{self.a}")
        a, b = self.items()
        self.assertEqual((a["no"], a["here"], a["host"], a["sha256"], b["no"], b["here"]), ("E01", False, "PC-1", A, "E02", True))
        self.assertIn("no longer in this case: E01", " ".join(self.page()["know"]))
        self.ok("ayse", "POST", f"{self.u}/{a['id']}/strike", {"reason": "wrong file"})
        self.assertNotIn("E01", tw.words(self.preview()))
        self.case("PC-1", A, "pc-1")  # and added again
        self.assertEqual([(x["no"], x["here"], x["struck"]) for x in self.items()], [("E01", True, False), ("E02", True, False)])

    def test_moved_to_another_case(self):
        other = self.ok("ayse", "POST", "/api/investigations", {"name": "Other", "customer": "ACME"})["id"]
        self.ok("ayse", "POST", f"/api/cases/{self.a}/move", {"investigation": other})
        self.assertEqual([(x["no"], x["here"]) for x in self.items()], [("E01", False)])
        self.assertEqual([(x["no"], x["here"]) for x in self.ok("ayse", "GET", f"/api/investigations/{other}/custody")["items"]], [("E01", True)])

    def test_name_and_hash_stay(self):
        x = self.items()[0]
        for bad in ({"name": "b.zip"}, {"sha256": B}, {"sha256": ""}):
            self.no(400, "ayse", "PATCH", f"{self.u}/{x['id']}", bad)
        self.no(409, "ayse", "POST", f"{self.u}/{x['id']}/strike", {"reason": "not wanted"})

    def test_noted_hash(self):
        x = self.items()[0]
        self.assertIsNone(x["same"])
        x = self.edit(x, noted=" ".join([A[:32].upper(), A[32:]]))["items"][0]  # as people copy it
        self.assertEqual((x["same"], x["odd"]), (True, []))
        x = self.edit(x, noted=B)["items"][0]
        self.assertIs(x["same"], False)
        self.assertIn("check on the Custody tab E01", " ".join(self.page()["know"]))
        self.no(400, "ayse", "PATCH", f"{self.u}/{x['id']}", {"noted": "abc"})

    def test_written_over_what_sungur_knows(self):
        x = self.items()[0]
        x = self.edit(x, host="PC-1 (accounting)", at_trt="2026-12-10T14:50", kind="triage", tool="Velociraptor", who="Ayşe, L2")["items"][0]
        self.assertEqual((x["host"], x["at_trt"], x["written"]), ("PC-1 (accounting)", "2026-12-10 14:50", ["host", "at"]))
        x = self.edit(x, host="PC-1", at_trt="2026-12-10T14:57")["items"][0]
        self.assertEqual((x["written"], x["who"]), ([], "Ayşe, L2"))

    def test_file_of_an_older_version_without_a_hash(self):
        """Shown without a number until its pipeline has run again."""
        with store.db() as c:
            c.execute("UPDATE cases SET evidence_sha256=NULL WHERE id=?", (self.a,))
        x, = self.items()
        self.assertEqual((x["no"], x["id"], x["name"], x["sha256"], x["here"]), ("", None, "a.zip", "", True))
        self.assertIn("no SHA-256 for a.zip", " ".join(self.page()["know"]))
        self.ok("ayse", "DELETE", f"/api/cases/{self.a}")
        self.assertEqual(self.ok("ayse", "GET", self.u)["items"] if store.get_investigation(self.iid) else [], [])
        with store.db() as c:
            self.assertEqual(c.execute("SELECT count(*) FROM custody_items").fetchone()[0], 0)

    def test_two_readers_at_once(self):
        for i in range(6):
            self.case(f"PC-{i}", f"{i}" * 64, f"p{i}", name=f"{i}.zip")
        threads = [threading.Thread(target=custody.follow, args=(self.iid,)) for _ in range(8)]
        [t.start() for t in threads], [t.join() for t in threads]
        self.assertEqual([x["no"] for x in self.items()], [f"E0{i}" for i in range(1, 8)])


class Outside(Base):
    def test_add_change_strike(self):
        x = self.add(kind="disk", sha256=B.upper(), who="Mert", storage="Safe 2", at_trt=at(-5))
        self.assertEqual((x["no"], x["file"], x["sha256"], x["holder"], x["storage"]), ("E02", False, B, "Mert", "Safe 2"))
        self.edit(x, name="Disk of FS1", noted=C)
        x = self.item("E02")
        self.assertEqual((x["name"], x["noted"], x["same"]), ("Disk of FS1", "", None))
        self.no(400, "ayse", "POST", f"{self.u}/{x['id']}/strike", {"reason": " "})
        self.ok("ayse", "POST", f"{self.u}/{x['id']}/strike", {"reason": "typed twice"})
        self.assertEqual((self.item("E02")["struck"], self.item("E02")["reason"], self.item("E02")["struck_by"]), (True, "typed twice", "ayse"))
        for method, url, body in (("PATCH", "", {"note": "x"}), ("POST", "/strike", {"reason": "again"}), ("POST", "/moves", {"at_trt": at(), "giver": "a", "taker": "b"})):
            self.no(409, "ayse", method, f"{self.u}/{x['id']}{url}", body)
        self.assertEqual(self.add()["no"], "E03")  # the number is not used again
        rows = [r for r in hxstore.list_audit()["rows"] if r["action"].startswith("custody.")]
        self.assertEqual([r["action"] for r in rows], ["custody.add", "custody.strike", "custody.change", "custody.add"])
        self.assertEqual(json.loads(rows[2]["detail"]), {"evidence": "E02", "from": {"name": "Disk of the file server"}, "to": {"name": "Disk of FS1"}})

    def test_refuses(self):
        for bad in ({"name": " "}, {"kind": "party"}, {"sha256": "xyz"}, {"at_trt": at(2)}, {"at_trt": "soon"}, {"at_trt": "0202-01-01T10:00"}, {"name": "x" * 301}, {"note": "x" * 1001}):
            self.no(400, "ayse", "POST", self.u, {"name": "Disk", **bad})
        self.assertIn("E01", self.no(409, "ayse", "POST", self.u, {"name": "Same as the file", "sha256": A}))
        x, y = self.add(sha256=B), self.add(sha256=C)
        self.no(409, "ayse", "PATCH", f"{self.u}/{y['id']}", {"sha256": B})
        self.no(404, "ayse", "PATCH", f"{self.u}/{'0' * 12}", {"note": "x"})
        self.assertEqual(self.item(x["no"])["sha256"], B)

    def test_file_that_was_written_in_before(self):
        x = self.add(name="Image of SRV-9", sha256=B, who="Mert", storage="Safe 2", tool="FTK Imager", note="sealed")
        self.case("SRV-9", B, "srv-9", name="srv9.zip")
        y = self.item("E02")
        self.assertEqual((y["id"], y["name"], y["file"], y["same"], y["who"], y["tool"], y["host"]), (x["id"], "srv9.zip", True, True, "Mert", "FTK Imager", "SRV-9"))
        self.assertEqual(y["note"], "Image of SRV-9\nsealed")
        self.items()
        self.assertEqual(self.item("E02")["note"], "Image of SRV-9\nsealed")

    def test_case_with_something_written_stays(self):
        """An unnamed case goes away with its last file, unless somebody wrote something in it."""
        def lone(sha):
            iid = store.new_investigation("Dropped", "d.zip")
            return iid, self.case("PC-9", sha, "pc-9", name="d.zip", iid=iid)
        iid, cid = lone(B)
        self.ok("ayse", "DELETE", f"/api/cases/{cid}")
        self.assertIsNone(store.get_investigation(iid))
        for path, body in (("custody", {"name": "Disk"}), ("response", {"kind": "other", "text": "Called", "at_trt": at()})):
            iid, cid = lone(B)
            self.ok("ayse", "POST", f"/api/investigations/{iid}/{path}", body)
            self.ok("ayse", "DELETE", f"/api/cases/{cid}")
            self.assertIsNotNone(store.get_investigation(iid), path)
        iid, cid = lone(C)
        x = self.ok("ayse", "GET", f"/api/investigations/{iid}/custody")["items"][0]
        self.ok("ayse", "POST", f"/api/investigations/{iid}/custody/{x['id']}/moves", {"at_trt": at(), "giver": "a", "taker": "b"})
        self.ok("ayse", "DELETE", f"/api/cases/{cid}")
        self.assertIsNotNone(store.get_investigation(iid))

    def test_deleting_the_case_deletes_the_register(self):
        x = self.add()
        self.give(x, "a", "b")
        self.ok("root", "DELETE", f"/api/investigations/{self.iid}")
        with store.db() as c:
            self.assertEqual([c.execute(f"SELECT count(*) FROM {t}").fetchone()[0] for t in ("custody_items", "custody_moves")], [0, 0])


class Handovers(Base):
    def test_holder_and_place(self):
        x = self.add(who="Mert", storage="Safe 2", at_trt=at(-9))
        self.give(x, "Ayşe", "Lab", at(-1), storage="Lab, room 4", why="analysis")
        self.give(x, "Mert", "Ayşe", at(-3))  # written later, happened before
        y = self.item("E02")
        self.assertEqual([(m["giver"], m["taker"]) for m in y["moves"]], [("Mert", "Ayşe"), ("Ayşe", "Lab")])
        self.assertEqual((y["holder"], y["storage"], y["odd"]), ("Lab", "Lab, room 4", []))
        self.ok("ayse", "POST", f"{self.u}/{x['id']}/moves/{y['moves'][1]['id']}/strike", {"reason": "did not happen"})
        y = self.item("E02")
        self.assertEqual((y["holder"], y["storage"], y["moves"][1]["struck"], y["moves"][1]["reason"]), ("Ayşe", "Safe 2", True, "did not happen"))
        self.no(409, "ayse", "POST", f"{self.u}/{x['id']}/moves/{y['moves'][1]['id']}/strike", {"reason": "again"})
        self.no(404, "ayse", "POST", f"{self.u}/{self.items()[0]['id']}/moves/{y['moves'][0]['id']}/strike", {"reason": "other item"})

    def test_what_does_not_fit(self):
        x = self.add(who="Mert", at_trt=at(-2))
        self.give(x, "Deniz", "Lab", at(-4))
        odd = " | ".join(self.item("E02")["odd"])
        self.assertIn("before the collection", odd)
        self.assertIn("Deniz handed it over, but Mert had it", odd)

    def test_refuses(self):
        x = self.items()[0]
        good = {"at_trt": at(), "giver": "a", "taker": "b"}
        for bad in ({"giver": " "}, {"taker": ""}, {"at_trt": ""}, {"at_trt": at(3)}, {"why": "x" * 501}):
            self.no(400, "ayse", "POST", f"{self.u}/{x['id']}/moves", good | bad)
        self.assertEqual(self.items()[0]["moves"], [])


class Report(Base):
    def test_section(self):
        self.edit(self.items()[0], who="Ayşe Yılmaz, L2")
        x = self.add(name="Disk {{ 7*7 }} <w:p>", kind="disk", who="Mert", storage="Safe-number-2", note="secret-note", sha256=B, at_trt=at(-5))
        self.give(x, "Mert", "Savcılık", why="Talep yazısı", storage="Court-room-7")
        self.give(x, "Wrong-person", "Nobody")
        self.ok("ayse", "POST", f"{self.u}/{x['id']}/moves/{self.item('E02')['moves'][1]['id']}/strike", {"reason": "typo"})
        text = tw.words(self.preview())
        for t in ("E01", "a.zip", A, "Triage paketi", "2026-12-10 14:57", "Ayşe Yılmaz, L2", "E02", "Disk {{ 7*7 }} <w:p>", "Disk imajı", B, "Teslim kayıtları", "Savcılık", "Talep yazısı"):
            self.assertIn(t, text)
        for t in ("Safe-number-2", "Court-room-7", "secret-note", "Wrong-person"):  # not for the customer
            self.assertNotIn(t, text)
        self.assertEqual(next(s["count"] for s in self.page()["sections"] if s["key"] == "evidence"), 2)

    def test_what_is_missing_is_said_and_stops_nothing(self):
        self.add(name="Paper")
        page = self.page()
        know = " | ".join(page["know"])
        self.assertIn("nobody is named as the collector of E01, E02", know)
        self.assertIn("no SHA-256 for E02", know)
        self.assertFalse([s for s in page["stop"] if "3.6" in s])

    def test_no_evidence(self):
        iid = self.ok("ayse", "POST", "/api/investigations", {"name": "Mail only", "customer": "ACME"})["id"]
        self.assertEqual(wr._evidence(wr.gather(iid)), wr.NONE)


class Access(Base):
    def test_roles_and_closed(self):
        x = self.add()
        calls = (("POST", self.u, {"name": "y"}), ("PATCH", f"{self.u}/{x['id']}", {"note": "y"}), ("POST", f"{self.u}/{x['id']}/strike", {"reason": "because"}),
                 ("POST", f"{self.u}/{x['id']}/moves", {"at_trt": at(), "giver": "a", "taker": "b"}))
        for m, u, b in calls:
            self.no(403, "deniz", m, u, b)
        self.shut()
        for m, u, b in calls:
            self.no(409, "ayse", m, u, b)
        self.assertEqual(len(self.items("deniz")), 2)

    def test_closed_before_there_was_a_register(self):
        """Its file is shown, without a number, and reading writes nothing."""
        self.shut()
        x, = self.items()
        self.assertEqual((x["no"], x["id"], x["name"], x["sha256"]), ("", None, "a.zip", A))
        with store.db() as c:
            self.assertEqual(c.execute("SELECT count(*) FROM custody_items").fetchone()[0], 0)
        self.assertIn(A, tw.words(self.preview()))

    def test_restricted(self):
        quiet = self.ok("ayse", "POST", "/api/investigations", {"name": "Quiet matter", "customer": "ACME", "restricted": True})["id"]
        url = f"/api/investigations/{quiet}/custody"
        self.ok("ayse", "POST", url, {"name": "Quiet disk"})
        for user in ("mert", "root"):
            self.no(404, user, "GET", url)
            self.no(404, user, "POST", url, {"name": "y"})
        self.assertIn("Quiet disk", json.dumps(hxstore.list_audit()["rows"]))
        self.assertNotIn("Quiet disk", json.dumps(self.ok("root", "GET", "/api/hx/audit")))
