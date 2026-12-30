"""Several evidence files in one investigation: adding, duplicates, hosts, moving, deleting, renamed computers.
python -m unittest tests.test_evidence"""
import asyncio
import datetime as dt
import json
import os
import shutil
import tempfile
import unittest
import zipfile
from pathlib import Path
from types import SimpleNamespace

os.environ.setdefault("SUNGUR_DATA", tempfile.mkdtemp(prefix="sungur-evidence-"))
os.environ.setdefault("SUNGUR_ADMIN_PASSWORD", "test-only-not-default")

import duckdb  # noqa: E402
from fastapi import HTTPException  # noqa: E402
from starlette.requests import Request  # noqa: E402

from app import hxstore, main, store  # noqa: E402
from app.pipeline import evtx_source  # noqa: E402

EVTX = store.EVTX_MAGIC


def req(user="ayse", body=b"", length=None):
    sent = []

    async def receive():
        if sent:
            return {"type": "http.disconnect"}
        sent.append(1)
        return {"type": "http.request", "body": body, "more_body": False}
    r = Request({"type": "http", "method": "PUT", "path": "/api/evidence", "query_string": b"",
                 "headers": [(b"content-length", str(len(body) if length is None else length).encode())]}, receive)
    r.state.user = user
    return r


def velo_zip(*hosts):
    """A hunt export with these hosts, as bytes."""
    p = Path(tempfile.mkdtemp()) / "h.zip"
    with zipfile.ZipFile(p, "w") as z:
        for h in hosts:
            z.writestr(f"{h}-C.1234/collection_context.json", "{}")
    return p.read_bytes()


def upload(name, body):
    return asyncio.run(main.stage_evidence(req(body=body), name))["id"]


def add(*staged, **kw):
    r = main.add_evidence(main.AddReq(staged=list(staged), **kw), req())
    return r if isinstance(r, dict) else (r.status_code, json.loads(r.body))


def finish(cid, hostname, macs=(), file="a.zip", **host):
    """Stand in for the worker: a finished case database with this host."""
    d = store.case_dir(cid)
    d.mkdir(parents=True, exist_ok=True)
    (d / "case.duckdb").unlink(missing_ok=True)
    con = duckdb.connect(str(d / "case.duckdb"))
    con.execute("CREATE TABLE case_info(key VARCHAR, value VARCHAR)")
    con.execute("INSERT INTO case_info VALUES('host', ?), ('zip', ?)",
                (json.dumps({"hostname": hostname, "mac_addresses": list(macs), **host}), json.dumps({"name": file, "sha256": "x", "size": 1})))
    con.close()
    store.finish_case(cid)
    store.update_case(cid, status="done", host=hostname)
    return store.get_case(cid)["host_id"]


class Base(unittest.TestCase):
    def setUp(self):
        with store.db() as c:
            for t in ("cases", "investigations", "stages", "audit"):
                c.execute(f"DELETE FROM {t}")
        for d in (store.CASES, store.EVIDENCE, store.INVESTIGATIONS, store.STAGE, store.INBOX):
            shutil.rmtree(d, ignore_errors=True)
            d.mkdir(parents=True)

    def one(self, name="a.zip", body=None, **kw):
        r = add(upload(name, body or velo_zip(name)), **kw)
        return r["investigation"], r["cases"][0]


class Adding(Base):
    def test_new_then_existing(self):
        iid, a = self.one("a.zip", title="Phishing")
        iid2, b = self.one("b.zip", investigation=iid)
        self.assertEqual(iid, iid2)
        inv, = store.list_investigations()
        self.assertEqual((inv["name"], {c["id"] for c in inv["cases"]}), ("Phishing", {a, b}))
        self.assertEqual(len(list(store.EVIDENCE.iterdir())), 2)
        self.assertEqual(list(store.STAGE.iterdir()), [])
        c = store.get_case(a)
        self.assertEqual((c["status"], c["uploaded_by"], len(c["evidence_sha256"])), ("queued", "ayse", 64))
        self.assertIn("evidence.add", [r["action"] for r in hxstore.list_audit()["rows"]])

    def test_same_name_twice(self):
        iid, a = self.one("a.zip", velo_zip("one"))
        _, b = self.one("a.zip", velo_zip("two"), investigation=iid)
        paths = {store.get_case(x)["zip_path"] for x in (a, b)}
        self.assertEqual(len(paths), 2)
        self.assertTrue(all(Path(p).is_file() for p in paths))

    def test_bad_file_leaves_nothing_behind(self):
        sid = upload("bad.zip", b"PK\x03\x04 cut off")
        code, d = add(sid)
        self.assertEqual(code, 400)
        self.assertIn("incomplete", d["detail"])
        self.assertEqual((store.list_investigations(), list(store.EVIDENCE.iterdir())), ([], []))
        self.assertIsNotNone(store.staged_file(sid))  # still there for another try
        main.drop_staged(sid)
        self.assertIsNone(store.staged_file(sid))

    def test_duplicate(self):
        body = velo_zip("a")
        iid, _ = self.one("a.zip", body, title="First")
        sid = upload("copy.zip", body)
        code, d = add(sid)
        self.assertEqual((code, d["duplicate"][0]["investigation"]), (409, iid))
        self.assertIn("First", d["detail"])
        self.assertEqual(len(store.list_investigations()), 1)
        self.assertNotEqual(add(sid, force=True)["investigation"], iid)

    def test_loose_logs_are_one_set(self):
        r = add(upload("Security.evtx", EVTX + b"1"), upload("System.evtx", EVTX + b"2"), upload("Security.evtx", EVTX + b"3"))
        self.assertEqual(len(r["cases"]), 1)
        c = store.get_case(r["cases"][0])
        self.assertEqual(c["source_format"], "evtx")
        with zipfile.ZipFile(c["zip_path"]) as z:
            self.assertEqual(sorted(Path(n).name for n in z.namelist()), ["Security.evtx", "Security.evtx", "System.evtx"])
            self.assertEqual(len(set(z.namelist())), 3)
        again = add(upload("System.evtx", EVTX + b"2"), upload("Security.evtx", EVTX + b"3"), upload("Security.evtx", EVTX + b"1"))
        self.assertEqual(again[0], 409)  # same files in another order: the same set

    def test_archives_cannot_be_a_set(self):
        a, b = upload("a.zip", velo_zip("a")), upload("b.evtx", EVTX)
        self.assertEqual(add(a, b)[0], 400)
        self.assertIsNotNone(store.staged_file(a))
        self.assertIsNotNone(store.staged_file(b))

    def test_inbox(self):
        (store.INBOX / "x.zip").write_bytes(velo_zip("x"))
        add(inbox=["x.zip"])
        self.assertFalse((store.INBOX / "x.zip").exists())
        for bad in ("../app.db", "missing.zip"):
            with self.assertRaises(HTTPException):
                add(inbox=[bad])

    def test_bad_input(self):
        with self.assertRaises(HTTPException):
            upload("notes.txt", b"x")
        with self.assertRaises(HTTPException) as e:
            asyncio.run(main.stage_evidence(req(length=1 << 60), "a.zip"))
        self.assertEqual(e.exception.status_code, 507)
        for sid in ("", "..", "../../x", "0" * 32):
            with self.assertRaises(HTTPException):
                add(sid)
        with self.assertRaises(HTTPException):
            add(upload("a.zip", velo_zip("a")), investigation="nope")
        self.assertEqual(list(store.EVIDENCE.iterdir()), [])

    def test_old_uploads_are_cleaned(self):
        sid = upload("a.zip", velo_zip("a"))
        os.utime(store.STAGE / sid, (1, 1))
        new = store.new_stage()
        self.assertEqual([d.name for d in store.STAGE.iterdir()], [new])


class Hosts(Base):
    MAC, OTHER = "00:50:56:95:c5:12", "00-11-22-33-44-55"

    def three(self):
        iid, a = self.one("a.zip")
        return iid, a, self.one("b.zip", investigation=iid)[1], self.one("c.zip", investigation=iid)[1]

    def test_same_network_card(self):
        _, a, b, c = self.three()
        g = finish(a, "SRV-01", [self.MAC])
        self.assertEqual(finish(b, "renamed.corp.local", ["00-50-56-95-C5-12"]), g)
        self.assertNotEqual(finish(c, "PC-07", [self.OTHER]), g)

    def test_same_name_without_network_card(self):
        _, a, b, c = self.three()
        g = finish(a, "SRV-01", [self.MAC])
        self.assertEqual(finish(b, "srv-01.corp.local"), g)
        self.assertNotEqual(finish(c, "srv-01", [self.OTHER]), g)  # a clone: suggested, not grouped
        inv, = store.list_investigations()
        self.assertEqual({x["id"]: x["same_name"] for x in inv["cases"]}[c], g)

    def test_shared_adapters_and_file_names_do_not_match(self):
        _, a, b, c = self.three()
        g = finish(a, "PC-1", ["00:50:56:c0:00:08"])
        self.assertNotEqual(finish(b, "PC-2", ["00:50:56:c0:00:08"]), g)
        self.assertEqual(store.match_host({"names": [], "macs": []}, {"x": {"names": set(), "macs": set()}}), None)
        finish(c, "event_logs_3_files", computers=[])
        self.assertEqual(json.loads(store.get_case(c)["facts"])["names"], [])

    def test_regroup_and_undo(self):
        _, a, b, _c = self.three()
        g = finish(a, "SRV-01")
        finish(b, "SRV-01")
        main.move(b, main.MoveReq(host="new"), req())
        self.assertNotEqual(store.get_case(b)["host_id"], g)
        self.assertEqual({c["same_name"] for c in store.list_investigations()[0]["cases"]}, {None})  # no nagging
        finish(b, "SRV-01")  # a re-run keeps the analyst's choice
        self.assertNotEqual(store.get_case(b)["host_id"], g)
        main.move(b, main.MoveReq(host=g), req())
        self.assertEqual([c["id"] for c in main.case(a)["collections"]], [a, b])
        with self.assertRaises(HTTPException):
            main.move(b, main.MoveReq(host="nope"), req())
        with self.assertRaises(HTTPException):
            main.move(b, main.MoveReq(), req())

    def test_move_to_another_investigation(self):
        iid, a = self.one("a.zip")
        other, b = self.one("b.zip")
        g = finish(a, "SRV-01")
        finish(b, "SRV-01")
        main.move(b, main.MoveReq(investigation=iid), req())
        self.assertEqual(store.get_case(b)["host_id"], g)
        self.assertIsNone(store.get_investigation(other))  # empty and without notes
        r = main.move(b, main.MoveReq(investigation="new", title="Split"), req())
        self.assertEqual(store.get_investigation(r["investigation"])["name"], "Split")
        store.update_investigation(r["investigation"], notes="ticket 1")
        main.move(b, main.MoveReq(investigation=iid), req())
        self.assertIsNotNone(store.get_investigation(r["investigation"]))  # notes are not thrown away

    def test_backfill(self):
        _, a = self.one("a.zip")
        finish(a, "SRV-01")
        with store.db() as c:
            c.execute("UPDATE cases SET facts=NULL, host_id=NULL, evidence_sha256=NULL")
        store.backfill_facts()
        c = store.get_case(a)
        self.assertEqual((c["host_id"], c["evidence_sha256"]), (a, "x"))


    def test_collection_time_from_the_file_name(self):
        _, a = self.one("a.zip")
        finish(a, "PC", file="Collection-PC-2026-12-13T15_32_11Z.zip")
        self.assertEqual(main.case(a)["collections"][0]["collected"], "2026-12-13 15:32:11 UTC")


class Deleting(Base):
    def test_shared_hunt_zip(self):
        r = add(upload("hunt.zip", velo_zip("a", "b")))
        path = Path(store.get_case(r["cases"][0])["zip_path"])
        main.delete(r["cases"][0], req())
        self.assertTrue(path.is_file())
        main.delete(r["cases"][1], req())
        self.assertFalse(path.parent.exists())
        self.assertEqual(store.list_investigations(), [])

    def test_older_evidence_survives_a_move(self):
        """Before this version evidence was kept inside the investigation's folder."""
        old = store.new_investigation("old", "a.zip")
        z = store.inv_dir(old) / "original" / "a.zip"
        z.parent.mkdir(parents=True)
        z.write_bytes(velo_zip("a"))
        cid = store.new_case("a", "a.zip", investigation=old, host_dir="", zip_path=str(z))
        iid, _ = self.one("b.zip")
        main.move(cid, main.MoveReq(investigation=iid), req())
        self.assertIsNone(store.get_investigation(old))
        self.assertTrue(z.is_file())
        main.delete_investigation(iid, req("admin"))
        self.assertFalse(z.exists())
        self.assertEqual(list(store.EVIDENCE.iterdir()), [])

    def test_never_outside_the_data_folder(self):
        d = Path(tempfile.mkdtemp())
        (d / "x.zip").write_text("x")
        store.drop_unused_evidence(str(d / "x.zip"))
        self.assertTrue((d / "x.zip").exists())


def day(n):
    return dt.datetime(2026, 1, 1) + dt.timedelta(days=n)


def log(key, *periods, name=None, records=100):
    """periods: (computer, first day, last day)"""
    return {"key": key, "log": name or f"{key}.evtx", "records": records,
            "samples": [(c, day(d)) for c, a, b in periods for d in (a, (a + b) / 2, b)]}


class Computers(unittest.TestCase):
    def found(self, *logs):
        ms, fwd = evtx_source.machines(list(logs))
        return [(m["name"], m["names"], sorted(m["keys"])) for m in ms], fwd

    def test_renamed_server(self):
        """The log carries on across the rename; Setup.evtx only has the first name, a small log only the last."""
        got, _ = self.found(log("System", ("WIN-A", 0, 1), ("SRV", 2, 3), ("srv.corp.local", 4, 90)),
                            log("Setup", ("WIN-A", 0, 1)), log("Task", ("SRV.corp.local", 50, 89)))
        self.assertEqual([(g[0], g[2]) for g in got], [("srv.corp.local", ["Setup", "System", "Task"])])
        self.assertEqual(got[0][1][0], "WIN-A")

    def test_old_name_only_in_another_log(self):
        got, _ = self.found(log("Setup", ("WIN-A", 0, 1)), log("Security", ("SRV", 60, 90)))
        self.assertEqual([g[0] for g in got], ["SRV"])

    def test_renamed_twice_without_a_shared_log(self):
        got, _ = self.found(log("a", ("WIN-A", 0, 1)), log("b", ("TMP", 3, 5)), log("c", ("SRV", 9, 90)))
        self.assertEqual([(g[0], g[1]) for g in got], [("SRV", ["WIN-A", "TMP", "SRV"])])

    def test_two_computers(self):
        got, _ = self.found(log("s1", ("DC01", 0, 90), name="Security.evtx", records=500),
                            log("s2", ("PC-7", 10, 80), name="Security.evtx"), log("y2", ("PC-7", 10, 80)))
        self.assertEqual([(g[0], g[2]) for g in got], [("DC01", ["s1"]), ("PC-7", ["s2", "y2"])])

    def test_same_log_of_two_times_is_not_merged(self):
        got, _ = self.found(log("a", ("PC-1", 0, 5), name="Security.evtx"), log("b", ("PC-2", 50, 60), name="Security.evtx"))
        self.assertEqual(len(got), 2)

    def test_ambiguous_old_name_stays_apart(self):
        got, _ = self.found(log("a", ("PC-1", 50, 90), name="Security.evtx"), log("b", ("PC-2", 50, 90), name="Security.evtx"),
                            log("Setup", ("WIN-X", 0, 1)))
        self.assertEqual(len(got), 3)

    def test_forwarded_events_name_nobody(self):
        got, fwd = self.found(log("Security", ("COLLECTOR", 0, 90)), log("ForwardedEvents", ("PC-1", 0, 90)),
                              log("other", ("PC-1", 0, 80), ("PC-2", 5, 90)))
        self.assertEqual(([g[0] for g in got], fwd), (["COLLECTOR"], ["ForwardedEvents", "other"]))

    def test_no_names(self):
        self.assertEqual(evtx_source.machines([{"key": 0, "log": "x.evtx", "records": 0, "samples": []}]), ([], []))


class SplitUpload(Base):
    """extract() with logs of two computers: one case each, every case with its own logs only."""

    def run_extract(self, cid):
        c = store.get_case(cid)
        d = Path(tempfile.mkdtemp())
        ctx = SimpleNamespace(cid=cid, zip=Path(c["zip_path"]), host_dir=c["host_dir"], ext=d, fs=d / "fs", logs=d, info={},
                              warnings=[], con=duckdb.connect(), log=lambda *a, **k: None, password=None)
        real = evtx_source.samples, evtx_source.records
        # the fake log's content is "<computer> <first day> <last day>"
        evtx_source.samples = lambda p: (lambda w: [(w[0], day(int(w[1]))), (w[0], day(int(w[2])))])(p.read_bytes()[8:].decode().split())
        evtx_source.records = lambda p: int(p.read_bytes()[8:].decode().split()[2])
        try:
            evtx_source.extract(ctx)
        finally:
            evtx_source.samples, evtx_source.records = real
        return ctx, sorted(p.name for p in ctx.fs.rglob("*.evtx"))

    def test_split(self):
        r = add(upload("Security.evtx", EVTX + b"DC01 0 90"), upload("Security.evtx", EVTX + b"PC-7 10 80"))
        first = r["cases"][0]
        ctx, files = self.run_extract(first)
        self.assertEqual((ctx.info["host"]["hostname"], files), ("DC01", ["Security.evtx"]))
        cases = store.list_investigations()[0]["cases"]
        second = next(c for c in cases if c["id"] != first)
        self.assertEqual((len(cases), second["host"], second["status"], second["uploaded_by"]), (2, "PC-7", "queued", "ayse"))
        ctx2, files2 = self.run_extract(second["id"])
        self.assertEqual((ctx2.info["host"]["hostname"], files2), ("PC-7", ["Security.evtx"]))
        self.run_extract(first)  # a re-run adds no further cases
        self.assertEqual(len(store.list_investigations()[0]["cases"]), 2)


if __name__ == "__main__":
    unittest.main()
