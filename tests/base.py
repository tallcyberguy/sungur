"""What the tests share: the data folder, a request, and a case with one collection. Import it before anything from app."""
import json
import os
import tempfile
import unittest
import zipfile
from types import SimpleNamespace
from unittest import mock

os.environ.setdefault("SUNGUR_DATA", tempfile.mkdtemp(prefix="sungur-test-"))
os.environ.setdefault("SUNGUR_ADMIN_PASSWORD", "test-only-not-default")

import duckdb  # noqa: E402

from app import auth, hxstore, ioc, main, store, ti  # noqa: E402


def req(user="ayse"):
    return SimpleNamespace(state=SimpleNamespace(user=user))


class Base(unittest.TestCase):
    def setUp(self):
        store.init(), hxstore.init(), ioc.init(), ti.init()
        with store.db() as c:
            for t in ("cases", "investigations", "audit", "iocs", "ti_cache"):
                c.execute(f"DELETE FROM {t}")
        self.filled = set()
        p = mock.patch.object(auth, "has_role", lambda u, r: {"viewer": 0, "analyst": 1, "admin": 2}[r] <= {"ayse": 1, "root": 2}.get(u, 0))
        p.start()
        self.addCleanup(p.stop)
        self.iid = store.new_investigation("Case one", "a.zip")
        self.a = self.case("PC-1", "a" * 64, "pc-1")

    def case(self, host, sha, host_id, name="a.zip", iid=None, marks=(), release="Microsoft Windows Server 2022"):
        path = store.EVIDENCE / sha[:12] / name
        path.parent.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(path, "w") as z:
            z.writestr("collection_context.json", "{}")
        cid = store.cases_for_evidence(iid or self.iid, path, "velociraptor", None, evidence_sha256=sha, evidence_size=1000)[0]
        d = store.case_dir(cid)
        d.mkdir(parents=True, exist_ok=True)
        con = duckdb.connect(str(d / "case.duckdb"))
        con.execute("CREATE TABLE case_info(key VARCHAR, value VARCHAR)")
        con.execute("INSERT INTO case_info VALUES('host', ?)", (json.dumps(
            {"hostname": host, "release": release, "ip_address": "192.0.2.7:49698", "fqdn": f"{host}.corp.example"}),))
        con.close()
        store.update_case(cid, status="done", host=host, host_id=host_id, facts=json.dumps({"collected": "2026-12-10 11:57:02 UTC"}),
                          summary=json.dumps({"levels": {"high": 3, "low": 1}}))
        main.save_analyst(cid, {"marks": {f"n:{i}": {"node": "n", "row_id": i, "label": "Prefetch", "level": "high", "tags": [], "note": "",
                                                     "ts": "2026-12-10T10:00:00", "summary": m, "title": m, "verdict": v,
                                                     "db": main.db_stamp(cid)} for i, (m, v) in enumerate(marks)}, "promoted": []})
        return cid

    def mark(self, cid, *rows, ts="2026-12-10 10:00:00.250000"):
        """Marked rows with their evidence: (verdict, title, mitre, row)."""
        if cid not in self.filled:  # the rows stay the same when a mark changes
            self.filled.add(cid)
            self.fill(cid, rows)
        main.save_analyst(cid, {"marks": {f"n:{i}": {
            "node": "n", "row_id": i, "label": "Commands", "level": "high", "tags": ["c2"], "note": "", "ts": ts, "summary": row[:500],
            "title": title, "verdict": v, "hash": f"h{title}", "db": main.db_stamp(cid)} for i, (v, title, _, row) in enumerate(rows)}, "promoted": []})

    def fill(self, cid, rows):
        con = duckdb.connect(str(store.case_dir(cid) / "case.duckdb"))
        con.execute('CREATE TABLE IF NOT EXISTS nodes(id VARCHAR, "table" VARCHAR, label VARCHAR, "group" VARCHAR, hide VARCHAR, status VARCHAR, note VARCHAR, count BIGINT)')
        con.execute("DELETE FROM nodes")
        con.execute("INSERT INTO nodes(id, \"table\", label) VALUES('n', 'rows', 'Commands')")
        con.execute("CREATE OR REPLACE TABLE rows(row_id BIGINT, cmd VARCHAR, extra VARCHAR)")
        con.execute("CREATE OR REPLACE TABLE findings(node VARCHAR, row_id BIGINT, mitre VARCHAR, level VARCHAR, suppressed BOOLEAN)")
        for i, (_, _, mitre, row) in enumerate(rows):
            con.execute("INSERT INTO rows VALUES(?, ?, ?)", (i, row, None))
            con.execute("INSERT INTO findings VALUES('n', ?, ?, 'high', FALSE)", (i, mitre))
        con.close()
