"""Memory-image source: detection and the Volatility JSONL loader (no Volatility run needed).
python -m unittest tests.test_memory"""
import os
import tempfile
import types
import unittest
from pathlib import Path

import duckdb

os.environ.setdefault("SUNGUR_DATA", tempfile.mkdtemp(prefix="sungur-mem-"))
from app.pipeline import memory_source, memory_stage  # noqa: E402

# One pslist row per line, as `vol -r jsonl` emits it: PID is an integer, ExitTime is null, and the
# System process carries a zeroed CreateTime that must stay off the timeline. Values from the case image.
PSLIST_JSONL = "\n".join([
    '{"PID": 4, "PPID": 0, "ImageFileName": "System", "Threads": 86, "Handles": 573, "SessionId": null, '
    '"Wow64": false, "CreateTime": "1601-01-01T00:00:00+00:00", "ExitTime": null, "__children": []}',
    '{"PID": 420, "PPID": 4, "ImageFileName": "smss.exe", "Threads": 3, "Handles": 30, "SessionId": null, '
    '"Wow64": false, "CreateTime": "2015-08-23T20:27:20+00:00", "ExitTime": null, "__children": []}',
    '',  # vol leaves blank lines; the loader must skip them
    '{"PID": 1108, "PPID": 484, "ImageFileName": "svchost.exe", "Threads": 10, "Handles": 200, "SessionId": 0, '
    '"Wow64": false, "CreateTime": "2015-08-23T20:27:22+00:00", "ExitTime": "2015-08-23T21:00:00+00:00", '
    '"__children": []}',
])

COLS = ["PID", "PPID", "ImageFileName", "Threads", "Handles", "SessionId", "Wow64", "CreateTime", "ExitTime"]
TIMES = ["CreateTime", "ExitTime"]


def fake_ctx(con):
    con.execute("CREATE TABLE timeline(ts TIMESTAMP, ts_desc VARCHAR, node VARCHAR, row_id BIGINT)")
    return types.SimpleNamespace(con=con)


class MemoryDetection(unittest.TestCase):
    def test_is_memory(self):
        for name in ("memdump.mem", "WIN.raw", "/cases/physmem.lime", "host.vmem", "crash.DMP"):
            self.assertTrue(memory_source.is_memory(name), name)
        for name in ("collection.zip", "Security.evtx", "triage.mans", "disk.e01", "report.txt"):
            self.assertFalse(memory_source.is_memory(name), name)


class MemoryLoader(unittest.TestCase):
    def setUp(self):
        self.con = duckdb.connect()
        self.ctx = fake_ctx(self.con)
        self.jsonl = Path(tempfile.mkstemp(suffix=".jsonl")[1])
        self.jsonl.write_text(PSLIST_JSONL)

    def tearDown(self):
        self.con.close()
        self.jsonl.unlink(missing_ok=True)

    def test_rows_and_row_id(self):
        n = memory_stage._load_node(self.ctx, "mem_pslist", self.jsonl, COLS, TIMES)
        self.assertEqual(n, 3)  # the blank line is skipped
        rows = self.con.execute('SELECT row_id, "PID", "ImageFileName" FROM mem_pslist ORDER BY row_id').fetchall()
        self.assertEqual([r[0] for r in rows], [1, 2, 3])          # row_id is assigned
        self.assertEqual(rows[0][1], "4")                          # integer PID stored as text
        self.assertEqual(rows[1][2], "smss.exe")

    def test_time_cast_and_timeline(self):
        memory_stage._load_node(self.ctx, "mem_pslist", self.jsonl, COLS, TIMES)
        # CreateTime is a real TIMESTAMP, not text
        ct = self.con.execute('SELECT typeof("CreateTime") FROM mem_pslist LIMIT 1').fetchone()[0]
        self.assertIn("TIMESTAMP", ct.upper())
        # Timeline holds the two post-2000 CreateTimes + the one real ExitTime; the 1601 zero is dropped.
        descs = self.con.execute("SELECT ts_desc, count(*) FROM timeline GROUP BY 1 ORDER BY 1").fetchall()
        tl = dict(descs)
        self.assertEqual(tl.get("CreateTime · mem_pslist"), 2)
        self.assertEqual(tl.get("ExitTime · mem_pslist"), 1)
        self.assertEqual(self.con.execute("SELECT min(ts) FROM timeline").fetchone()[0].year, 2015)

    def test_empty_file(self):
        empty = Path(tempfile.mkstemp(suffix=".jsonl")[1])
        empty.write_text("\n\n")
        try:
            self.assertEqual(memory_stage._load_node(self.ctx, "mem_x", empty, COLS, TIMES), 0)
            self.assertFalse(self.con.execute(
                "SELECT count(*) FROM information_schema.tables WHERE table_name = 'mem_x'").fetchone()[0])
        finally:
            empty.unlink(missing_ok=True)


if __name__ == "__main__":
    unittest.main()
