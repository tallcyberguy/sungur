"""Memory-image source: detection and the Volatility JSONL loader (no Volatility run needed).
python -m unittest tests.test_memory"""
import os
import tempfile
import types
import unittest
from pathlib import Path

import duckdb

os.environ.setdefault("SUNGUR_DATA", tempfile.mkdtemp(prefix="sungur-mem-"))
from app.pipeline import detect, memory_source, memory_stage  # noqa: E402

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


def build_rule_tables(con):
    """Crafted mem_* rows: one or two that should fire each rule, plus benign rows that must stay quiet."""
    con.execute('CREATE TABLE mem_malfind(row_id BIGINT, "PID" VARCHAR, "Process" VARCHAR, "Protection" VARCHAR, "Tag" VARCHAR)')
    con.executemany("INSERT INTO mem_malfind VALUES (?,?,?,?,?)", [
        (1, "860", "svchost.exe", "PAGE_EXECUTE_READWRITE", "VadS"),   # RWX -> hit
        (2, "1000", "explorer.exe", "PAGE_READWRITE", "VadS")])        # no execute -> quiet

    con.execute('CREATE TABLE mem_pslist(row_id BIGINT, "PID" VARCHAR, "PPID" VARCHAR, "ImageFileName" VARCHAR, "CreateTime" TIMESTAMP)')
    con.executemany("INSERT INTO mem_pslist VALUES (?,?,?,?, TIMESTAMP '2015-08-23 20:27:20')", [
        (1, "500", "4", "services.exe"),
        (2, "400", "380", "wininit.exe"),
        (3, "860", "500", "svchost.exe"),    # parent is services.exe -> quiet
        (4, "1337", "1", "svchost.exe"),     # parent not services.exe -> hit
        (5, "600", "400", "lsass.exe"),      # parent is wininit.exe -> quiet
        (6, "6666", "1", "lsass.exe")])      # parent not wininit.exe -> hit

    con.execute('CREATE TABLE mem_pstree(row_id BIGINT, "PID" VARCHAR, "ImageFileName" VARCHAR, "Path" VARCHAR, "CreateTime" TIMESTAMP)')
    con.executemany("INSERT INTO mem_pstree VALUES (?,?,?,?, TIMESTAMP '2015-08-23 20:27:20')", [
        (1, "420", "smss.exe", r"\SystemRoot\System32\smss.exe"),   # SystemRoot allowed -> quiet
        (2, "600", "lsass.exe", r"C:\Windows\System32\lsass.exe"),  # under Windows -> quiet
        (3, "6666", "lsass.exe", r"C:\Temp\lsass.exe"),             # core proc off-path -> system-proc + temp
        (4, "7000", "evil.exe", r"C:\Users\Public\evil.exe"),       # user-writable -> temp path only
        (5, "1200", "httpd.exe", r"c:\xampp\apache\bin\httpd.exe")])  # not a core proc, normal app -> quiet

    con.execute('CREATE TABLE mem_svcscan(row_id BIGINT, "Name" VARCHAR, "Binary" VARCHAR)')
    con.executemany("INSERT INTO mem_svcscan VALUES (?,?,?)", [
        (1, "BITS", r"C:\Windows\system32\svchost.exe -k netsvcs"),  # quiet
        (2, "Evil", r"C:\Temp\evil.exe")])                           # temp path -> hit

    con.execute('CREATE TABLE mem_netscan(row_id BIGINT, "Proto" VARCHAR, "LocalAddr" VARCHAR, "LocalPort" VARCHAR, '
                '"ForeignAddr" VARCHAR, "ForeignPort" VARCHAR, "State" VARCHAR, "PID" VARCHAR, "Created" TIMESTAMP)')
    con.executemany("INSERT INTO mem_netscan VALUES (?,?,?,?,?,?,?,?, TIMESTAMP '2015-08-23 20:30:00')", [
        (1, "TCPv4", "192.168.56.102", "445", "192.168.56.1", "50000", "ESTABLISHED", "4"),   # private -> quiet
        (2, "TCPv4", "192.168.56.102", "49200", "93.184.216.34", "443", "ESTABLISHED", "1337"),  # public -> hit
        (3, "TCPv4", "0.0.0.0", "80", "*", "0", "LISTENING", "900")])                         # listener -> quiet

    con.execute('CREATE TABLE mem_cmdline(row_id BIGINT, "PID" VARCHAR, "Process" VARCHAR, "Args" VARCHAR)')
    con.executemany("INSERT INTO mem_cmdline VALUES (?,?,?,?)", [
        (1, "1337", "powershell.exe", "powershell -nop -w hidden -enc ZQBjAGgAbwA="),         # -> hit
        (2, "500", "svchost.exe", r"C:\Windows\system32\svchost.exe -k netsvcs")])            # quiet

    # Volatility malware plugins: hollowprocesses/suspicious_threads/svcdiff emit only suspicious rows
    # (any row -> finding); ghosting and ldrmodules list all rows and are filtered by the rule.
    con.execute('CREATE TABLE mem_hollowprocesses(row_id BIGINT, "PID" VARCHAR, "Process" VARCHAR, "Notes" VARCHAR)')
    con.execute("INSERT INTO mem_hollowprocesses VALUES (1, '1337', 'svchost.exe', 'Non-file backed executable region')")

    con.execute('CREATE TABLE mem_suspicious_threads(row_id BIGINT, "PID" VARCHAR, "Process" VARCHAR, "TID" VARCHAR, "Note" VARCHAR)')
    con.execute("INSERT INTO mem_suspicious_threads VALUES (1, '1108', 'httpd.exe', '4044', 'Thread start address in a private VAD')")

    con.execute('CREATE TABLE mem_processghosting(row_id BIGINT, "PID" VARCHAR, "Process" VARCHAR, "Path" VARCHAR, "DeletePending" VARCHAR, "DeleteOnClose" VARCHAR)')
    con.executemany("INSERT INTO mem_processghosting VALUES (?,?,?,?,?,?)", [
        (1, "2000", "evil.exe", r"C:\Temp\evil.exe", "True", "False"),   # delete-pending -> hit
        (2, "500", "services.exe", r"C:\Windows\system32\services.exe", "False", "False")])  # quiet

    con.execute('CREATE TABLE mem_ldrmodules(row_id BIGINT, "Pid" VARCHAR, "Process" VARCHAR, "Base" VARCHAR, "InLoad" VARCHAR, "InInit" VARCHAR, "InMem" VARCHAR, "MappedPath" VARCHAR)')
    con.executemany("INSERT INTO mem_ldrmodules VALUES (?,?,?,?,?,?,?,?)", [
        (1, "1337", "svchost.exe", "0x400000", "False", "False", "True", ""),           # unlinked -> hit
        (2, "860", "svchost.exe", "0x76000000", "True", "True", "True", r"C:\Windows\System32\ntdll.dll")])  # quiet

    con.execute('CREATE TABLE mem_svcdiff(row_id BIGINT, "PID" VARCHAR, "Name" VARCHAR, "Binary" VARCHAR, "Binary (Registry)" VARCHAR)')
    con.execute("INSERT INTO mem_svcdiff VALUES (1, '4', 'RootkitSvc', NULL, 'C:\\Temp\\rk.sys')")  # hidden -> hit


MEM_NODES = [{"id": n, "table": n, "status": "ok"} for n in
             ("mem_malfind", "mem_pslist", "mem_pstree", "mem_svcscan", "mem_netscan", "mem_cmdline",
              "mem_hollowprocesses", "mem_suspicious_threads", "mem_processghosting", "mem_ldrmodules", "mem_svcdiff")]


def run_rules(con):
    """{rule id: [summaries]} for the memory.yaml rules against the crafted tables."""
    out = {}
    log = []
    col = types.SimpleNamespace(add=lambda *a, **k: out.setdefault(k["rule_id"], []).append(k["summary"]))
    ctx = types.SimpleNamespace(con=con, nodes=MEM_NODES, stage="detect",
                                log=lambda m, **k: log.append(m), add_run=lambda *a, **k: None)
    detect.own_rules(ctx, col)
    assert not log, log   # every memory rule must be valid SQL against these columns
    return out


class RuleCoverage(unittest.TestCase):
    def setUp(self):
        self.con = duckdb.connect()
        build_rule_tables(self.con)
        self.counts = {k: len(v) for k, v in run_rules(self.con).items()}

    def tearDown(self):
        self.con.close()

    def test_hit_counts(self):
        self.assertEqual(self.counts.get("tv-mem-malfind-rwx"), 1)
        self.assertEqual(self.counts.get("tv-mem-svchost-masquerade"), 1)
        self.assertEqual(self.counts.get("tv-mem-lsass-masquerade"), 1)
        self.assertEqual(self.counts.get("tv-mem-system-proc-path"), 1)
        self.assertEqual(self.counts.get("tv-mem-exec-suspect-path"), 2)   # C:\Temp lsass + C:\Users\Public evil
        self.assertEqual(self.counts.get("tv-mem-service-suspect-path"), 1)
        self.assertEqual(self.counts.get("tv-mem-ext-connection"), 1)
        self.assertEqual(self.counts.get("tv-mem-offensive-cmdline"), 1)

    def test_malware_plugin_hits(self):
        self.assertEqual(self.counts.get("tv-mem-hollow-process"), 1)
        self.assertEqual(self.counts.get("tv-mem-suspicious-thread"), 1)
        self.assertEqual(self.counts.get("tv-mem-process-ghosting"), 1)   # delete-pending only
        self.assertEqual(self.counts.get("tv-mem-unlinked-module"), 1)    # all-three-unlinked only
        self.assertEqual(self.counts.get("tv-mem-hidden-service"), 1)


if __name__ == "__main__":
    unittest.main()
