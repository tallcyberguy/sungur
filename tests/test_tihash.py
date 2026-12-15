"""Hash candidates and threat intel findings (app/tihash.py) on a small synthetic case: python -m unittest tests.test_tihash"""
import os
import tempfile
import unittest

os.environ["SUNGUR_DATA"] = tempfile.mkdtemp(prefix="sungur-tih-")
from cryptography.fernet import Fernet  # noqa: E402
os.environ["SUNGUR_HX_KEY"] = Fernet.generate_key().decode()
os.environ["SUNGUR_VT_KEY"] = "x" * 64

import duckdb  # noqa: E402

from app import hxstore, store, ti, tihash  # noqa: E402

CID = "c0ffee000001"
BAD = "a" * 32          # md5 of the "malicious" file
BAD_SHA1 = "b" * 40     # its sha1, as Amcache and Linux record it
SYS = "c" * 32
EMPTY_MD5 = "d41d8cd98f00b204e9800998ecf8427e"


def build_case():
    d = store.case_dir(CID)
    d.mkdir(parents=True, exist_ok=True)
    con = duckdb.connect(str(d / "case.duckdb"))
    con.execute('CREATE TABLE nodes(id VARCHAR, "group" VARCHAR, label VARCHAR, "table" VARCHAR)')
    con.execute("INSERT INTO nodes VALUES ('hx_sai_processevent','Execution','Processes','hx_sai_processevent'),"
                "('windows_registry_amcache','Execution','Amcache','p_windows_registry_amcache'),"
                "('linux_exec_hashes','Execution','Exec hashes','l_exec_hashes')")
    con.execute("CREATE TABLE hx_sai_processevent(row_id BIGINT, md5 VARCHAR, processPath VARCHAR)")
    con.execute(f"INSERT INTO hx_sai_processevent VALUES (1,'{SYS}','C:\\Windows\\System32\\svchost.exe'),"
                f"(2,'{BAD.upper()}','C:\\Users\\Public\\x.exe'),(3,'{EMPTY_MD5}','C:\\empty.exe'),(4,'not-a-hash','C:\\y.exe')")
    con.execute("CREATE TABLE p_windows_registry_amcache(row_id BIGINT, file_identifier VARCHAR, full_path VARCHAR)")
    con.execute(f"INSERT INTO p_windows_registry_amcache VALUES (10,'0000{BAD_SHA1}','c:\\users\\bob\\appdata\\x.exe')")
    con.execute("CREATE TABLE l_exec_hashes(row_id BIGINT, path VARCHAR, md5 VARCHAR, sha1 VARCHAR, sha256 VARCHAR)")
    con.execute(f"INSERT INTO l_exec_hashes VALUES (20,'/usr/bin/ls','{'e' * 32}','{'f' * 40}',NULL)")
    con.execute("CREATE TABLE findings(finding_id BIGINT, source VARCHAR, rule_id VARCHAR, rule_title VARCHAR, level VARCHAR,"
                " mitre VARCHAR, ts TIMESTAMP, summary VARCHAR, node VARCHAR, row_id BIGINT, details VARCHAR, author VARCHAR,"
                " rule_group VARCHAR, suppressed BOOLEAN)")
    con.execute("INSERT INTO findings VALUES (1,'chainsaw','','Odd svchost','low','',NULL,'','hx_sai_processevent',1,'','','',FALSE)")
    con.execute('CREATE TABLE conn_endpoints(remote VARCHAR, scope VARCHAR, noise BOOLEAN, events BIGINT, '
                '"First Seen" TIMESTAMP, "Last Seen" TIMESTAMP)')
    con.execute("INSERT INTO conn_endpoints VALUES ('45.33.1.1','public',FALSE,12,'2026-12-01 08:00:00','2026-12-01 09:00:00')")
    con.execute("CREATE TABLE tl(ts TIMESTAMP, node VARCHAR, row_id BIGINT)")
    con.execute("INSERT INTO tl VALUES ('2026-12-01 10:00:00','hx_sai_processevent',2),('2026-12-01 09:00:00','windows_registry_amcache',10)")
    con.close()


class TIHash(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        store.init()
        hxstore.init()
        ti.init()
        build_case()
        with store.db() as c:
            c.execute("INSERT INTO cases(id, name, host, status) VALUES (?, ?, ?, ?)", (CID, "lab", "WS-01", "done"))
            c.execute("INSERT INTO hx_alerts(tenant_id, alert_id, title, reported_at, raw) VALUES ('t1', 7, 'Bad file', "
                      "'2026-12-02T00:00:00Z', ?)", ('{"event_values": {"fileWriteEvent/md5": "%s", "x": "10.0.0.5"}}' % BAD.upper(),))

    def setUp(self):
        with store.db() as c:
            c.execute("DELETE FROM ti_cache")
        tihash._memo.clear()

    def test_candidates_ranked_and_cleaned(self):
        c = tihash.candidates(CID, store.case_db(CID))
        vals = [x["value"] for x in c]
        self.assertEqual(vals[0], SYS)                       # tier 0: already has a finding
        self.assertEqual(vals[1], BAD)                       # tier 1, unusual folder, lower-cased
        self.assertIn(BAD_SHA1, vals)                        # Amcache "0000" + sha1
        self.assertNotIn(EMPTY_MD5, vals)                    # empty-file hash dropped
        self.assertNotIn("not-a-hash", vals)
        self.assertIn("f" * 40, vals)                        # Linux: sha1 preferred...
        self.assertIn("e" * 32, vals)                        # ...but md5 kept too (VT knows either)

    def test_malicious_hash_becomes_findings_on_every_alias(self):
        self.assertEqual(tihash.finding_rows(CID, store.case_db(CID)), [])
        ti.cache_put(BAD, "virustotal", "hash", "found", ti.vt_file({"data": {"attributes": {
            "md5": BAD, "sha1": BAD_SHA1, "sha256": "9" * 64, "meaningful_name": "x.exe",
            "last_analysis_stats": {"malicious": 20, "undetected": 50},
            "popular_threat_classification": {"suggested_threat_label": "trojan.test"}}}}))
        rows = tihash.finding_rows(CID, store.case_db(CID))
        got = {(r["node"], r["row_id"]) for r in rows}
        self.assertEqual(got, {("hx_sai_processevent", 2), ("windows_registry_amcache", 10)})  # md5 row and sha1 row
        r = next(r for r in rows if r["node"] == "hx_sai_processevent")
        self.assertEqual((r["level"], r["source"]), ("critical", "threatintel"))
        self.assertEqual(str(r["ts"]), "2026-12-01 10:00:00")
        self.assertIn("trojan.test", r["summary"])
        self.assertTrue(all(x["finding_id"] < 0 for x in rows))

    def test_suspicious_hash_is_not_a_finding(self):
        ti.cache_put(BAD, "virustotal", "hash", "found", ti.vt_file({"data": {"attributes": {
            "md5": BAD, "last_analysis_stats": {"malicious": 3, "undetected": 60}}}}))
        self.assertEqual(tihash.finding_rows(CID, store.case_db(CID)), [])

    def test_level_high_below_15_engines(self):
        ti.cache_put(BAD, "virustotal", "hash", "found", ti.vt_file({"data": {"attributes": {
            "md5": BAD, "last_analysis_stats": {"malicious": 8, "undetected": 60}}}}))
        rows = tihash.finding_rows(CID, store.case_db(CID))
        self.assertEqual({r["level"] for r in rows}, {"high"})


    def test_seen_in_sungur(self):
        d = tihash.seen("45.33.1.1")
        self.assertEqual([(c["id"], c["what"]) for c in d["cases"]], [(CID, "12 connection events")])
        d = tihash.seen(BAD)
        self.assertEqual(d["cases"][0]["id"], CID)
        self.assertEqual(d["alerts"]["total"], 1)          # the alert holds the upper-case form: still found
        # a sha1 alias from VirusTotal is searched too
        ti.cache_put(BAD, "virustotal", "hash", "found", ti.vt_file({"data": {"attributes": {"md5": BAD, "sha1": BAD_SHA1}}}))
        self.assertIn(BAD_SHA1, tihash.seen(BAD)["aliases"])
        self.assertEqual(tihash.seen("8.8.8.8")["cases"], [])
        with self.assertRaises(ValueError):
            tihash.seen("evil.example")

    def test_alert_indicators_and_worst_verdict(self):
        inds = ti.indicators_in({"a": {"b": [BAD.upper(), "10.0.0.5", "45.33.1.1", EMPTY_MD5, "text"]}})
        self.assertEqual(inds, {BAD: "hash", "45.33.1.1": "ip"})    # private IP and empty-file hash left out
        self.assertIsNone(ti.worst_cached(inds))
        ti.cache_put(BAD, "virustotal", "hash", "found", ti.vt_file({"data": {"attributes": {
            "md5": BAD, "last_analysis_stats": {"malicious": 30, "undetected": 40}}}}))
        w = ti.worst_cached(inds)
        self.assertEqual((w["value"], w["verdict"]), (BAD, "malicious"))


if __name__ == "__main__":
    unittest.main()
