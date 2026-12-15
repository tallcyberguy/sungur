"""Threat intel core (app/ti.py) without network: python -m unittest tests.test_ti  (run inside the image).

Responses below follow the VirusTotal v3 and AbuseIPDB v2 shapes (trimmed)."""
import os
import tempfile
import unittest

os.environ["SUNGUR_DATA"] = tempfile.mkdtemp(prefix="sungur-ti-")
from cryptography.fernet import Fernet  # noqa: E402
os.environ["SUNGUR_HX_KEY"] = Fernet.generate_key().decode()  # throwaway key for this run
os.environ["SUNGUR_VT_KEY"] = "x" * 64
os.environ["SUNGUR_ABUSEIPDB_KEY"] = "y" * 80

from app import hxstore, store, ti  # noqa: E402

VT_IP = {"data": {"attributes": {"asn": 14061, "as_owner": "DIGITALOCEAN-ASN", "country": "NL", "reputation": -12,
                                 "last_analysis_stats": {"malicious": 12, "suspicious": 1, "harmless": 60, "undetected": 20},
                                 "tags": [], "last_analysis_date": 1765000000, "network": "203.0.113.0/24"}}}
VT_IP_CLEAN = {"data": {"attributes": {"as_owner": "GOOGLE", "country": "US",
                                       "last_analysis_stats": {"malicious": 0, "suspicious": 0, "harmless": 70, "undetected": 23}}}}
VT_RES = {"data": [{"attributes": {"host_name": "c2.bad.example", "date": 1764000000}}]}
VT_FILE = {"data": {"attributes": {"sha256": "a" * 64, "sha1": "b" * 40, "md5": "c" * 32, "meaningful_name": "loader.exe",
                                   "names": ["loader.exe"], "type_description": "Win32 EXE", "size": 1234,
                                   "last_analysis_stats": {"malicious": 41, "suspicious": 0, "undetected": 30},
                                   "popular_threat_classification": {"suggested_threat_label": "trojan.cobaltstrike/beacon"}}}}
ABUSE = {"data": {"ipAddress": "203.0.113.7", "isPublic": True, "abuseConfidenceScore": 88, "countryCode": "NL",
                  "isp": "DigitalOcean", "domain": "digitalocean.com", "usageType": "Data Center/Web Hosting/Transit",
                  "isTor": False, "isWhitelisted": False, "totalReports": 57, "numDistinctUsers": 19,
                  "lastReportedAt": "2026-12-14T10:00:00+00:00"}}
ABUSE_CLEAN = {"data": {"ipAddress": "8.8.8.8", "abuseConfidenceScore": 0, "totalReports": 0, "isp": "Google LLC"}}


class FakeNet:
    def __init__(self):
        self.calls = []
        self.answers = {}

    def __call__(self, url, headers, params=None, timeout=30):
        self.calls.append(url)
        for frag, ans in self.answers.items():
            if frag in url:
                return ans
        return {"error": "not_found", "status": 404}


class TI(unittest.TestCase):
    def setUp(self):
        store.init()
        hxstore.init()
        ti.init()
        with store.db() as c:
            for t in ("ti_cache", "ti_calls", "ti_settings", "ti_jobs", "ti_queue"):
                c.execute(f"DELETE FROM {t}")
        self.net = FakeNet()
        ti._get = self.net

    def test_guard(self):
        for bad in ["10.1.2.3", "192.168.0.1", "172.16.5.5", "127.0.0.1", "169.254.1.1", "100.64.0.1", "224.0.0.1",
                    "0.0.0.0", "::1", "fe80::1", "fd00::1", "evil.example", "1.2.3", ""]:
            self.assertIsNotNone(ti.allowed(bad)[1], bad)
        for ok in ["8.8.8.8", "45.33.32.156", "2001:4860:4860::8888", "a" * 64, "B" * 40, "c" * 32]:
            self.assertIsNone(ti.allowed(ok)[1], ok)
        with self.assertRaises(ValueError):
            ti.lookup("10.0.0.5")
        self.assertEqual(self.net.calls, [])

    def test_ip_malicious_and_normalised(self):
        self.net.answers = {"ip_addresses/45.33.32.156/resolutions": VT_RES, "ip_addresses/45.33.32.156": VT_IP, "abuseipdb": ABUSE}
        r = ti.lookup("45.33.32.156", detail=True, user="t")
        self.assertEqual(r["verdict"], "malicious")
        self.assertEqual(r["confidence"], "HIGH")
        vt = next(s for s in r["sources"] if s["source"] == "virustotal")
        self.assertEqual(vt["detection_rate"], "12/93")
        self.assertEqual(vt["resolutions"][0]["hostname"], "c2.bad.example")
        ab = next(s for s in r["sources"] if s["source"] == "abuseipdb")
        self.assertEqual((ab["abuse_confidence_score"], ab["total_reports"], ab["usage_type"]), (88, 57, "Data Center/Web Hosting/Transit"))
        c = ti.compact("45.33.32.156", "ip", ti.cached_many(["45.33.32.156"])["45.33.32.156"])
        self.assertEqual((c["verdict"], c["vt"], c["abuse"]), ("malicious", "12/93", 88))

    def test_clean_ip_is_not_suspicious(self):
        # AbuseIPDB answers for every public IP; that alone must not flag it
        self.net.answers = {"ip_addresses/8.8.8.8": VT_IP_CLEAN, "abuseipdb": ABUSE_CLEAN}
        self.assertEqual(ti.lookup("8.8.8.8")["verdict"], "clean_or_unknown")

    def test_allowlisted_resolver_with_bogus_reports_is_clean(self):
        self.net.answers = {"ip_addresses/8.8.8.8": VT_IP_CLEAN, "abuseipdb": {"data": {"abuseConfidenceScore": 0, "totalReports": 256, "isWhitelisted": True}}}
        self.assertEqual(ti.lookup("8.8.8.8")["verdict"], "clean_or_unknown")

    def test_clean_with_a_missing_source_is_low_confidence(self):
        self.net.answers = {"ip_addresses/": {"error": "timeout"}, "abuseipdb": ABUSE_CLEAN}
        r = ti.lookup("9.9.9.9")
        self.assertEqual((r["verdict"], r["confidence"]), ("clean_or_unknown", "LOW"))

    def test_cache_hit_makes_no_call(self):
        self.net.answers = {"ip_addresses/8.8.8.8": VT_IP_CLEAN, "abuseipdb": ABUSE_CLEAN}
        ti.lookup("8.8.8.8")
        n = len(self.net.calls)
        ti.lookup("8.8.8.8")
        self.assertEqual(len(self.net.calls), n)

    def test_not_found_is_cached_errors_are_not(self):
        self.net.answers = {"files/": {"error": "not_found", "status": 404}}
        self.assertEqual(ti.lookup("d" * 64)["verdict"], "clean_or_unknown")
        self.assertIsNotNone(ti.cache_get("d" * 64, "virustotal"))
        self.net.answers = {"files/": {"error": "timeout"}}
        ti.lookup("e" * 64)
        self.assertIsNone(ti.cache_get("e" * 64, "virustotal"))

    def test_hash_malicious(self):
        self.net.answers = {"files/": VT_FILE}
        r = ti.lookup("A" * 64)
        self.assertEqual(r["value"], "a" * 64)
        self.assertEqual((r["verdict"], r["confidence"]), ("malicious", "HIGH"))
        self.assertEqual(r["summary"]["malware_family"], "trojan.cobaltstrike/beacon")

    def test_rate_limit_per_minute_and_day(self):
        for _ in range(4):
            self.assertEqual(ti.reserve("virustotal"), 0)
        self.assertGreater(ti.reserve("virustotal"), 0)            # 5th in the same minute waits
        with store.db() as c:                                       # age the calls: minute window clears
            c.execute("UPDATE ti_calls SET ts = ts - 61")
        self.assertEqual(ti.reserve("virustotal"), 0)
        ti.set_limit("virustotal", "per_day", 5)                    # 5 calls booked today: the day is used up
        self.assertEqual(ti.reserve("virustotal"), -1)

    def test_bulk_leaves_room_for_clicks(self):
        self.assertEqual(ti.reserve("virustotal", bulk=True), 0)
        self.assertEqual(ti.reserve("virustotal", bulk=True), 0)
        self.assertEqual(ti.reserve("virustotal", bulk=True), 0)
        self.assertGreater(ti.reserve("virustotal", bulk=True), 0)  # bulk stops at 3 of 4
        self.assertEqual(ti.reserve("virustotal"), 0)               # a click still gets the 4th

    def test_remote_429_backs_off(self):
        self.net.answers = {"ip_addresses/": {"error": "rate_limited", "status": 429}, "abuseipdb": ABUSE_CLEAN}
        ti.lookup("1.1.1.1")
        self.assertGreater(ti.reserve("virustotal"), 0)

    def test_bulk_job_runs_within_limits(self):
        self.net.answers = {"ip_addresses/": VT_IP_CLEAN, "abuseipdb": ABUSE_CLEAN}
        ips = [f"45.33.{i}.1" for i in range(6)]
        jid = ti.new_job("case1", "ip", ips, "analyst1")
        for _ in range(20):
            if ti.work_once() and ti.get_job(jid)["done"] < 6:
                with store.db() as c:   # fast-forward the minute window instead of sleeping
                    c.execute("UPDATE ti_calls SET ts = ts - 61")
            if ti.get_job(jid)["state"] == "done":
                break
        j = ti.get_job(jid)
        self.assertEqual((j["state"], j["done"]), ("done", 6))
        vt_calls = [u for u in self.net.calls if "virustotal" in u]
        self.assertEqual(len(vt_calls), 6)  # one VT call per IP in bulk (no passive DNS)

    def test_bulk_network_error_waits_instead_of_spinning(self):
        self.net.answers = {"ip_addresses/": {"error": "timed out"}, "abuseipdb": {"error": "timed out"}}
        jid = ti.new_job("case2", "ip", ["45.33.9.9"], "analyst1")
        self.assertGreaterEqual(ti.work_once(), 60)
        self.assertIn("retrying", ti.get_job(jid)["message"])
        self.assertEqual(ti.get_job(jid)["state"], "running")

    def test_failed_refresh_keeps_last_answer(self):
        self.net.answers = {"ip_addresses/8.8.8.8": VT_IP_CLEAN, "abuseipdb": ABUSE_CLEAN}
        ti.lookup("8.8.8.8")
        self.net.answers = {"ip_addresses/": {"error": "unauthorized", "status": 401}, "abuseipdb": {"error": "timeout"}}
        r = ti.lookup("8.8.8.8", refresh=True)
        self.assertEqual(r["verdict"], "clean_or_unknown")
        self.assertTrue(all("refresh failed" in s["_note"] for s in r["sources"]))

    def test_refused_key_pauses_job_with_reason(self):
        self.net.answers = {"ip_addresses/": {"error": "unauthorized", "status": 401}, "abuseipdb": ABUSE_CLEAN}
        jid = ti.new_job("case3", "ip", ["45.33.7.7", "45.33.7.8"], "analyst1")
        ti.work_once()
        self.assertIn("virustotal", ti.get_job(jid)["message"])
        n = len(self.net.calls)
        ti.work_once()                                   # paused: no new VirusTotal calls
        self.assertFalse([u for u in self.net.calls[n:] if "virustotal" in u])
        self.assertIn("paused until", ti.get_job(jid)["message"])
        ti.set_key("virustotal", "n" * 64)               # a new key lifts the pause
        self.assertEqual(ti._paused_until("virustotal"), 0)

    def test_keys_from_settings_override_env_and_stay_encrypted(self):
        ti.set_key("virustotal", "z" * 64)
        self.assertEqual(ti.api_key("virustotal"), "z" * 64)
        with store.db() as c:
            raw = c.execute("SELECT value FROM ti_settings WHERE key='key:virustotal'").fetchone()[0]
        self.assertNotIn("z" * 64, raw)
        self.assertEqual(ti.status()["sources"]["virustotal"]["origin"], "settings")
        ti.set_key("virustotal", "")
        self.assertEqual(ti.status()["sources"]["virustotal"]["origin"], ".env")


if __name__ == "__main__":
    unittest.main()
