"""Web server access-log rules (nodes apache_access_log_entry, iis_log_line).
python -m unittest tests.test_web_logs"""
import os
import tempfile
import types
import unittest

import duckdb

os.environ.setdefault("SUNGUR_DATA", tempfile.mkdtemp(prefix="sungur-web-"))
from app.pipeline import detect  # noqa: E402

TS = "TIMESTAMP '2015-09-03 07:16:13'"

# Apache rows: (ip, request line, user agent). Request lines are taken from the Ali Hadi web-shell case.
APACHE = [
    ("192.168.56.102", "GET /dvwa/hackable/uploads/phpshell.php?cmd=dir HTTP/1.1", "Mozilla/5.0 Iceweasel/38.2.0"),   # shell + cmd
    ("192.168.56.102", "GET /dvwa/c99.php?act=cmd HTTP/1.1", "Mozilla/5.0"),                                          # shell + cmd
    ("192.168.56.102", "GET /dvwa/vulnerabilities/sqli/?id=a' union select NULL, version() --&Submit=Submit HTTP/1.1", "Mozilla/5.0"),  # sqli
    ("192.168.56.102", "GET /dvwa/vulnerabilities/sqli/?id=2 HTTP/1.1", "sqlmap/1.0-dev-nongit-20150902 (http://sqlmap.org)"),          # scanner UA
    ("192.168.56.102", "GET /dvwa/vulnerabilities/fi/?page=../../../../../../windows/system32/drivers/etc/hosts HTTP/1.1", "Mozilla/5.0"),  # traversal
    ("192.168.56.102", "GET /dvwa/vulnerabilities/exec/?ip=192.168.56.102%26%26+net+user+hacker+hacker+/add HTTP/1.1", "Mozilla/5.0"),      # cmd injection (GET form)
    ("10.20.0.9", "GET /dvwa/login.php HTTP/1.1", "Mozilla/4.0 (compatible; MSIE 7.0)"),                              # benign
]

# IIS rows: (source_ip, method, uri_stem, uri_query, status, user agent).
IIS = [
    ("192.168.56.102", "GET", "/uploads/phpshell.php", "cmd=dir", "200", "Mozilla/5.0"),                             # shell + cmd
    ("192.168.56.102", "GET", "/app/page.aspx", "id=1%20union%20select%201,2--", "500", "Mozilla/5.0"),             # sqli
    ("192.168.56.102", "GET", "/default.aspx", "-", "404", "Nikto/2.1.6"),                                           # scanner UA
    ("192.168.56.102", "GET", "/scripts/..%2f..%2fwinnt/system32/cmd.exe", "/c+dir", "200", "Mozilla/5.0"),          # traversal
    ("192.168.56.1", "GET", "/index.html", "-", "200", "Mozilla/5.0"),                                               # benign
]


def build(con):
    con.execute('CREATE TABLE p_apache_access_log_entry ("row_id" BIGINT, "Recorded Time" TIMESTAMP, '
                'ip_address VARCHAR, http_request VARCHAR, http_request_user_agent VARCHAR)')
    for i, (ip, req, ua) in enumerate(APACHE):
        con.execute("INSERT INTO p_apache_access_log_entry VALUES (?, " + TS + ", ?, ?, ?)", [i, ip, req, ua])
    con.execute('CREATE TABLE p_iis_log_line ("row_id" BIGINT, "Content Modification Time" TIMESTAMP, '
                'source_ip VARCHAR, http_method VARCHAR, requested_uri_stem VARCHAR, cs_uri_query VARCHAR, '
                'http_status VARCHAR, user_agent VARCHAR)')
    for i, (ip, m, stem, q, st, ua) in enumerate(IIS):
        con.execute("INSERT INTO p_iis_log_line VALUES (?, " + TS + ", ?, ?, ?, ?, ?, ?)", [i, ip, m, stem, q, st, ua])


def run_rules(con):
    """{rule id: [summaries]} for the web.yaml rules against both nodes."""
    out = {}
    col = types.SimpleNamespace(add=lambda *a, **k: out.setdefault(k["rule_id"], []).append(k["summary"]))
    log = []
    ctx = types.SimpleNamespace(
        con=con,
        nodes=[{"id": "apache_access_log_entry", "table": "p_apache_access_log_entry", "status": "ok"},
               {"id": "iis_log_line", "table": "p_iis_log_line", "status": "ok"}],
        log=lambda m, **k: log.append(m), add_run=lambda *a, **k: None)
    detect.own_rules(ctx, col)
    assert not log, log   # every web rule must be valid SQL against these columns
    return out


class WebLogRules(unittest.TestCase):
    def setUp(self):
        self.con = duckdb.connect()
        build(self.con)
        self.out = run_rules(self.con)

    def counts(self):
        return {k: len(v) for k, v in self.out.items()}

    def test_apache_hits(self):
        c = self.counts()
        self.assertEqual(c.get("tv-web-shell-apache"), 2)          # phpshell.php, c99.php
        self.assertEqual(c.get("tv-web-cmd-injection-apache"), 3)  # cmd=, act=cmd, &&net user
        self.assertEqual(c.get("tv-web-sqli-apache"), 1)
        self.assertEqual(c.get("tv-web-scanner-ua-apache"), 1)
        self.assertEqual(c.get("tv-web-traversal-apache"), 1)

    def test_iis_hits(self):
        c = self.counts()
        self.assertEqual(c.get("tv-web-shell-iis"), 1)
        self.assertEqual(c.get("tv-web-cmd-injection-iis"), 1)
        self.assertEqual(c.get("tv-web-sqli-iis"), 1)
        self.assertEqual(c.get("tv-web-scanner-ua-iis"), 1)
        self.assertEqual(c.get("tv-web-traversal-iis"), 1)

    def test_benign_rows_are_quiet(self):
        # The last Apache row (10.20.0.9 /dvwa/login.php) and IIS row (/index.html) must not appear in any summary.
        all_summaries = [s for v in self.out.values() for s in v]
        self.assertFalse(any("10.20.0.9" in s for s in all_summaries))
        self.assertFalse(any("/index.html" in s for s in all_summaries))

    def test_summaries_carry_the_request(self):
        self.assertTrue(any("phpshell.php" in s for s in self.out["tv-web-shell-apache"]))
        self.assertTrue(any("phpshell.php" in s for s in self.out["tv-web-shell-iis"]))


if __name__ == "__main__":
    unittest.main()
