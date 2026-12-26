"""Logons and remote access: one page at a time. python -m unittest tests.test_connections"""
from . import test_combined  # first: it sets the data folder that app reads when it is imported

from app import main


class Logons(test_combined.Base):
    def setUp(self):
        super().setUp()
        con = self.con(self.a)
        # 450 sources with one logon each, all with the same count, plus one busy source and two rows that never show
        con.execute("""CREATE OR REPLACE TABLE conn_events AS
            SELECT TIMESTAMP '2026-12-10 10:00:00' + INTERVAL (i) SECOND AS "Event Time", 'in' AS direction, 'RDP' AS service,
                   'success' AS result, concat('10.0.', i // 250, '.', i % 250) AS remote, 'private' AS scope,
                   concat('user', i % 3) AS account, 'masstin:4624' AS source, '' AS detail
            FROM range(450) r(i)
            UNION ALL SELECT TIMESTAMP '2026-12-10 09:00:00', 'in', 'RDP', 'failed', '10.9.9.9', 'private', 'admin', 'masstin:4625', ''
            FROM range(7)
            UNION ALL SELECT TIMESTAMP '2026-12-10 09:00:00', 'in', 'RDP', 'logoff', '10.8.8.8', 'private', 'admin', 'masstin:4634', ''
            UNION ALL SELECT TIMESTAMP '2026-12-10 09:00:00', 'out', 'HTTPS', NULL, '10.7.7.7', 'private', NULL, 'hx:ipv4', ''""")
        con.close()

    def page(self, **kw): return main.conn_logons(self.a, **kw)

    def test_pages_hold_every_row_once(self):
        pages = [self.page(offset=o) for o in (0, 200, 400)]
        self.assertEqual([(len(p["rows"]), p["total"]) for p in pages], [(200, 451), (200, 451), (51, 451)])
        seen = [r["remote"] for p in pages for r in p["rows"]]
        self.assertEqual(len(set(seen)), 451)
        self.assertFalse({"10.8.8.8", "10.7.7.7"} & set(seen))  # a logoff, and not a logon source
        self.assertEqual((seen[0], pages[0]["rows"][0]["count"]), ("10.9.9.9", 7))  # the busiest first
        self.assertEqual(self.page(offset=200), pages[1])       # the same page again

    def test_the_search_covers_all_pages(self):
        d = self.page(q="10.0.1.199")  # on the last page without a search
        self.assertEqual((d["total"], [r["remote"] for r in d["rows"]]), (1, ["10.0.1.199"]))
        self.assertEqual(self.page(q="nobody"), {"total": 0, "rows": []})

    def test_limits(self):
        self.assertEqual(self.page(offset=1000), {"total": 451, "rows": []})
        self.assertEqual(len(self.page(limit=100000)["rows"]), 451)
        self.assertEqual(len(self.page(limit=0, offset=-5)["rows"]), 1)
