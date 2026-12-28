"""Logons and remote access: one page at a time. python -m unittest tests.test_connections"""
import unittest

import duckdb

from . import test_combined  # first: it sets the data folder that app reads when it is imported

from app import main
from app.pipeline import connections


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


class HxDirection(unittest.TestCase):
    """ipv4NetworkEvent has no direction: it comes from the ports, and from the list of listening ports."""
    def rows(self, events, ports):
        con = duckdb.connect()
        con.execute("""CREATE TABLE hx_sai_ipv4networkevent(row_id INT, timestamp VARCHAR, protocol VARCHAR, localIP VARCHAR,
            localPort VARCHAR, remoteIP VARCHAR, remotePort VARCHAR, username VARCHAR, process VARCHAR, processPath VARCHAR)""")
        con.execute("""CREATE TABLE hx_ports_portitem(row_id INT, state VARCHAR, protocol VARCHAR, localIP VARCHAR, localPort VARCHAR,
            remoteIP VARCHAR, remotePort VARCHAR, path VARCHAR, process VARCHAR, pid VARCHAR)""")
        for lp, rp in events:
            con.execute("INSERT INTO hx_sai_ipv4networkevent VALUES (1, '2026-12-10 10:00:00', 'TCP', '10.0.0.5', ?, '10.0.0.9', ?, '', 'a', '')", [lp, rp])
        for state, lp, *remote in ports or []:
            con.execute("INSERT INTO hx_ports_portitem VALUES (1, ?, 'TCP', '0.0.0.0', ?, ?, '0', '', 'a', '4')", [state, lp, *(remote or ["0.0.0.0"])])
        tabs = {"hx_sai_ipv4networkevent": "hx_sai_ipv4networkevent"} | ({"hx_ports_portitem": "hx_ports_portitem"} if ports else {})
        self.peers = [r[6] for r in con.execute(connections.hx_events(tabs)[-1]).fetchall()]
        return [[r[1:3] for r in con.execute(q).fetchall()] for q in connections.hx_events(tabs)]

    def test_a_listening_port_is_inbound_from_a_linux_client(self):
        events = [("10050", "45598"), ("10050", "60998"), ("50788", "10051"), ("49700", "443"), ("0", "0")]
        net, ports = self.rows(events, [("LISTENING", "10050"), ("LISTENING", "49700")])
        self.assertEqual(net, [("in", "tcp/10050"), ("in", "tcp/10050"), ("out", "tcp/10051"), ("out", "HTTPS"), ("out", "tcp/0")])
        self.assertEqual(ports, [("listen", "tcp/10050"), ("listen", "tcp/49700")])

    def test_no_address_is_not_a_peer(self):
        self.rows([], [("LISTENING", "135", a) for a in ("0.0.0.0", "::", "0000:0000:0000:0000:0000:0000:0000:0000", "::1", "10.0.0.9")])
        self.assertEqual(self.peers, [None, None, None, "::1", "10.0.0.9"])

    def test_without_a_port_list_the_port_numbers_decide(self):
        self.assertEqual(self.rows([("10050", "45598"), ("445", "50000"), ("50000", "443")], None),
                         [[("out", "tcp/45598"), ("in", "SMB"), ("out", "HTTPS")]])


class Graph(test_combined.Base):
    def test_an_address_with_thousands_of_services_gets_few_links(self):
        con = self.con(self.a)
        con.execute("""CREATE OR REPLACE TABLE conn_events AS
            SELECT TIMESTAMP '2026-12-10 10:00:00' + INTERVAL (i) SECOND AS "Event Time", 'out' AS direction,
                   concat('tcp/', 32768 + i) AS service, NULL::VARCHAR AS result, '10.0.0.9' AS remote, NULL::VARCHAR AS remote_host,
                   45000 AS remote_port, 'private' AS scope, NULL::VARCHAR AS account, 'agent' AS process, '10.0.0.5' AS local_ip,
                   false AS noise, 'hx:ipv4' AS source, '' AS detail, 'n' AS evidence_node, i AS evidence_row FROM range(5000) r(i)
            UNION ALL SELECT TIMESTAMP '2026-12-10 09:00:00', 'out', 'SMB', NULL, '10.0.0.9', NULL, 445, 'private', NULL, 'agent',
                   '10.0.0.5', false, 'hx:ipv4', '', 'n', 9000 + i FROM range(9) r(i)""")
        con.close()
        d = main.conn_graph(self.a)
        self.assertEqual(len(d["edges"]), main.GRAPH_LINKS)
        self.assertEqual((d["edges"][0]["service"], d["edges"][0]["events"]), ("SMB", 9))  # the busiest keeps its own link
        self.assertEqual(d["edges"][-1]["merged"], 5001 - main.GRAPH_LINKS + 1)
        self.assertEqual(sum(e["events"] for e in d["edges"]), d["events"])                 # nothing is lost
