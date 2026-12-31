"""HX alert groups: repeats of one detection on one host are one row, and are triaged together.
python -m unittest tests.test_alert_groups"""
import os
import tempfile
import unittest
from types import SimpleNamespace

os.environ.setdefault("SUNGUR_DATA", tempfile.mkdtemp(prefix="sungur-groups-"))
os.environ.setdefault("SUNGUR_ADMIN_PASSWORD", "test-only-not-default")
from cryptography.fernet import Fernet  # noqa: E402
os.environ.setdefault("SUNGUR_HX_KEY", Fernet.generate_key().decode())

from fastapi import HTTPException  # noqa: E402

from app import hxapi, hxstore, store  # noqa: E402

T = "groups-tenant"
T2 = "groups-tenant-2"
REQ = SimpleNamespace(state=SimpleNamespace(user="admin"))
BAD_MD5 = "0123456789abcdef0123456789abcdef"


def alert(i, agent="agent1", title="RULE A", cmd="powershell -enc AAAA", at=None, **values):
    return {"_id": i, "agent": {"_id": agent} if agent else None, "source": "IOC", "event_type": "processEvent",
            "reported_at": at or f"2026-12-01T00:{i % 60:02d}:00.000Z", "indicator": {"name": title},
            "event_values": {"processEvent/processCmdLine": cmd, "processEvent/username": "LAB\\svc", **values}}


class Groups(unittest.TestCase):
    def setUp(self):
        store.init()  # the alert list names the cases of an alert
        hxapi._IND.clear()
        with store.db() as c:
            for t in ("hx_alerts", "hx_hosts", "hx_tenants", "audit"):
                c.execute(f"DELETE FROM {t}")
            for t in (T, T2):
                c.execute("INSERT INTO hx_tenants(id, name) VALUES(?, ?)", (t, t))
        hxstore.insert_alerts(T, [alert(i) for i in range(1, 11)])

    def rows(self, **f):
        return hxapi.alerts(group=True, **f)

    def bulk(self, ids, was="new", tid=T, **f):
        return hxapi.bulk_alerts(tid, hxapi.AlertBulk(ids=ids, was=was, **f), REQ)["updated"]

    def test_repeats_are_one_row(self):
        d = self.rows()
        self.assertEqual((d["total"], d["alerts"], len(d["rows"])), (1, 10, 1))
        r = d["rows"][0]
        self.assertEqual((r["n"], r["alert_id"]), (10, 10))
        self.assertEqual((r["first_at"], r["reported_at"]), ("2026-12-01T00:01:00.000Z", "2026-12-01T00:10:00.000Z"))
        self.assertNotIn("ids", r)

    def test_ungrouped_list_is_unchanged(self):
        d = hxapi.alerts()
        self.assertEqual((d["total"], len(d["rows"])), (10, 10))

    def test_other_host_title_tenant_or_no_host_stay_apart(self):
        hxstore.insert_alerts(T, [alert(20, agent="agent2"), alert(21, title="RULE B"), alert(22, agent=None),
                                  alert(23, agent=None)])
        hxstore.insert_alerts(T2, [alert(1)])
        self.assertEqual(sorted(r["n"] for r in self.rows()["rows"]), [1, 1, 1, 1, 1, 10])
        self.assertEqual(self.rows(tenant=T2)["total"], 1)
        self.assertEqual(hxapi.summary()["totals"]["new_groups"], 6)

    def test_latest_group_first_and_paged(self):
        hxstore.insert_alerts(T, [alert(20, title="RULE B", at="2026-12-02T00:00:00.000Z")])
        self.assertEqual([r["title"] for r in self.rows()["rows"]], ["RULE B", "RULE A"])
        self.assertEqual([r["title"] for r in self.rows(offset=1, limit=1)["rows"]], ["RULE A"])

    def test_new_alert_after_closing_is_a_new_group(self):
        self.assertEqual(self.bulk(list(range(1, 11)), soc_status="closed: benign"), 10)
        self.assertEqual(self.rows(status="open")["total"], 0)
        hxstore.insert_alerts(T, [alert(11)])
        self.assertEqual([r["n"] for r in self.rows(status="open")["rows"]], [1])

    def test_group_members_and_rare_command_first(self):
        hxstore.insert_alerts(T, [alert(5000, cmd="powershell -enc EVIL"), alert(20, title="RULE B")])
        g = hxapi.alert_group(T, 3)
        self.assertEqual((g["total"], len(g["ids"]), g["variant_count"]), (11, 11, 2))
        self.assertNotIn(20, g["ids"])
        self.assertEqual((g["variants"][0]["what"], g["variants"][0]["n"], g["variants"][0]["alert_id"]),
                         ("powershell -enc EVIL", 1, 5000))
        self.assertEqual(hxapi.alert_group(T, 5000, q="EVIL")["ids"], [5000])  # the list's filter holds
        with self.assertRaises(HTTPException):
            hxapi.alert_group(T, 999)

    def test_group_without_agent_opens(self):
        hxstore.insert_alerts(T, [alert(22, agent=None), alert(23, agent=None)])
        self.assertEqual(hxapi.alert_group(T, 22)["ids"], [22])

    def test_bulk_leaves_alerts_changed_meanwhile(self):
        hxstore.update_alert(T, 4, soc_status="escalated")
        self.assertEqual(self.bulk(list(range(1, 11)), soc_status="closed: false positive"), 9)
        self.assertEqual(hxstore.get_alert(T, 4)["soc_status"], "escalated")

    def test_bulk_keeps_other_notes(self):
        hxstore.update_alert(T, 4, note="own finding")
        hxstore.update_alert(T, 10, note="draft")
        self.assertEqual(self.bulk(list(range(1, 11)), note="ticket", prev_note="draft"), 9)
        self.assertEqual([hxstore.get_alert(T, i)["note"] for i in (3, 4, 10)], ["ticket", "own finding", "ticket"])

    def test_bulk_stays_in_tenant_is_checked_and_audited(self):
        hxstore.insert_alerts(T2, [alert(1)])
        self.bulk([1, 2], assignee="admin")
        self.assertIsNone(hxstore.get_alert(T2, 1)["assignee"])
        self.assertEqual(self.rows(tenant=T)["rows"][0]["assignee"], "admin")
        a = hxstore.list_audit(action="alert.update")
        self.assertIn("2 alerts", str(a))
        for bad in (dict(ids=[], assignee="x"), dict(ids=[1], soc_status="nope")):
            with self.assertRaises(HTTPException):
                self.bulk(**bad)

    def test_worst_verdict_of_any_alert_in_the_group(self):
        from app import ti
        hxstore.insert_alerts(T, [alert(0, **{"processEvent/md5": BAD_MD5})])  # the oldest one
        real = ti.worst_cached
        ti.worst_cached = lambda ind: {"value": BAD_MD5, "verdict": "malicious"} if BAD_MD5 in ind else None
        try:
            self.assertEqual(self.rows()["rows"][0]["ti"]["value"], BAD_MD5)
        finally:
            ti.worst_cached = real


if __name__ == "__main__":
    unittest.main()
