"""HX rules: nothing reaches or leaves a controller before an admin approves.
python -m unittest tests.test_rule_approval"""
import os
import tempfile
import unittest
from types import SimpleNamespace
from unittest import mock

os.environ.setdefault("SUNGUR_DATA", tempfile.mkdtemp(prefix="sungur-rules-"))
os.environ.setdefault("SUNGUR_ADMIN_PASSWORD", "test-only-not-default")
from cryptography.fernet import Fernet  # noqa: E402
os.environ.setdefault("SUNGUR_HX_KEY", Fernet.generate_key().decode())

from fastapi import HTTPException  # noqa: E402

from app import hxapi, hxstore, store  # noqa: E402
from app.hxclient import HXError  # noqa: E402

ROLES = {"ann": "analyst", "ben": "analyst", "root": "admin", "eve": "admin", "vic": "viewer"}
RULE = dict(name="Odd child", reason="ticket 123", conditions=[{"cls": "execution", "tests": [
    {"event": "processEvent", "field": "process", "operator": "equal", "value": "x.exe"}]}])


def req(user):
    return SimpleNamespace(state=SimpleNamespace(user=user))


class Approval(unittest.TestCase):
    def setUp(self):
        with store.db() as c:
            for t in ("hx_rules", "hx_rule_tenants", "hx_rule_requests", "hx_tenants", "audit"):
                c.execute(f"DELETE FROM {t}")
            for t in ("t1", "t2"):
                c.execute("INSERT INTO hx_tenants(id, name, enabled) VALUES(?, ?, 1)", (t, t.upper()))
        self.hx = {}
        for name in ("create_indicator", "add_condition", "delete_indicator", "indicator_conditions"):
            p = mock.patch.object(hxapi.hxclient, name)
            self.hx[name] = p.start()
            self.addCleanup(p.stop)
        self.hx["create_indicator"].return_value = {"_id": "ioc1"}
        for p in (mock.patch.object(hxapi.hxclient, "session", side_effect=lambda t, admin=False: t["id"]),
                  mock.patch.object(hxapi.auth, "has_role",
                                    lambda u, r: hxapi.auth.ROLES.index(ROLES[u]) >= hxapi.auth.ROLES.index(r))):
            p.start()
            self.addCleanup(p.stop)

    def create(self, user="ann", tenants=("t1",), **kw):
        return hxapi.rule_create(hxapi.RuleReq(**{**RULE, "tenants": list(tenants), **kw}), req(user))

    def approve(self, qid, user="root"):
        return hxapi.rule_request_approve(qid, req(user))

    def on(self, rid):
        return {x["tenant_id"]: x["state"] for x in hxstore.get_rule(rid)["tenants"]}

    def refused(self, code, fn, *a, **kw):
        with self.assertRaises(HTTPException) as e:
            fn(*a, **kw)
        self.assertEqual(e.exception.status_code, code)

    def untouched(self):
        self.hx["create_indicator"].assert_not_called()
        self.hx["delete_indicator"].assert_not_called()

    def test_create_waits_then_is_pushed_once(self):
        r = self.create()
        self.untouched()
        self.assertEqual(self.on(r["id"]), {})
        self.assertEqual(hxapi.summary()["totals"]["pending_rules"], 1)
        self.refused(403, self.approve, r["request"], "ben")
        self.untouched()
        self.assertEqual(self.approve(r["request"])["state"], "done")
        self.assertEqual(self.on(r["id"]), {"t1": "active"})
        self.refused(404, self.approve, r["request"], "eve")
        self.assertEqual(self.hx["create_indicator"].call_count, 1)

    def test_simultaneous_approvals_push_once(self):
        r = self.create()
        stale = hxstore.get_rule_request(r["request"])
        self.approve(r["request"])
        with mock.patch.object(hxstore, "get_rule_request", return_value=stale):  # read before the other decided
            self.refused(409, self.approve, r["request"], "eve")
        self.assertEqual(self.hx["create_indicator"].call_count, 1)

    def test_admin_request_waits_too(self):
        self.create("root")
        self.untouched()

    def test_four_eyes(self):
        r = self.create("root")
        with mock.patch.dict(os.environ, {"SUNGUR_HX_FOUR_EYES": "1"}):
            self.refused(403, self.approve, r["request"], "root")
            self.untouched()
            self.approve(r["request"], "eve")
        self.assertEqual(self.on(r["id"]), {"t1": "active"})

    def test_push_and_remove_wait(self):
        rid = self.approved()
        r = hxapi.rule_push(rid, hxapi.TenantsReq(tenants=["t2"], reason="ticket 124"), req("ann"))
        self.assertEqual(self.on(rid), {"t1": "active"})
        self.approve(r["request"])
        self.assertEqual(self.on(rid), {"t1": "active", "t2": "active"})
        r = hxapi.rule_remove(rid, hxapi.TenantsReq(tenants=["t2"], reason="too noisy"), req("ann"))
        self.hx["delete_indicator"].assert_not_called()
        self.approve(r["request"])
        self.assertEqual(self.on(rid), {"t1": "active"})
        r = hxapi.rule_remove(rid, hxapi.TenantsReq(tenants=["*"], reason="too noisy"), req("ann"))
        self.approve(r["request"])
        self.assertIsNone(hxstore.get_rule(rid))
        self.assertEqual(len(hxapi.rule_requests()["requests"]), 4)  # the history outlives the rule

    def approved(self):
        r = self.create()
        self.approve(r["request"])
        return r["id"]

    def test_copy_waits(self):
        self.hx["indicator_conditions"].return_value = {"execution": [{"tests": [
            {"token": "processEvent/process", "type": "text", "operator": "equal", "value": "x.exe"}]}]}
        with mock.patch.object(hxapi, "indicators", return_value={"indicators": []}):
            r = hxapi.indicator_copy("t1", "Custom", "abc", hxapi.TenantsReq(tenants=["t2"], reason="ticket 9"), req("ann"))
        self.untouched()
        self.approve(r["request"])
        self.assertEqual(self.on(r["id"]), {"t2": "active"})

    def test_all_means_the_tenants_at_request_time(self):
        r = self.create(tenants=["*"])
        with store.db() as c:
            c.execute("INSERT INTO hx_tenants(id, name, enabled) VALUES('t3', 'T3', 1)")
        self.approve(r["request"])
        self.assertEqual(set(self.on(r["id"])), {"t1", "t2"})

    def test_reject_and_withdraw(self):
        no = hxapi.Decision(reason="no")
        r = self.create()
        self.refused(403, hxapi.rule_request_reject, r["request"], no, req("ben"))
        hxapi.rule_request_reject(r["request"], no, req("ann"))
        self.assertEqual(hxstore.get_rule_request(r["request"])["state"], "withdrawn")
        self.refused(404, self.approve, r["request"])
        r = self.create()
        hxapi.rule_request_reject(r["request"], no, req("root"))
        self.assertEqual(hxstore.get_rule_request(r["request"])["state"], "rejected")
        self.untouched()

    def test_one_pending_request_per_rule_and_no_forgetting(self):
        r = self.create()
        self.refused(409, hxapi.rule_push, r["id"], hxapi.TenantsReq(tenants=["t2"], reason="ticket 1"), req("ann"))
        self.refused(409, hxapi.rule_forget, r["id"], req("ann"))

    def test_reason_and_role(self):
        self.refused(400, self.create, reason=" ")
        self.refused(403, self.create, "vic")
        self.assertEqual(hxstore.list_rules(), [])

    def test_failure_on_one_tenant(self):
        def create(s, *a, **kw):
            if s == "t2":
                raise HXError(500, "boom")
            return {"_id": "ioc1"}
        self.hx["create_indicator"].side_effect = create
        r = self.create(tenants=["t1", "t2"])
        self.assertEqual(self.approve(r["request"])["state"], "partly failed")
        self.assertEqual(self.on(r["id"]), {"t1": "active", "t2": "failed"})
        self.assertIn("boom", hxstore.get_rule_request(r["request"])["message"])

    def test_tenant_deleted_while_waiting(self):
        r = self.create(tenants=["t1", "t2"])
        hxstore.delete_tenant("t2")
        self.approve(r["request"])
        self.assertEqual(self.on(r["id"]), {"t1": "active"})


if __name__ == "__main__":
    unittest.main()
