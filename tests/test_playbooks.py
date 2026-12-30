"""Playbooks: import, versions, roles. Case tasks: copy on the case, due times by severity, closed and restricted cases.
python -m unittest tests.test_playbooks"""
import json
import time

from . import test_casefile as tc

from app import casetasks, playbooks, store  # noqa: E402

IRIS = {
    "name": "pb-x", "display_name": "PB-X Example", "description": "For tests", "author": "Example", "classification": "malicious-code:x",
    "title_prefix": "[PB-X]", "summary": "Read this first", "tags": ["x"],
    "tasks": [{"title": f"0{n}. Step", "description": f"Do {n}", "tags": ["x"]} for n in (1, 2, 3)],
    "note_directories": [{"title": "Analysis", "notes": [
        {"title": "First hour", "content": "Intro\n\n- [ ] Check the alert; open the case\n- [x] Call the lead\n* [ ] Isolate"},
        {"title": "Ideas", "content": "- [ ] one\n- [ ] two"}, {"title": "Empty", "content": ""}]}]}


class Base(tc.Base):
    def setUp(self):
        super().setUp()
        playbooks.init(), casetasks.init()
        with store.db() as c:
            for t in ("playbooks", "playbook_versions", "case_playbooks", "case_tasks"):
                c.execute(f"DELETE FROM {t}")

    def imp(self, d=IRIS, replace=False):
        return self.ok("root", "POST", "/api/playbooks/import", {"text": json.dumps(d), "replace": replace})["playbooks"]

    def timed(self, key="pb-x"):
        """The imported playbook with due times, a phase and a decision."""
        self.imp({**IRIS, "name": key})
        p = self.ok("root", "GET", f"/api/playbooks/{key}/export")
        del p["sungur_playbook"]
        p["checklist"][0]["due"] = {"P1": 30, "P2": 60}
        p["tasks"][0] |= {"due": {"P1": 45}, "phase": "containment", "action": "sweep"}
        p["severity"] = "P2"
        p["decisions"] = [{"when": "it spreads", "raise_to": "P1", "open": "pb-y"}]
        self.ok("root", "PUT", "/api/playbooks", {"playbook": p, "base": 1})
        return p

    def tasks(self, iid, user="ayse"): return self.ok(user, "GET", f"/api/investigations/{iid}/tasks")


class Playbooks(Base):
    def test_iris_template(self):
        self.assertEqual(self.imp(), [{"key": "pb-x", "title": "PB-X Example", "tasks": 3, "checklist": 3}])
        p = self.ok("deniz", "GET", "/api/playbooks/pb-x")
        self.assertEqual([(t["title"], t["text"], t["due"]) for t in p["tasks"]], [(f"0{n}. Step", f"Do {n}", {}) for n in (1, 2, 3)])
        self.assertEqual([c["title"] for c in p["checklist"]], ["Check the alert; open the case", "Call the lead", "Isolate"])
        self.assertEqual([(n["folder"], n["title"], n["content"]) for n in p["notes"]], [("Analysis", "Ideas", "- [ ] one\n- [ ] two"), ("Analysis", "Empty", "")])
        self.assertEqual((p["classification"], p["summary"], p["version"], p["active"]), ("malicious-code:x", "Read this first", 1, True))

    def test_export_comes_back_the_same(self):
        self.timed()
        d = self.ok("deniz", "GET", "/api/playbooks/pb-x/export")
        self.ok("root", "DELETE", "/api/playbooks/pb-x")
        self.imp(d)
        self.assertEqual(self.ok("deniz", "GET", "/api/playbooks/pb-x/export"), d)
        self.assertEqual(self.ok("deniz", "GET", "/api/playbooks/pb-x")["version"], 3)  # numbers are not used again

    def test_files_that_are_refused(self):
        send = lambda text: self.no(400, "root", "POST", "/api/playbooks/import", {"text": text})  # noqa: E731
        for text in ("", "nothing", "[]", "{}", "7", "[" * 100_000, json.dumps({"tasks": []}), json.dumps({**IRIS, "name": "../x"}), json.dumps({**IRIS, "name": "ı"}),
                     json.dumps([IRIS, IRIS]), json.dumps({**IRIS, "tasks": [{"title": ""}]}), json.dumps({**IRIS, "sungur_playbook": 99}),
                     json.dumps({"sungur_playbook": 1, "key": "a", "title": "A", "tasks": [], "surprise": 1}), " " * (playbooks.MAX_FILE + 1)):
            send(text)
        self.assertEqual(self.ok("root", "GET", "/api/playbooks")["playbooks"], [])

    def test_replacing_is_asked_for_and_keeps_the_old_version(self):
        self.timed()
        self.assertIn("pb-x", self.no(409, "root", "POST", "/api/playbooks/import", {"text": json.dumps(IRIS)}))
        self.imp(replace=True)
        self.assertEqual(self.ok("root", "GET", "/api/playbooks/pb-x")["checklist"][0]["due"], {})
        self.assertEqual(self.ok("root", "GET", "/api/playbooks/pb-x?version=2")["checklist"][0]["due"], {"P1": 30, "P2": 60})

    def test_two_people_editing(self):
        p = self.timed()
        self.no(409, "root", "PUT", "/api/playbooks", {"playbook": p, "base": 1})
        self.no(409, "root", "PUT", "/api/playbooks", {"playbook": p})
        self.no(409, "root", "PUT", "/api/playbooks", {"playbook": {**p, "key": "other"}, "base": 4})
        for bad in ({"tasks": [{"title": "x", "due": {"P9": 5}}]}, {"tasks": [{"title": "x", "due": {"P1": 0}}]}, {"tasks": [{"title": "x", "action": "javascript:alert(1)"}]},
                    {"tasks": [{"title": "x", "phase": "nope"}]}, {"severity": "P7"}):
            self.no(400, "root", "PUT", "/api/playbooks", {"playbook": {**p, **bad}, "base": 2})

    def test_only_admins_change(self):
        p = self.timed()
        for user in ("ayse", "deniz"):
            self.no(403, user, "POST", "/api/playbooks/import", {"text": json.dumps(IRIS)})
            self.no(403, user, "PUT", "/api/playbooks", {"playbook": p, "base": 2})
            self.no(403, user, "PATCH", "/api/playbooks/pb-x", {"active": False})
            self.no(403, user, "DELETE", "/api/playbooks/pb-x")
        self.no(404, "root", "GET", "/api/playbooks/nope")


class Tasks(Base):
    def setUp(self):
        super().setUp()
        self.timed()

    def test_new_case_with_a_playbook(self):
        iid = self.open(playbook="pb-x")["id"]
        r, d = self.record(iid), self.tasks(iid)
        self.assertEqual((r["severity"], r["classification"]), ("P2", "malicious-code:x"))  # from the playbook, as the form left them empty
        self.assertEqual([(t["kind"], t["title"]) for t in d["tasks"]], [("check", "Check the alert; open the case"), ("check", "Call the lead"), ("check", "Isolate"),
                                                                         *(("task", f"0{n}. Step") for n in (1, 2, 3))])
        self.assertEqual(d["playbooks"][0]["decisions"][0]["raise_to"], "P1")
        self.assertEqual(self.record(self.open(playbook="pb-x", severity="P4")["id"])["severity"], "P4")

    def test_unknown_or_switched_off_makes_no_case(self):
        before = len(self.ok("ayse", "GET", "/api/investigations"))
        self.ok("root", "PATCH", "/api/playbooks/pb-x", {"active": False})
        for key in ("pb-x", "nope"):
            self.no(400, "ayse", "POST", "/api/investigations", {"name": "x", "customer": "ACME", "playbook": key})
            self.no(400, "ayse", "POST", f"/api/investigations/{self.iid}/playbooks", {"playbook": key})
        self.assertEqual(len(self.ok("ayse", "GET", "/api/investigations")), before)

    def test_editing_a_playbook_leaves_the_case_alone(self):
        iid = self.open(playbook="pb-x")["id"]
        before = self.tasks(iid)
        self.imp({**IRIS, "display_name": "New", "tasks": [{"title": "Only one"}]}, replace=True)
        after = self.tasks(iid)
        self.assertEqual((before["tasks"], before["playbooks"]), (after["tasks"], after["playbooks"]))
        self.ok("root", "DELETE", "/api/playbooks/pb-x")
        self.assertEqual(self.tasks(iid)["tasks"], before["tasks"])

    def test_due_times_follow_the_severity(self):
        iid = self.open(playbook="pb-x", severity="P2")["id"]
        due = lambda: [t["due"] and round(t["due"] - store.get_investigation(iid)["created"]) for t in self.tasks(iid)["tasks"]]  # noqa: E731
        self.assertEqual(due(), [3600, None, None, None, None, None])
        self.ok("ayse", "PATCH", f"/api/investigations/{iid}/record", {"severity": "P1"})
        self.assertEqual(due(), [1800, None, None, 2700, None, None])
        t = self.tasks(iid)["tasks"][0]
        self.ok("ayse", "PATCH", f"/api/investigations/{iid}/tasks/{t['id']}", {"due_trt": "2030-01-31T14:30"})
        self.ok("ayse", "PATCH", f"/api/investigations/{iid}/record", {"severity": ""})
        d = self.tasks(iid)["tasks"]
        self.assertEqual((d[0]["due_trt"], d[0]["by_hand"], d[3]["due"]), ("2030-01-31 14:30", True, None))  # set by hand stays
        self.ok("ayse", "PATCH", f"/api/investigations/{iid}/tasks/{t['id']}", {"due_trt": ""})
        self.assertEqual(due(), [None] * 6)

    def test_overdue_in_lists_and_on_the_dashboard(self):
        iid = self.open(playbook="pb-x", severity="P1")["id"]
        n = lambda: (next(i for i in self.ok("ayse", "GET", "/api/investigations") if i["id"] == iid)["tasks"], self.ok("ayse", "GET", "/api/dashboard")["kpis"]["tasks_overdue"])  # noqa: E731
        self.assertEqual(n(), ({"total": 6, "done": 0, "overdue": 0}, 0))
        with store.db() as c:
            c.execute("UPDATE investigations SET created=? WHERE id=?", (time.time() - 40 * 60, iid))
        self.assertEqual(n(), ({"total": 6, "done": 0, "overdue": 1}, 1))
        t = self.tasks(iid)["tasks"][0]
        self.assertTrue(t["overdue"])
        d = self.ok("ayse", "PATCH", f"/api/investigations/{iid}/tasks/{t['id']}", {"status": "done"})["tasks"][0]
        self.assertEqual((d["overdue"], d["late"], d["finished_by"]), (False, True, "ayse"))
        self.assertEqual(n(), ({"total": 6, "done": 1, "overdue": 0}, 0))
        self.ok("ayse", "PATCH", f"/api/investigations/{iid}/tasks/{t['id']}", {"status": "open"})
        self.ok("ayse", "POST", f"/api/investigations/{iid}/close", {"outcome": "resolved", "approver": "A. Example", "note": "agreed"})
        self.assertEqual(n(), ({"total": 6, "done": 0, "overdue": 0}, 0))

    def test_working_on_a_task(self):
        iid = self.open(playbook="pb-x")["id"]
        url = f"/api/investigations/{iid}/tasks/{self.tasks(iid)['tasks'][3]['id']}"
        self.no(400, "ayse", "PATCH", url, {"status": "not needed"})
        self.no(400, "ayse", "PATCH", url, {"status": "gone"})
        self.no(400, "ayse", "PATCH", url, {"title": "Something else"})
        self.no(400, "ayse", "PATCH", url, {"assignee": "nobody-here"})
        self.no(400, "ayse", "PATCH", url, {"due_trt": "tomorrow"})
        self.no(400, "ayse", "DELETE", url)
        self.no(403, "deniz", "PATCH", url, {"note": "x"})
        t = self.ok("ayse", "PATCH", url, {"status": "in progress"})["tasks"][3]
        self.assertEqual((t["assignee"], t["finished_by"]), ("ayse", None))
        t = self.ok("mert", "PATCH", url, {"status": "not needed", "note": "no server"})["tasks"][3]
        self.assertEqual((t["assignee"], t["finished_by"], t["note"]), ("ayse", "mert", "no server"))
        self.assertEqual([(a["user"], a["investigation"]) for a in self.log() if a["action"] == "case.task.change"], [("mert", iid), ("ayse", iid)])
        self.no(404, "ayse", "PATCH", url.replace(iid, self.iid), {"note": "x"})  # a task of another case

    def test_a_due_time_that_cannot_be_shown_is_refused(self):
        iid = self.open(playbook="pb-x")["id"]
        url = f"/api/investigations/{iid}/tasks/{self.tasks(iid)['tasks'][0]['id']}"
        for at in ("0001-01-01T00:00", "0202-01-31T14:30", "9999-12-31T23:59"):  # a year half typed, too
            self.no(400, "ayse", "PATCH", url, {"due_trt": at})
        self.tasks(iid)

    def test_the_reason_for_not_needed_stays(self):
        iid = self.open(playbook="pb-x")["id"]
        url = f"/api/investigations/{iid}/tasks/{self.tasks(iid)['tasks'][0]['id']}"
        self.ok("ayse", "PATCH", url, {"status": "not needed", "note": "no server"})
        self.no(400, "ayse", "PATCH", url, {"note": " "})
        self.ok("ayse", "PATCH", url, {"status": "open", "note": ""})

    def test_only_people_who_can_work_get_a_task(self):
        iid = self.open(playbook="pb-x")["id"]
        d = self.tasks(iid)
        self.assertEqual(d["people"], ["ayse", "mert", "other", "root"])
        self.no(400, "ayse", "PATCH", f"/api/investigations/{iid}/tasks/{d['tasks'][0]['id']}", {"assignee": "deniz"})  # a viewer

    def log(self):
        with store.db() as c:
            return [dict(r) for r in c.execute("SELECT * FROM audit ORDER BY id DESC LIMIT 20")]

    def test_own_tasks_and_a_case_without_a_playbook(self):
        self.no(400, "ayse", "POST", f"/api/investigations/{self.iid}/tasks", {"title": " "})
        t = self.ok("ayse", "POST", f"/api/investigations/{self.iid}/tasks", {"title": "Ask the owner", "phase": "recovery"})["tasks"][0]
        self.assertEqual((t["kind"], t["phase"], t["due"], t["status"]), ("own", "recovery", None, "open"))
        self.ok("ayse", "PATCH", f"/api/investigations/{self.iid}/tasks/{t['id']}", {"title": "Ask again"})
        self.assertEqual(self.ok("ayse", "DELETE", f"/api/investigations/{self.iid}/tasks/{t['id']}")["tasks"], [])

    def test_wrong_playbook_is_taken_back_until_work_starts(self):
        url = f"/api/investigations/{self.iid}/playbooks"
        self.assertEqual(len(self.ok("ayse", "POST", url, {"playbook": "pb-x"})["tasks"]), 6)
        self.no(400, "ayse", "POST", url, {"playbook": "pb-x"})
        self.assertEqual(self.ok("ayse", "DELETE", f"{url}/pb-x")["tasks"], [])
        t = self.ok("ayse", "POST", url, {"playbook": "pb-x"})["tasks"][0]
        self.ok("ayse", "PATCH", f"/api/investigations/{self.iid}/tasks/{t['id']}", {"note": "seen"})
        self.no(409, "ayse", "DELETE", f"{url}/pb-x")

    def test_closed_case(self):
        iid = self.open(playbook="pb-x", severity="P3")["id"]
        t = self.tasks(iid)["tasks"][0]["id"]
        self.ok("ayse", "POST", f"/api/investigations/{iid}/close", {"outcome": "resolved", "note": "agreed"})
        self.no(409, "ayse", "PATCH", f"/api/investigations/{iid}/tasks/{t}", {"note": "x"})
        self.no(409, "ayse", "POST", f"/api/investigations/{iid}/tasks", {"title": "x"})
        self.no(409, "ayse", "POST", f"/api/investigations/{iid}/playbooks", {"playbook": "pb-x"})
        self.no(409, "ayse", "POST", "/api/investigations", {"name": "x", "customer": "ACME", "related_to": iid})
        self.assertEqual(len(self.tasks(iid)["tasks"]), 6)

    def test_deleting_the_case_deletes_its_tasks(self):
        iid = self.open(playbook="pb-x")["id"]
        self.ok("root", "DELETE", f"/api/investigations/{iid}")
        with store.db() as c:
            self.assertEqual([c.execute(f"SELECT count(*) FROM {t} WHERE investigation=?", (iid,)).fetchone()[0] for t in ("case_tasks", "case_playbooks")], [0, 0])

    def test_related_case_from_a_decision(self):
        a = self.open()["id"]
        b = self.open(playbook="pb-x", related_to=a, reason="it spreads")["id"]
        self.assertEqual([(x["id"], x["reason"]) for x in self.record(a)["related"]], [(b, "it spreads")])

    def test_playbook_for_restricted_cases(self):
        p = self.ok("root", "GET", "/api/playbooks/pb-x/export")
        self.assertIs(p.pop("sungur_playbook") and p["restricted"], False)
        self.ok("root", "PUT", "/api/playbooks", {"playbook": {**p, "restricted": True}, "base": 2})
        self.assertIs(self.ok("ayse", "GET", "/api/case-options")["playbooks"][0]["restricted"], True)
        iid = self.open(playbook="pb-x", name="Quiet matter")["id"]
        r = self.record(iid)
        self.assertEqual((r["restricted"], r["owner"], r["people"]), (True, "ayse", []))
        for user in ("mert", "root", "deniz"):
            self.no(404, user, "GET", f"/api/investigations/{iid}/record")
        self.assertNotIn("Quiet matter", json.dumps(self.ok("root", "GET", "/api/hx/audit")))
        other = self.open(playbook="pb-x", owner="mert")["id"]  # opened for somebody else: that person sees it too
        self.assertEqual((self.record(other)["owner"], self.record(other)["people"]), ("mert", ["ayse"]))
        self.assertFalse(self.record(self.open(playbook="pb-x", restricted=False)["id"])["restricted"])  # unticked on purpose
        self.ok("mert", "POST", f"/api/investigations/{self.iid}/playbooks", {"playbook": "pb-x"})  # an open case stays open
        self.assertFalse(self.record(self.iid, "mert")["restricted"])
        # opened from another case: that case does not show it to others
        b = self.open(playbook="pb-x", related_to=self.iid, reason="insider?", name="Quiet matter 2")["id"]
        self.assertEqual([x["id"] for x in self.record(self.iid)["related"]], [b])
        self.assertEqual(self.record(self.iid, "mert")["related"], [])
        log = json.dumps(self.ok("root", "GET", "/api/hx/audit"))
        self.assertEqual([w for w in ("insider?", "Quiet matter", b) if w in log], [])

    def test_playbook_saved_before_the_setting_existed(self):
        with store.db() as c:
            for t in ("playbooks", "playbook_versions"):
                c.execute(f"UPDATE {t} SET doc = json_remove(doc, '$.restricted')")
        self.assertIs(self.ok("ayse", "GET", "/api/playbooks/pb-x/export")["restricted"], False)
        self.assertIs(self.ok("ayse", "GET", "/api/playbooks")["playbooks"][0]["restricted"], False)
        self.assertFalse(self.record(self.open(playbook="pb-x")["id"])["restricted"])

    def test_restricted_case(self):
        iid = self.open(playbook="pb-x", severity="P1", restricted=True, people=["deniz"], name="Quiet matter")["id"]
        self.ok("ayse", "POST", f"/api/investigations/{iid}/tasks", {"title": "Talk to HR quietly"})
        with store.db() as c:
            c.execute("UPDATE investigations SET created=? WHERE id=?", (time.time() - 3600, iid))
        t = self.tasks(iid)["tasks"][0]["id"]
        for user in ("mert", "root"):
            self.no(404, user, "GET", f"/api/investigations/{iid}/tasks")
            self.no(404, user, "PATCH", f"/api/investigations/{iid}/tasks/{t}", {"note": "x"})
            self.no(404, user, "POST", "/api/investigations", {"name": "x", "customer": "ACME", "related_to": iid})
            self.assertEqual(self.ok(user, "GET", "/api/dashboard")["kpis"]["tasks_overdue"], 0)
        log = self.ok("root", "GET", "/api/hx/audit")
        self.assertNotIn("quietly", json.dumps(log))
        self.assertNotIn(iid, json.dumps(log))
        self.assertEqual(self.ok("deniz", "GET", "/api/dashboard")["kpis"]["tasks_overdue"], 2)
        self.assertEqual(self.tasks(iid)["people"], ["ayse"])  # deniz sees the case, but is a viewer
        self.no(400, "ayse", "PATCH", f"/api/investigations/{iid}/tasks/{t}", {"assignee": "mert"})  # they could not open it
