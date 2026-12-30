"""The tasks of a case: /api/investigations/{iid}/tasks. They come from the playbooks given to the case, or are added by hand.

A case keeps its own copy of the playbook. Due times are minutes after the case was opened, by severity: they move when the
severity changes, unless somebody set a time by hand. Without a severity there is no due time.

Roles: viewer reads; analyst works. A closed case refuses changes and a restricted one is hidden: access.py, by the path.
"""
import datetime as dt
import json
import time

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel

from . import access, auth, hxstore, playbooks, store
from .casefile import PHASES, TRT, the_case, trt
from .hxapi import need

router = APIRouter(prefix="/api/investigations")
STATUSES = ("open", "in progress", "done", "not needed")
FINISHED = ("done", "not needed")
MAX_TASKS = 1000

SCHEMA = """
CREATE TABLE IF NOT EXISTS case_playbooks(investigation TEXT, key TEXT, version INTEGER, doc TEXT, added REAL, added_by TEXT, PRIMARY KEY(investigation, key));
CREATE TABLE IF NOT EXISTS case_tasks(id TEXT PRIMARY KEY, investigation TEXT, playbook TEXT, kind TEXT, pos INTEGER, title TEXT, text TEXT DEFAULT '',
  phase TEXT DEFAULT '', action TEXT DEFAULT '', due_by TEXT DEFAULT '{}', due REAL, assignee TEXT DEFAULT '', status TEXT DEFAULT 'open',
  note TEXT DEFAULT '', finished REAL, finished_by TEXT, created REAL, created_by TEXT, updated REAL, updated_by TEXT);
CREATE INDEX IF NOT EXISTS case_tasks_inv ON case_tasks(investigation);
"""


def init():
    with store.db() as c:
        c.executescript(SCHEMA)


def forget(iid):
    with store.db() as c:
        c.execute("DELETE FROM case_tasks WHERE investigation=?", (iid,))
        c.execute("DELETE FROM case_playbooks WHERE investigation=?", (iid,))


# ---------------- reading ----------------

def due(t, inv):
    """Epoch seconds or None: set by hand, else from the severity."""
    if t["due"]:
        return t["due"]
    minutes = json.loads(t["due_by"]).get(inv["severity"] or "")
    return inv["created"] + minutes * 60 if minutes else None


def _late(t, inv, now): return t["status"] not in FINISHED and (due(t, inv) or now) < now


def can_work(inv, user):
    """Whether the user can get a task of this case: opens it, and may change it (a viewer may not)."""
    return auth.has_role(user, "analyst") and access.allowed(inv, user)


def tasks(inv):
    now = time.time()
    with store.db() as c:
        rows = c.execute("SELECT * FROM case_tasks WHERE investigation=? ORDER BY created, pos", (inv["id"],)).fetchall()
    return [{**{k: r[k] for k in ("id", "playbook", "kind", "title", "text", "phase", "action", "assignee", "status", "note", "finished_by", "created_by", "updated")},
             "due": due(r, inv), "due_trt": trt(due(r, inv)), "by_hand": bool(r["due"]), "timed": r["due_by"] != "{}", "finished_trt": trt(r["finished"]),
             # finished after its time: worth seeing in the case, but nothing to chase any more
             "late": bool(r["status"] == "done" and due(r, inv) and r["finished"] > due(r, inv)), "overdue": _late(r, inv, now)} for r in rows]


def counts(c):
    """{investigation: {total, done, overdue}} for lists. Closed cases have nothing overdue."""
    now, out, no = time.time(), {}, access.hidden(c)
    for r in c.execute("SELECT t.investigation, t.status, t.due, t.due_by, i.severity, i.created, i.status AS case_status FROM case_tasks t "
                       "JOIN investigations i ON i.id = t.investigation"):
        if r["investigation"] in no:
            continue
        x = out.setdefault(r["investigation"], {"total": 0, "done": 0, "overdue": 0})
        x["total"] += 1
        x["done"] += r["status"] in FINISHED
        x["overdue"] += r["case_status"] != "closed" and _late(r, r, now)
    return out


# ---------------- writing ----------------

def attach(iid, key, user):
    """Give the case a copy of the playbook. Returns how many tasks it brought; ValueError: unknown, switched off or already there."""
    p = playbooks.get(key)
    if not p or not p["active"]:
        raise ValueError("choose a playbook from the list")
    now = time.time()
    rows = [("check", x["title"], "", "", "", x["due"]) for x in p["checklist"]] + [
        ("task", x["title"], x["text"], x["phase"], x["action"], x["due"]) for x in p["tasks"]]
    with store.db() as c:
        c.execute("BEGIN IMMEDIATE")
        try:
            if not c.execute("INSERT OR IGNORE INTO case_playbooks VALUES(?,?,?,?,?,?)", (iid, key, p["version"], json.dumps(p, ensure_ascii=False), now, user)).rowcount:
                raise ValueError("the case has this playbook already")
            c.executemany("INSERT INTO case_tasks(id, investigation, playbook, kind, pos, title, text, phase, action, due_by, created, created_by, updated) "
                          "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)", [(hxstore.new_id(), iid, key, kind, n, title, text, phase, action, json.dumps(by), now, user, now)
                                                             for n, (kind, title, text, phase, action, by) in enumerate(rows)])
            c.execute("COMMIT")
        except BaseException:
            c.execute("ROLLBACK")
            raise
    hxstore.audit(user, "case.playbook.add", None, the_case(iid)["name"], detail={"playbook": key, "version": p["version"], "tasks": len(rows)}, investigation=iid)
    return len(rows)


@router.get("/{iid}/tasks")
def listing(iid: str):
    inv = the_case(iid)
    with store.db() as c:
        books = [{**json.loads(r["doc"]), "version": r["version"], "added_trt": trt(r["added"]), "added_by": r["added_by"]}
                 for r in c.execute("SELECT * FROM case_playbooks WHERE investigation=? ORDER BY added", (iid,))]
    return {"tasks": tasks(inv), "playbooks": books, "available": playbooks.titles(), "people": [p for p in auth.accounts_active()
            if can_work(inv, p)], "statuses": STATUSES, "phases": PHASES}


class Add(BaseModel):
    playbook: str


@router.post("/{iid}/playbooks")
def add_playbook(iid: str, req: Add, request: Request):
    user = need(request, "analyst")
    the_case(iid)
    try:
        attach(iid, req.playbook, user)
    except ValueError as e:
        raise HTTPException(400, str(e))
    return listing(iid)


@router.delete("/{iid}/playbooks/{key}")
def remove_playbook(iid: str, key: str, request: Request):
    """The wrong one was chosen: possible while nobody has worked on its tasks."""
    user, inv = need(request, "analyst"), the_case(iid)
    with store.db() as c:
        c.execute("BEGIN IMMEDIATE")
        try:
            if c.execute("SELECT 1 FROM case_tasks WHERE investigation=? AND playbook=? AND updated_by IS NOT NULL", (iid, key)).fetchone():
                raise HTTPException(409, "work on its tasks has started: set the ones you do not need to “not needed”")
            if not c.execute("DELETE FROM case_playbooks WHERE investigation=? AND key=?", (iid, key)).rowcount:
                raise HTTPException(404, "the case does not have this playbook")
            c.execute("DELETE FROM case_tasks WHERE investigation=? AND playbook=?", (iid, key))
            c.execute("COMMIT")
        except BaseException:
            c.execute("ROLLBACK")
            raise
    hxstore.audit(user, "case.playbook.remove", None, inv["name"], detail={"playbook": key})
    return listing(iid)


class TaskReq(BaseModel):
    title: str | None = None      # title and text: only of tasks added by hand
    text: str | None = None
    phase: str | None = None
    status: str | None = None
    assignee: str | None = None
    note: str | None = None
    due_trt: str | None = None    # "2027-01-31T14:30", Turkish time; "" goes back to the time from the playbook


def _checked(req, inv, old):
    f = {k: v.strip() for k, v in req.model_dump().items() if v is not None}
    if {"title", "text"} & set(f) and old and old["kind"] != "own":
        raise HTTPException(400, "the text of a playbook task stays as it is: write a note")
    if not f.get("title", "x"):
        raise HTTPException(400, "the task needs a title")
    for k, n in (("title", 300), ("text", 5000), ("note", 5000)):
        if len(f.get(k, "")) > n:
            raise HTTPException(400, f"{k}: at most {n} characters")
    if f.get("phase") and f["phase"] not in PHASES:
        raise HTTPException(400, "unknown phase")
    if "status" in f and f["status"] not in STATUSES:
        raise HTTPException(400, f"status must be one of {', '.join(STATUSES)}")
    now = {"status": "", "note": "", **(old or {}), **f}
    if {"status", "note"} & set(f) and now["status"] == "not needed" and not now["note"]:
        raise HTTPException(400, "write in the note why the task is not needed")
    who = f.get("assignee")
    if who and who != (old["assignee"] if old else "") and not can_work(inv, who):
        raise HTTPException(400, f"{who[:100]} cannot work on this case")
    if "due_trt" in f:
        at = f.pop("due_trt")
        try:
            day = dt.datetime.strptime(at, "%Y-%m-%dT%H:%M").replace(tzinfo=TRT) if at else None
            if day and not 2000 <= day.year < 2100:  # a year half typed is 0202; such a time cannot be shown either
                raise ValueError
            f["due"] = day.timestamp() if day else None
        except ValueError:
            raise HTTPException(400, "the due time looks like 2027-01-31T14:30")
    return f


@router.post("/{iid}/tasks")
def add_task(iid: str, req: TaskReq, request: Request):
    user, inv = need(request, "analyst"), the_case(iid)
    f, now = _checked(req, inv, None), time.time()
    if not f.get("title"):
        raise HTTPException(400, "the task needs a title")
    if f.get("status") in FINISHED:
        f |= {"finished": now, "finished_by": user}
    f |= {"id": hxstore.new_id(), "investigation": iid, "kind": "own", "pos": 0, "created": now, "created_by": user, "updated": now, "updated_by": user}
    with store.db() as c:
        if c.execute("SELECT count(*) FROM case_tasks WHERE investigation=?", (iid,)).fetchone()[0] >= MAX_TASKS:
            raise HTTPException(400, f"a case has at most {MAX_TASKS} tasks")
        c.execute(f"INSERT INTO case_tasks({','.join(f)}) VALUES({','.join('?' * len(f))})", tuple(f.values()))
    hxstore.audit(user, "case.task.add", None, inv["name"], detail={"task": f["title"]})
    return listing(iid)


def _task(iid, tid):
    with store.db() as c:
        r = c.execute("SELECT * FROM case_tasks WHERE id=? AND investigation=?", (tid, iid)).fetchone()
    if not r:
        raise HTTPException(404, "no such task")
    return dict(r)


@router.patch("/{iid}/tasks/{tid}")
def change_task(iid: str, tid: str, req: TaskReq, request: Request):
    user, inv, old = need(request, "analyst"), the_case(iid), _task(iid, tid)
    f = {k: v for k, v in _checked(req, inv, old).items() if v != old[k]}
    if f:
        now = time.time()
        shown = dict(f)
        if "status" in f:
            f |= {"finished": now, "finished_by": user} if f["status"] in FINISHED else {"finished": None, "finished_by": None}
            if f["status"] == "in progress" and not (f.get("assignee") or old["assignee"]):
                f["assignee"] = shown["assignee"] = user  # who starts it has it
        f |= {"updated": now, "updated_by": user}
        with store.db() as c:
            c.execute(f"UPDATE case_tasks SET {','.join(k + '=?' for k in f)} WHERE id=?", (*f.values(), tid))
        if "due" in shown:
            shown["due"] = trt(shown["due"])
        hxstore.audit(user, "case.task.change", None, inv["name"], detail={"task": old["title"][:200], "to": shown, "from": {
            k: trt(old[k]) if k == "due" else old[k] for k in shown}})
    return listing(iid)


@router.delete("/{iid}/tasks/{tid}")
def delete_task(iid: str, tid: str, request: Request):
    user, inv, old = need(request, "analyst"), the_case(iid), _task(iid, tid)
    if old["kind"] != "own":
        raise HTTPException(400, "a playbook task stays: set it to “not needed” with a reason")
    with store.db() as c:
        c.execute("DELETE FROM case_tasks WHERE id=?", (tid,))
    hxstore.audit(user, "case.task.delete", None, inv["name"], detail={"task": old["title"], "status": old["status"], "note": old["note"][:500]})
    return listing(iid)
