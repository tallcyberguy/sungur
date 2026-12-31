"""Closing a case: what is still open, the closing criteria of its playbooks, lessons learned. /api/investigations/{iid}/closing and /close.

- Sungur looks at the case each time: collections, hosts contained on HX, tasks, conclusions, final report, response times, custody.
- A person confirms the closing criteria of the playbooks and writes down the lessons learned.
- Open points do not stop anybody: the case is closed with a note that says why. The note and the open points stay with the case.
- What does stop it: no outcome, a numbered case without severity, P1 and P2 without the name of who approved it, a running pipeline.
- Nothing came of it (false positive, not confirmed): only the points that matter then are looked at.

Roles: viewer reads; analyst writes and closes. Closed and restricted cases: access.py, by the path.
"""
import datetime as dt
import hashlib
import json
import time

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel

from . import casealerts, casetasks, custody, hxstore, responselog, store, wordreport
from .casefile import APPROVED, OUTCOMES, TRT, need_open, record, the_case, trt
from .hxapi import FAILED, need

router = APIRouter(prefix="/api/investigations/{iid}")
NOTHING = ("false_positive", "not_confirmed")  # outcomes after which there is nothing to report or to learn from
REPORTED = ("P1", "P2", "P3")  # P4 has no report of its own
TIMES = ("detected", "contained", "recovered")
LESSONS = {"held": "date", "people": "who took part", "good": "what went well", "improve": "what to improve"}
LONG = 5000

SCHEMA = """
CREATE TABLE IF NOT EXISTS closing_marks(investigation TEXT, key TEXT, at REAL, by TEXT, PRIMARY KEY(investigation, key));
CREATE TABLE IF NOT EXISTS lessons(investigation TEXT PRIMARY KEY, held TEXT DEFAULT '', people TEXT DEFAULT '', good TEXT DEFAULT '', improve TEXT DEFAULT '',
  updated REAL, updated_by TEXT);
CREATE TABLE IF NOT EXISTS closings(investigation TEXT, at REAL, by TEXT, outcome TEXT, note TEXT, points TEXT);
CREATE INDEX IF NOT EXISTS closings_inv ON closings(investigation);
"""


def init():
    with store.db() as c:
        c.executescript(SCHEMA)


def forget(iid):
    with store.db() as c:
        for t in ("closing_marks", "lessons", "closings"):
            c.execute(f"DELETE FROM {t} WHERE investigation=?", (iid,))


# ---------------- reading ----------------

def few(names, n=5): return ", ".join(names[:n]) + (f" and {len(names) - n} more" if len(names) > n else "")


def hosts_on_hx(iid):
    """(hosts of the case that are still contained, hosts with a request nobody has decided). A host belongs to the case when a
    containment was asked for it from here, or an alert or a collection from HX is in it. The state is the last one Sungur read."""
    with store.db() as c:
        still = c.execute("SELECT DISTINCT h.hostname, h.agent_id FROM hx_hosts h JOIN ("
                          "SELECT tenant_id, agent_id FROM hx_contain WHERE investigation=? UNION SELECT tenant_id, agent_id FROM case_alerts WHERE investigation=? UNION "
                          "SELECT j.tenant_id, j.agent_id FROM hx_jobs j JOIN cases k ON k.id = j.case_id WHERE k.investigation=?) x "
                          "ON x.tenant_id = h.tenant_id AND x.agent_id = h.agent_id "
                          "WHERE h.containment_state NOT IN ('normal', '') ORDER BY h.hostname", (iid, iid, iid)).fetchall()
        asked = c.execute("SELECT DISTINCT hostname, agent_id FROM hx_contain WHERE investigation=? AND state='pending' ORDER BY hostname", (iid,)).fetchall()
    return [r["hostname"] or r["agent_id"] for r in still], [r["hostname"] or r["agent_id"] for r in asked]


def lessons(iid):
    with store.db() as c:
        r = c.execute("SELECT * FROM lessons WHERE investigation=?", (iid,)).fetchone()
    d = {k: r[k] if r else "" for k in LESSONS}
    return {**d, "updated_trt": trt(r["updated"]) if r else None, "updated_by": r["updated_by"] if r else None,
            "missing": [LESSONS[k] for k in ("held", "people", "improve") if not d[k]]}


def criteria(iid):
    """The closing criteria of the playbooks as the case got them, with who confirmed each."""
    with store.db() as c:
        books = [json.loads(r["doc"]) for r in c.execute("SELECT doc FROM case_playbooks WHERE investigation=? ORDER BY added", (iid,))]
        marks = {r["key"]: r for r in c.execute("SELECT * FROM closing_marks WHERE investigation=?", (iid,))}
    out = {}
    for p in books:
        for text in p.get("closing") or []:
            k = hashlib.sha256(f"{p['key']}\n{text}".encode()).hexdigest()[:20]
            m = marks.get(k)
            out[k] = {"key": k, "playbook": p["title"], "text": text, "done": bool(m), "at_trt": trt(m["at"]) if m else None, "by": m["by"] if m else None}
    return list(out.values())


def look(inv):
    """[{key, ok, text, more, tab, always}]: what Sungur can tell by itself. always: also when nothing came of the case."""
    iid, sev, out = inv["id"], inv["severity"], []

    def point(key, tab, good, bad="", more="", always=False):
        out.append({"key": key, "ok": not bad, "text": bad or good, "more": more if bad else "", "tab": tab, "always": always})
    failed = [c["host"] or c["zip_name"] for c in store.list_cases() if c["investigation"] == iid and c["status"] == "failed"]
    point("evidence", "overview", "All collections are processed", failed and f"{len(failed)} collection{'s' if len(failed) > 1 else ''} could not be processed", few(failed), True)
    with store.db() as c:
        coming = [r["hostname"] for r in c.execute("SELECT DISTINCT hostname, state FROM hx_jobs WHERE investigation=? AND case_id IS NULL ORDER BY hostname", (iid,)) if r["state"] not in FAILED]
    if coming:
        point("coming", "acquisitions", "", f"A triage package is still on its way: {few(coming)}", "Once the case is closed, it no longer goes into it", True)
    still, asked = hosts_on_hx(iid)
    point("contained", "response", "No host of the case is contained on HX", still and f"Still contained on HX: {few(still)}", "As Sungur last read it from the controller", True)
    if asked:
        point("asked", "response", "", f"A containment or release waits for an admin: {few(asked)}", "Once the case is closed, it no longer goes into its response log", True)
    tasks = casetasks.tasks(inv)
    left = [t["title"] for t in tasks if t["status"] not in casetasks.FINISHED]
    if tasks:
        point("tasks", "tasks", "All tasks are finished", left and f"{len(left)} of {len(tasks)} tasks are not finished", few(left), True)
    with store.db() as c:
        n = [r["title"] for r in c.execute("SELECT title FROM conclusions WHERE investigation=? AND status='open' ORDER BY created", (iid,))]
    point("conclusions", "conclusions", "No open conclusions", n and f"{len(n)} open conclusion{'s' if len(n) > 1 else ''}", few(n))
    if inv["number"]:  # without one it is a look at some evidence, not a case with a customer
        who = [x["no"] or x["name"] for x in custody.listing(iid) if not x["struck"] and not x["who"]]
        point("custody", "custody", "Every piece of evidence has a collector", who and f"Nobody is named as the collector of {few(who)}")
    if inv["number"] and sev in REPORTED:
        have = wordreport.versions(iid)
        point("report", "report", "There is a final report", not any(v["final"] for v in have) and "No final report",
              f"The latest version is {have[-1]['label']}, a draft" if have else "No version was made yet")
    if inv["number"] and sev in APPROVED:
        with store.db() as c:
            at = responselog.times(c, iid)
        gone = [responselog.TIMES[k] for k in TIMES if k not in at]
        point("times", "response", "The response times are written down", gone and f"No time for: {', '.join(gone)}")
        lost = lessons(iid)["missing"]
        point("lessons", "lessons", "Lessons learned are written down", lost and ("No lessons learned" if len(lost) == 3 else f"Lessons learned: {', '.join(lost)} missing"))
    return out


def open_points(inv, outcome):
    """What is still open for this outcome, as texts."""
    short = outcome in NOTHING
    return [x["text"] + (f" ({x['more']})" if x["more"] and x["key"] in ("evidence", "tasks", "conclusions") else "") for x in look(inv) if not x["ok"] and (x["always"] or not short)] + (
        [] if short else [f"Not confirmed: {x['text']}" for x in criteria(inv["id"]) if not x["done"]])


def card(iid):
    """For the card on the Overview tab: the latest closing, and whether there are lessons learned."""
    with store.db() as c:
        r = c.execute("SELECT * FROM closings WHERE investigation=? ORDER BY at DESC LIMIT 1", (iid,)).fetchone()
    x = lessons(iid)
    return {"closing": {"note": r["note"], "points": json.loads(r["points"])} if r else None,
            "lessons": {"held": x["held"], "complete": not x["missing"]} if x["updated_trt"] else None}


@router.get("/closing")
def page(iid: str):
    inv = the_case(iid)
    with store.db() as c:
        alerts = len(casealerts.still_open(c, iid))
    return {"points": look(inv), "criteria": criteria(iid), "lessons": lessons(iid), "short": NOTHING, "alerts": alerts, "close_as": casealerts.CLOSE_AS}


# ---------------- writing ----------------

class Mark(BaseModel):
    done: bool


@router.put("/closing/criteria/{key}")
def confirm(iid: str, key: str, req: Mark, request: Request):
    user, inv = need(request, "analyst"), the_case(iid)
    x = next((x for x in criteria(iid) if x["key"] == key), None)
    if not x:
        raise HTTPException(404, "criterion not found")
    if x["done"] != req.done:
        with store.db() as c:
            if req.done:
                c.execute("INSERT OR IGNORE INTO closing_marks VALUES(?,?,?,?)", (iid, key, time.time(), user))
            else:
                c.execute("DELETE FROM closing_marks WHERE investigation=? AND key=?", (iid, key))
        hxstore.audit(user, "case.criterion", None, inv["name"], detail={"criterion": x["text"][:500], "confirmed": req.done}, investigation=iid)
    return page(iid)


class Lessons(BaseModel):
    held: str = ""
    people: str = ""
    good: str = ""
    improve: str = ""


@router.put("/closing/lessons")
def write_lessons(iid: str, req: Lessons, request: Request):
    user, inv = need(request, "analyst"), the_case(iid)
    f = {k: v.strip() for k, v in req.model_dump().items()}
    if f["held"]:
        try:
            day = dt.datetime.strptime(f["held"], "%Y-%m-%d").date()
        except ValueError:
            raise HTTPException(400, "the date looks like 2027-01-31")
        if not 2000 <= day.year or day > dt.datetime.now(TRT).date():
            raise HTTPException(400, "the date of the meeting is in the future or wrong")
    for k, n in (("people", 1000), ("good", LONG), ("improve", LONG)):
        if len(f[k]) > n:
            raise HTTPException(400, f"{LESSONS[k]}: at most {n} characters")
    old = lessons(iid)
    new = {k: v for k, v in f.items() if v != old[k]}
    if new:
        with store.db() as c:
            c.execute("INSERT INTO lessons VALUES(?,?,?,?,?,?,?) ON CONFLICT(investigation) DO UPDATE SET held=excluded.held, people=excluded.people, "
                      "good=excluded.good, improve=excluded.improve, updated=excluded.updated, updated_by=excluded.updated_by", (iid, *f.values(), time.time(), user))
        hxstore.audit(user, "case.lessons", None, inv["name"], detail={"to": {k: v[:500] for k, v in new.items()}, "from": {k: old[k][:500] for k in new}}, investigation=iid)
    return page(iid)


class Closing(BaseModel):
    outcome: str
    approver: str = ""
    note: str = ""
    alerts: bool = False  # close its HX alerts as well


@router.post("/close")
def close(iid: str, req: Closing, request: Request):
    user, inv, approver, note = need(request, "analyst"), need_open(iid), req.approver.strip()[:200], req.note.strip()
    if req.outcome not in OUTCOMES:
        raise HTTPException(400, "choose an outcome")
    if inv["number"] and not inv["severity"]:
        raise HTTPException(400, "set the severity first: it decides whether closing needs an approval")
    if inv["severity"] in APPROVED and not approver:
        raise HTTPException(400, f"a {inv['severity']} case is closed with an approval: write the name of the person who gave it")
    if len(note) > 2000:
        raise HTTPException(400, "the closing note has at most 2000 characters")
    if any(c["investigation"] == iid and c["status"] in ("queued", "running") for c in store.list_cases()):
        raise HTTPException(409, "evidence of this case is still being processed")
    points = open_points(inv, req.outcome)
    if points and not note:
        raise HTTPException(400, f"{len(points)} open point{'s' if len(points) > 1 else ''}: write in the closing note why the case is closed like this")
    now = time.time()
    with store.db() as c:
        c.execute("INSERT INTO closings VALUES(?,?,?,?,?,?)", (iid, now, user, req.outcome, note, json.dumps(points, ensure_ascii=False)))
    store.update_investigation(iid, status="closed", outcome=req.outcome, approver=approver, closed=now, closed_by=user)
    hxstore.audit(user, "case.close", None, inv["name"], detail={"number": inv["number"], "outcome": req.outcome, "approver": approver, "note": note, "open": [p[:300] for p in points[:50]]})
    if req.alerts:
        casealerts.close_with(iid, req.outcome, user)
    return record(iid)
