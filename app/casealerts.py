"""HX alerts of a case: open a case from an alert group, or add the group to an open case.

- The case keeps its own copy of what an alert said (host, detection, time, command line). The SOC status stays with the alert.
- Alerts that were "new" become "investigating" and get the analyst as assignee. Nothing changes on the HX controller.
- "Detected" of a new case is the time HX reported the first of the alerts, unless the analyst writes another one.
- With "collect a triage package" the host is asked for one, and it goes into the case once it is downloaded (hxsync.py).
- When the case is closed the alerts can be closed with it (closing.py).
- An alert group is in the Word report (wordreport.py) unless somebody takes it out there.

Roles: viewer reads; analyst writes. A case that somebody may not see is not mentioned to them, neither on the alert nor in a list.
"""
import datetime as dt
import time

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel

from . import access, casefile, hxapi, hxstore, responselog, store
from .casefile import the_case, trt
from .hxapi import need

router = APIRouter(prefix="/api")
SAME = ("tenant_id", "agent_id", "source", "event_type", "title")  # repeats of one detection on one host (hxstore.GROUP_KEY without the status)
CLOSE_AS = {"resolved": "closed: true positive", "false_positive": "closed: false positive"}  # the other outcomes do not say what the alerts were


def forget(iid):
    with store.db() as c:
        c.execute("DELETE FROM case_alerts WHERE investigation=?", (iid,))
        c.execute("UPDATE hx_jobs SET investigation=NULL, auto_case=0 WHERE investigation=?", (iid,))


def _seconds(text):
    """HX time (UTC, "2026-12-01T00:01:00.000Z") as epoch seconds, or None."""
    try:
        t = dt.datetime.fromisoformat((text or "").replace("Z", "+00:00"))
        return (t if t.tzinfo else t.replace(tzinfo=dt.timezone.utc)).timestamp()
    except ValueError:
        return None


# ---------------- reading ----------------

def groups(iid):
    """The alerts of a case, repeats together, first one first. status: how many have which SOC status now. in_report: until one of them
    is taken out; repeats added later follow the group."""
    with store.db() as c:
        rows = c.execute("SELECT k.*, a.soc_status, h.ip FROM case_alerts k LEFT JOIN hx_alerts a ON a.tenant_id = k.tenant_id AND a.alert_id = k.alert_id "
                         "LEFT JOIN hx_hosts h ON h.tenant_id = k.tenant_id AND h.agent_id = k.agent_id "
                         "WHERE k.investigation=? ORDER BY k.reported_at, k.alert_id", (iid,)).fetchall()
    names, out = hxstore.tenant_names(), {}
    for r in rows:
        g = out.setdefault(tuple(r[k] for k in SAME) if r["agent_id"] else r["alert_id"], {
            **{k: r[k] for k in SAME}, "tenant": names.get(r["tenant_id"]), "host": r["hostname"] or r["agent_id"] or "", "ip": r["ip"] or "", "n": 0, "what": [], "users": [], "status": {}, "in_report": True,
            "first_trt": trt(_seconds(r["reported_at"])), "added_by": r["by"]})
        g["n"] += 1
        g["last_trt"], g["alert_id"] = trt(_seconds(r["reported_at"])), r["alert_id"]
        s = r["soc_status"] or "no longer in Sungur"
        g["status"][s] = g["status"].get(s, 0) + 1
        if r["what"] and r["what"] not in g["what"] and len(g["what"]) < 5:
            g["what"].append(r["what"])
        if r["user"] and r["user"] not in g["users"] and len(g["users"]) < 5:
            g["users"].append(r["user"])
        g["in_report"] = g["in_report"] and bool(r["in_report"])
    return list(out.values())


def still_open(c, iid):
    return [(r["tenant_id"], r["alert_id"]) for r in c.execute(
        "SELECT k.tenant_id, k.alert_id FROM case_alerts k JOIN hx_alerts a ON a.tenant_id = k.tenant_id AND a.alert_id = k.alert_id "
        "WHERE k.investigation=? AND a.soc_status NOT LIKE 'closed%'", (iid,))]


@router.get("/investigations/{iid}/alerts")
def listing(iid: str):
    the_case(iid)
    return {"groups": groups(iid)}


class Picked(BaseModel):
    tenant_id: str
    ids: list[int]


def _alerts(req):
    """The picked alerts, first one first, of one host."""
    hxapi.tenant_or_404(req.tenant_id)
    ids = list(dict.fromkeys(req.ids))
    if not 0 < len(ids) <= hxstore.GROUP_IDS_MAX:
        raise HTTPException(400, f"give 1 to {hxstore.GROUP_IDS_MAX} alert ids")
    out = []
    with store.db() as c:
        for i in range(0, len(ids), 500):
            part = ids[i:i + 500]
            out += [dict(r) for r in c.execute("SELECT a.*, h.hostname FROM hx_alerts a LEFT JOIN hx_hosts h ON h.tenant_id = a.tenant_id AND h.agent_id = a.agent_id "
                                               f"WHERE a.tenant_id=? AND a.alert_id IN ({','.join('?' * len(part))})", (req.tenant_id, *part))]
    if len(out) != len(ids):
        raise HTTPException(404, "alert not found")
    if len({a["agent_id"] for a in out}) > 1:
        raise HTTPException(400, "these alerts are from more than one host")
    return sorted(out, key=lambda a: (a["reported_at"] or "", a["alert_id"]))


@router.post("/hx/case-draft")
def draft(req: Picked, request: Request):
    """What the dialog starts with, and the open cases these alerts can be added to. likely: the one that has this host already."""
    need(request, "analyst")
    rows = _alerts(req)
    first, agent = rows[0], rows[0]["agent_id"]
    host = first["hostname"] or agent or ""
    mine = [u["code"] for u in casefile.customers() if u["tenant_id"] == req.tenant_id]
    d = hxapi.containment_cases(req.tenant_id, agent, request) if agent else {
        "cases": [{k: i[k] for k in ("id", "name", "number")} for i in store.list_investigations() if i["status"] != "closed" and hxapi._case_fits(i, req.tenant_id)], "likely": None}
    if agent and not d["likely"]:
        ids = {x["id"] for x in d["cases"]}
        with store.db() as c:
            d["likely"] = next((r[0] for r in c.execute("SELECT investigation FROM case_alerts WHERE tenant_id=? AND agent_id=? ORDER BY added DESC", (req.tenant_id, agent)) if r[0] in ids), None)
    return {"n": len(rows), "host": host, "agent": agent, "name": (f"{first['title']} on {host}" if host else first["title"])[:200],
            "customer": mine[0] if len(mine) == 1 else "", "detected_trt": trt(_seconds(first["reported_at"])), **d}


# ---------------- writing ----------------

def link(iid, rows, user):
    """Put the alerts into the case. Returns how many were not in it yet."""
    now, inv = time.time(), the_case(iid)
    with store.db() as c:
        c.execute("BEGIN IMMEDIATE")
        try:
            new = [a for a in rows if c.execute(
                "INSERT OR IGNORE INTO case_alerts(investigation, tenant_id, alert_id, agent_id, hostname, source, event_type, title, reported_at, what, user, added, by) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)", (iid, a["tenant_id"], a["alert_id"], a["agent_id"], a["hostname"], a["source"], a["event_type"], a["title"], a["reported_at"],
                                                     *(x[:2000] for x in hxapi._what(a["raw"])), now, user)).rowcount]
            taken = [a["alert_id"] for a in rows if c.execute(
                "UPDATE hx_alerts SET soc_status='investigating', assignee=COALESCE(NULLIF(assignee, ''), ?), updated=? WHERE tenant_id=? AND alert_id=? AND soc_status='new'",
                (user, now, a["tenant_id"], a["alert_id"])).rowcount]
            c.execute("COMMIT")
        except BaseException:
            c.execute("ROLLBACK")
            raise
    tid = rows[0]["tenant_id"]
    if new:
        hxstore.audit(user, "case.alerts.add", tid, inv["name"], detail={"host": new[0]["hostname"] or new[0]["agent_id"], "titles": sorted({a["title"] or "" for a in new})[:20],
                                                                         "alerts": [a["alert_id"] for a in new]}, investigation=iid)
    if taken:
        hxstore.audit(user, "alert.update", tid, f"{len(taken)} alerts", detail={"soc_status": "investigating", "alerts": taken}, investigation=iid)
    return len(new)


def collect(iid, rows, request):
    """Ask the host for a triage package that goes into this case. A sentence for the analyst; the case is there either way."""
    tid, agent = rows[0]["tenant_id"], rows[0]["agent_id"]
    if not agent:
        return "No triage package: these alerts name no host."
    try:
        job = hxapi.triage(tid, agent, hxapi.TriageReq(), request)["job"]
    except HTTPException as e:
        return f"The triage package was not requested: {e.detail}"
    hxstore.update_job(job, fetch=1, auto_case=1, investigation=iid)
    return "A triage package was requested. It goes into this case once the host has sent it."


class OpenReq(Picked):
    case: casefile.NewCase
    detected_trt: str = ""
    triage: bool = False


@router.post("/hx/case")
def open_from(req: OpenReq, request: Request):
    user, rows = need(request, "analyst"), _alerts(req)
    if not hxapi._case_fits({"customer": req.case.customer}, req.tenant_id):
        raise HTTPException(400, "this customer has another HX tenant than the alerts")
    responselog._past(req.detected_trt.strip(), responselog.TIMES["detected"])  # before there is a case with a number
    out = casefile.open_case(req.case, request)
    link(out["id"], rows, user)
    if req.detected_trt.strip():
        responselog.set_time(out["id"], "detected", responselog.At(at_trt=req.detected_trt), request)
    return {**out, "message": collect(out["id"], rows, request) if req.triage else ""}


class AddReq(Picked):
    triage: bool = False


@router.post("/investigations/{iid}/alerts")
def add(iid: str, req: AddReq, request: Request):
    user, inv, rows = need(request, "analyst"), casefile.need_open(iid), _alerts(req)
    if not hxapi._case_fits(inv, req.tenant_id):
        raise HTTPException(400, "this case belongs to a customer with another HX tenant")
    n = link(iid, rows, user)
    return {"id": iid, "number": inv["number"], "added": n, "message": collect(iid, rows, request) if req.triage else ""}


class One(BaseModel):
    tenant_id: str
    alert_id: int


def _group(c, iid, req):
    """(the alert, SQL and its arguments for the alert and its repeats in this case)"""
    a = c.execute("SELECT * FROM case_alerts WHERE investigation=? AND tenant_id=? AND alert_id=?", (iid, req.tenant_id, req.alert_id)).fetchone()
    if not a:
        raise HTTPException(404, "alert not found")
    keys = SAME if a["agent_id"] else ("tenant_id", "alert_id")
    return a, " AND ".join(["investigation=?", *(f"{k} IS ?" for k in keys)]), (iid, *(a[k] for k in keys))


class Report(One):
    on: bool


@router.post("/investigations/{iid}/alerts/report")
def in_report(iid: str, req: Report, request: Request):
    """Put an alert and its repeats into the Word report, or leave them out."""
    user, inv = need(request, "analyst"), casefile.need_open(iid)
    with store.db() as c:
        a, same, args = _group(c, iid, req)
        c.execute(f"UPDATE case_alerts SET in_report=? WHERE {same}", (int(req.on), *args))
    hxstore.audit(user, "case.alerts.report", req.tenant_id, inv["name"], detail={"title": a["title"], "host": a["hostname"], "in_report": req.on}, investigation=iid)
    return {"groups": groups(iid)}


@router.post("/investigations/{iid}/alerts/remove")
def remove(iid: str, req: One, request: Request):
    """Take an alert and its repeats out of the case. Their SOC status stays."""
    user, inv = need(request, "analyst"), casefile.need_open(iid)
    with store.db() as c:
        a, same, args = _group(c, iid, req)
        gone = [r[0] for r in c.execute(f"DELETE FROM case_alerts WHERE {same} RETURNING alert_id", args)]
    hxstore.audit(user, "case.alerts.remove", req.tenant_id, inv["name"], detail={"title": a["title"], "host": a["hostname"], "alerts": gone}, investigation=iid)
    return {"groups": groups(iid)}


def close_with(iid, outcome, user):
    """The alerts of a closed case that are still open get the status its outcome stands for. Returns how many."""
    status = CLOSE_AS.get(outcome)
    if not status:
        return 0
    with store.db() as c:
        done = still_open(c, iid)
        c.executemany("UPDATE hx_alerts SET soc_status=?, updated=? WHERE tenant_id=? AND alert_id=?", [(status, time.time(), t, a) for t, a in done])
    for tid in sorted({t for t, _ in done}):
        ids = [a for t, a in done if t == tid]
        hxstore.audit(user, "alert.update", tid, f"{len(ids)} alerts", detail={"soc_status": status, "alerts": ids}, investigation=iid)
    return len(done)


# ---------------- on the alert list ----------------

def mark(rows):
    """cases of each alert or alert group: [{id, number, name, repeat}]. repeat: only an earlier alert of this detection is in that
    (open) case. Call it while a group still has its ids."""
    with store.db() as c:
        no = access.hidden(c)
        for a in rows:
            ids, seen = set(a.get("ids") or [a["alert_id"]]), {}
            for r in c.execute("SELECT k.investigation, k.alert_id, i.number, i.name, i.status FROM case_alerts k JOIN investigations i ON i.id = k.investigation "
                               "WHERE k.tenant_id=? AND k.source IS ? AND k.event_type IS ? AND k.title IS ? AND " + ("k.agent_id=?" if a["agent_id"] else "k.alert_id=?"),
                               (a["tenant_id"], a["source"], a["event_type"], a["title"], a["agent_id"] or a["alert_id"])):
                if r["investigation"] in no or not (r["alert_id"] in ids or r["status"] != "closed"):
                    continue
                x = seen.setdefault(r["investigation"], {"id": r["investigation"], "number": r["number"], "name": r["name"], "repeat": True})
                x["repeat"] = x["repeat"] and r["alert_id"] not in ids
            a["cases"] = list(seen.values())
    return rows
