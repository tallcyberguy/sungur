"""What the team did in a case, and when: /api/investigations/{iid}/response, and the time limits at /api/response-limits.

- An entry is an action (containment, eradication, recovery), a notification of the customer, or something else such as a
  decision. The first notification is the first word to the customer, every later one counts as a status update.
- A containment or release that an admin approves on HX writes its own entry when the request named the case (hxapi.py).
  Time and names of such an entry stay as they are.
- Milestones are set by hand, except the first notification, which comes from the log.
- Limits count from the detection, or from the opening of the case while no detection time is set. Days are calendar days.
  Sungur brings no limits of its own: an admin sets them.

Roles: viewer reads; analyst writes; admin sets the limits. Closed and restricted cases: access.py, by the path.
"""
import json
import time

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel

from . import access, auth, hxstore, store
from .casefile import SEVERITIES, epoch, the_case, trt
from .hxapi import need

router = APIRouter(prefix="/api")
KINDS = ("notification", "containment", "eradication", "recovery", "other")
TIMES = {"started": "Attack started", "detected": "Detected", "responded": "First response", "confirmed": "Incident confirmed",
         "contained": "Contained", "recovered": "Back in service"}
LIMITS = {"response": "First response", "notice": "First notification", "update": "Status update"}
TEXTS = {"text": 2000, "who": 200, "approver": 200, "contact": 300}
MAX_ENTRIES, MAX_MINUTES = 2000, 366 * 1440

SCHEMA = """
CREATE TABLE IF NOT EXISTS response_log(id TEXT PRIMARY KEY, investigation TEXT, kind TEXT, at REAL, text TEXT, who TEXT DEFAULT '', approver TEXT DEFAULT '',
  contact TEXT DEFAULT '', ref TEXT, created REAL, created_by TEXT, updated REAL, updated_by TEXT);
CREATE INDEX IF NOT EXISTS response_log_inv ON response_log(investigation);
CREATE UNIQUE INDEX IF NOT EXISTS response_log_ref ON response_log(ref);
CREATE TABLE IF NOT EXISTS response_times(investigation TEXT, key TEXT, at REAL, by TEXT, PRIMARY KEY(investigation, key));
CREATE TABLE IF NOT EXISTS response_limits(severity TEXT PRIMARY KEY, doc TEXT);
"""


def init():
    with store.db() as c:
        c.executescript(SCHEMA)


def forget(iid):
    with store.db() as c:
        c.execute("DELETE FROM response_log WHERE investigation=?", (iid,))
        c.execute("DELETE FROM response_times WHERE investigation=?", (iid,))


# ---------------- reading ----------------

def limits(c):
    """{severity: {response, notice, update}} in minutes; what is not set is not in it."""
    return {r["severity"]: json.loads(r["doc"]) for r in c.execute("SELECT * FROM response_limits")}


def entries(iid):
    with store.db() as c:
        rows = c.execute("SELECT * FROM response_log WHERE investigation=? ORDER BY at, created", (iid,)).fetchall()
    return [{**{k: r[k] for k in ("id", "kind", "at", "text", "who", "approver", "contact", "created_by", "updated_by")},
             "at_trt": trt(r["at"]), "auto": bool(r["ref"])} for r in rows]


def times(c, iid): return {r["key"]: r["at"] for r in c.execute("SELECT key, at FROM response_times WHERE investigation=?", (iid,))}


def checks(inv, by, at, first, last, now):
    """The limits of a case. by: limits of its severity; at: its milestones; first, last: its notifications.
    [{key, label, due, done, state}]; state: met, late, overdue or running."""
    out, start = [], at.get("detected") or inv["created"]
    for key, done in (("response", at.get("responded")), ("notice", first)):
        if by.get(key):
            due = start + by[key] * 60
            state = ("met" if done <= due else "late") if done else "overdue" if now > due else "running"
            out.append({"key": key, "label": LIMITS[key], "due": due, "done": done, "state": state})
    if by.get("update") and last and not at.get("recovered"):  # nothing to report regularly once the service is back
        due = last + by["update"] * 60
        out.append({"key": "update", "label": LIMITS["update"], "due": due, "done": None, "state": "overdue" if now > due else "running"})
    # a closed case has nothing to chase
    return [x for x in out if x["done"] or inv["status"] != "closed"]


def overdue(c):
    """{investigation: [labels]} of open cases, for lists."""
    now, out, no, by = time.time(), {}, access.hidden(c), limits(c)
    if not by:
        return out
    at, said = {}, {r["investigation"]: r for r in c.execute("SELECT investigation, min(at) AS first, max(at) AS last FROM response_log "
                                                             "WHERE kind='notification' GROUP BY investigation")}
    for r in c.execute("SELECT * FROM response_times"):
        at.setdefault(r["investigation"], {})[r["key"]] = r["at"]
    for inv in c.execute("SELECT id, created, severity, status FROM investigations WHERE status != 'closed'"):
        if inv["id"] in no or inv["severity"] not in by:
            continue
        n = said.get(inv["id"])
        late = [x["label"] for x in checks(inv, by[inv["severity"]], at.get(inv["id"], {}), n and n["first"], n and n["last"], now) if x["state"] == "overdue"]
        if late:
            out[inv["id"]] = late
    return out


def _odd(at, opened):
    """Times that cannot be in this order: said on the page, not refused."""
    pairs = [("started", "detected")] + [("detected", k) for k in ("responded", "confirmed", "contained", "recovered")] + [("contained", "recovered")]
    out = [f"“{TIMES[b]}” is before “{TIMES[a]}”" for a, b in pairs if a in at and b in at and at[b] < at[a]]
    if at.get("detected", 0) > opened + 60:  # the case time has seconds, the other one has not
        out.append("“Detected” is after the case was opened")
    return out


def state(inv):
    """Entries, milestones and limits of a case, for the page and the report."""
    log = entries(inv["id"])
    with store.db() as c:
        at, by = times(c, inv["id"]), limits(c)
    told = [e["at"] for e in log if e["kind"] == "notification"]
    first, last = (told[0], told[-1]) if told else (None, None)

    def lasts(kind): return max((e["at"] for e in log if e["kind"] == kind), default=None)
    # offered as a button, never taken over by itself: the last entry is not always the end of the work
    offer = {"responded": inv["created"], "contained": lasts("containment"), "recovered": lasts("recovery")}
    sure = at.get("confirmed") or at.get("detected")
    spans = [("Attack start to detection", at.get("started"), at.get("detected")), ("Confirmation to containment", sure, at.get("contained")),
             ("Confirmation to closing", sure, inv["closed"] if inv["status"] == "closed" else None)]
    return {"entries": log, "milestones": [{"key": k, "label": v, "at": at.get(k), "at_trt": trt(at.get(k)),
                                            "offer_trt": None if at.get(k) else trt(offer.get(k))} for k, v in TIMES.items()],
            "informed": first, "informed_trt": trt(first), "opened": inv["created"], "opened_trt": trt(inv["created"]), "from_detection": "detected" in at,
            "limits": [{**x, "due_trt": trt(x["due"]), "done_trt": trt(x["done"])} for x in checks(
                inv, by.get(inv["severity"] or "", {}), at, first, last, time.time())],
            "limits_set": bool(by), "spans": [{"label": n, "minutes": int((b - a) // 60)} for n, a, b in spans if a and b and b >= a],
            "odd": _odd(at, inv["created"])}


@router.get("/investigations/{iid}/response")
def page(iid: str):
    inv = the_case(iid)
    return {**state(inv), "kinds": KINDS, "people": [n for n in auth.accounts_active() if auth.has_role(n, "analyst") and access.allowed(inv, n)]}


# ---------------- writing ----------------

def _past(text, what):
    at = epoch(text, what)
    if at and at > time.time() + 300:  # clocks differ a little
        raise HTTPException(400, f"{what} is in the future: the log is for what has happened")
    return at


class Entry(BaseModel):
    kind: str | None = None
    at_trt: str | None = None  # "2027-01-31T14:30", Turkish time
    text: str | None = None
    who: str | None = None
    approver: str | None = None
    contact: str | None = None  # of a notification: who was told, and how


def _checked(req, old):
    f = {k: v.strip() for k, v in req.model_dump().items() if v is not None}
    for k, n in TEXTS.items():
        if len(f.get(k, "")) > n:
            raise HTTPException(400, f"{k}: at most {n} characters")
    if "kind" in f and f["kind"] not in KINDS:
        raise HTTPException(400, f"kind must be one of {', '.join(KINDS)}")
    if not f.get("text", "x"):
        raise HTTPException(400, "write what was done")
    if "at_trt" in f:
        f["at"] = _past(f.pop("at_trt"), "the time")
        if not f["at"]:
            raise HTTPException(400, "the entry needs a time")
        if old and trt(f["at"]) == trt(old["at"]):  # the form knows minutes only
            del f["at"]
    f = {k: v for k, v in f.items() if v != (old or {}).get(k)}
    if old and old["ref"] and {"at", "who", "approver"} & set(f):
        raise HTTPException(400, "time and names of this entry come from Trellix HX and stay as they are")
    return f


@router.post("/investigations/{iid}/response")
def add(iid: str, req: Entry, request: Request):
    user, inv = need(request, "analyst"), the_case(iid)
    f, now = _checked(req, None), time.time()
    for k, what in (("kind", "what kind of entry it is"), ("at", "when it was"), ("text", "what was done")):
        if not f.get(k):
            raise HTTPException(400, f"write {what}")
    f = {"who": user, **{k: v for k, v in f.items() if v}, "id": hxstore.new_id(), "investigation": iid, "created": now, "created_by": user, "updated": now}
    with store.db() as c:
        if c.execute("SELECT count(*) FROM response_log WHERE investigation=?", (iid,)).fetchone()[0] >= MAX_ENTRIES:
            raise HTTPException(400, f"a case has at most {MAX_ENTRIES} entries")
        c.execute(f"INSERT INTO response_log({','.join(f)}) VALUES({','.join('?' * len(f))})", tuple(f.values()))
    hxstore.audit(user, "response.add", None, inv["name"], detail={"kind": f["kind"], "at": trt(f["at"]), "text": f["text"][:500]})
    return page(iid)


def _entry(iid, rid):
    with store.db() as c:
        r = c.execute("SELECT * FROM response_log WHERE id=? AND investigation=?", (rid, iid)).fetchone()
    if not r:
        raise HTTPException(404, "no such entry")
    return dict(r)


def _shown(e, keys): return {k: trt(e[k]) if k == "at" else (e[k] or "")[:500] for k in keys}


@router.patch("/investigations/{iid}/response/{rid}")
def change(iid: str, rid: str, req: Entry, request: Request):
    user, inv, old = need(request, "analyst"), the_case(iid), _entry(iid, rid)
    f = _checked(req, old)
    if f:
        with store.db() as c:
            c.execute(f"UPDATE response_log SET {','.join(k + '=?' for k in f)}, updated=?, updated_by=? WHERE id=?", (*f.values(), time.time(), user, rid))
        hxstore.audit(user, "response.change", None, inv["name"], detail={"entry": old["text"][:200], "from": _shown(old, f), "to": _shown(f, f)})
    return page(iid)


@router.delete("/investigations/{iid}/response/{rid}")
def remove(iid: str, rid: str, request: Request):
    user, inv, old = need(request, "analyst"), the_case(iid), _entry(iid, rid)
    with store.db() as c:
        c.execute("DELETE FROM response_log WHERE id=?", (rid,))
    hxstore.audit(user, "response.delete", None, inv["name"], detail=_shown(old, ("kind", "at", "text", "who", "approver", "contact")))
    return page(iid)


class At(BaseModel):
    at_trt: str = ""  # "" takes the time away


@router.put("/investigations/{iid}/response/times/{key}")
def set_time(iid: str, key: str, req: At, request: Request):
    user, inv = need(request, "analyst"), the_case(iid)
    if key not in TIMES:
        raise HTTPException(404, "no such milestone")
    at = _past(req.at_trt.strip(), TIMES[key])
    with store.db() as c:
        old = times(c, iid).get(key)
        if at:
            c.execute("INSERT OR REPLACE INTO response_times VALUES(?,?,?,?)", (iid, key, at, user))
        else:
            c.execute("DELETE FROM response_times WHERE investigation=? AND key=?", (iid, key))
    if at != old:
        hxstore.audit(user, "response.time", None, inv["name"], detail={"milestone": TIMES[key], "from": trt(old), "to": trt(at)}, investigation=iid)
    return page(iid)


def from_hx(r, user, controller):
    """An approved containment or release (row of hx_contain) goes into the log of its case. True when it did.
    Runs for the approver, who may not see a restricted case: so it asks the database, not the access rules."""
    with store.db() as c:
        inv = c.execute("SELECT id, name, status FROM investigations WHERE id=?", (r["investigation"],)).fetchone()
        if not inv or inv["status"] == "closed":
            return False
        host, on = r["hostname"] or r["agent_id"], r["action"] == "contain"
        done = controller == "contained" if on else controller in (None, "", "normal")
        # Turkish, as the report is; the text can be changed on the page
        text = (f"{host}: Trellix HX ile ağdan izole edildi." if on else f"{host}: Trellix HX izolasyonu kaldırıldı.") if done else (
            f"{host}: Trellix HX {'izolasyon' if on else 'izolasyonu kaldırma'} komutu gönderildi (denetleyicideki durum: {controller or 'bilinmiyor'}).")
        now = time.time()
        n = c.execute("INSERT OR IGNORE INTO response_log(id, investigation, kind, at, text, who, approver, ref, created, created_by, updated) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                      (hxstore.new_id(), inv["id"], "containment" if on else "recovery", now, text, r["requested_by"], user, r["id"], now, "Trellix HX", now)).rowcount
    if n:
        hxstore.audit(user, "response.add", r["tenant_id"], inv["name"], detail={"from": "Trellix HX", "request": r["id"], "text": text}, investigation=inv["id"])
    return bool(n)


# ---------------- API: the limits ----------------

@router.get("/response-limits")
def get_limits():
    with store.db() as c:
        return {"limits": limits(c), "severities": SEVERITIES, "kinds": LIMITS}


class Limits(BaseModel):
    limits: dict[str, dict[str, int | None]]


@router.put("/response-limits")
def put_limits(req: Limits, request: Request):
    user, new = need(request, "admin"), {}
    for s, by in req.limits.items():
        if s not in SEVERITIES or set(by) - set(LIMITS):
            raise HTTPException(400, "unknown severity or limit")
        if any(v is not None and not 1 <= v <= MAX_MINUTES for v in by.values()):
            raise HTTPException(400, "a limit is between one minute and a year")
        if any(by.values()):
            new[s] = {k: v for k, v in by.items() if v}
    with store.db() as c:
        c.execute("BEGIN IMMEDIATE")
        old = limits(c)
        c.execute("DELETE FROM response_limits")
        c.executemany("INSERT INTO response_limits VALUES(?,?)", [(s, json.dumps(v)) for s, v in new.items()])
        c.execute("COMMIT")
    hxstore.audit(user, "response.limits", None, "time limits", detail={"from": old, "to": new})
    return get_limits()
