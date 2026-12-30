"""The case record of an investigation: number, customer, severity, people, outcome, related cases. An investigation is the case.

Roles: viewer reads; analyst opens, changes and closes; admin reopens and deletes cases and keeps the customer list.
A restricted case (access.py) is seen by its owner and the people named on it only, and only the owner changes that. When the
owner's account is gone, someone with access to the server adds a person: python -m app.casefile allow <number or id> <user>

Case numbers look like 1121-ACME-2027-001: day of opening in Turkish time (month and day), customer code, year, and a counter
per customer and year. A number is given once, with the first customer, and never changes or comes back.
"""
import datetime as dt
import json
import re
import sys
import time

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel

from . import auth, hxstore, store
from .hxapi import need

router = APIRouter(prefix="/api")
TRT = dt.timezone(dt.timedelta(hours=3), "TRT")  # no summer time since 2016
CODE_RE = re.compile(r"[A-Z0-9]{2,12}", re.ASCII)
SEVERITIES = ("P1", "P2", "P3", "P4")
APPROVED = ("P1", "P2")  # closed only with the name of the person who approved it
PHASES = ("identification", "containment", "eradication", "recovery", "lessons learned")
OUTCOMES = {"resolved": "Resolved", "false_positive": "False positive", "handed_over": "Handed over to IT", "not_confirmed": "Not confirmed"}
CLASSES = ("Ransomware", "Malware", "Phishing", "Account compromise", "Data breach", "Denial of service", "Web attack",
           "Insider", "Unauthorised access", "Policy violation")  # suggestions, any text is allowed
TEXTS = {"itsm": 60, "classification": 100}

SCHEMA = """
CREATE TABLE IF NOT EXISTS customers(code TEXT PRIMARY KEY, name TEXT NOT NULL, tenant_id TEXT, created REAL, created_by TEXT);
CREATE TABLE IF NOT EXISTS case_counters(code TEXT, year INTEGER, n INTEGER, PRIMARY KEY(code, year));
CREATE TABLE IF NOT EXISTS case_relations(a TEXT, b TEXT, reason TEXT, by TEXT, at REAL, PRIMARY KEY(a, b));
"""


def init():
    with store.db() as c:
        c.executescript(SCHEMA)


def forget(iid):
    with store.db() as c:
        c.execute("DELETE FROM case_relations WHERE a=? OR b=?", (iid, iid))


def trt(epoch):
    return dt.datetime.fromtimestamp(epoch, TRT).strftime("%Y-%m-%d %H:%M") if epoch else None


def epoch(text, what):
    """Turkish time from a form ("2027-01-31T14:30") as epoch seconds; "" is None."""
    try:
        day = dt.datetime.strptime(text, "%Y-%m-%dT%H:%M").replace(tzinfo=TRT) if text else None
        if day and not 2000 <= day.year < 2100:  # a year half typed is 0202; such a time cannot be shown either
            raise ValueError
        return day.timestamp() if day else None
    except ValueError:
        raise HTTPException(400, f"{what} looks like 2027-01-31T14:30")


# ---------------- reading ----------------

def customers():
    with store.db() as c:
        return [dict(r) for r in c.execute("SELECT u.*, (SELECT count(*) FROM case_counters k WHERE k.code = u.code) AS used "
                                           "FROM customers u ORDER BY name COLLATE NOCASE")]


def public(inv, names=None):
    """The record as the pages need it. names: {customer code: name}, to ask for it once for a whole list."""
    names = {u["code"]: u["name"] for u in customers()} if names is None else names
    return {**{k: inv[k] for k in ("number", "customer", "itsm", "severity", "classification", "owner", "reviewer", "phase", "outcome",
                                   "approver", "closed_by", "created_by")},
            "customer_name": names.get(inv["customer"]), "restricted": bool(inv["restricted"]), "people": json.loads(inv["people"] or "[]"),
            "opened_trt": trt(inv["created"]), "closed_trt": trt(inv["closed"])}


def related(iid):
    with store.db() as c:
        rows = c.execute("SELECT * FROM case_relations WHERE a=? OR b=? ORDER BY at", (iid, iid)).fetchall()
    out = []
    for r in rows:
        x = store.get_investigation(r["b"] if r["a"] == iid else r["a"])  # None: restricted, not for this user
        if x:
            out.append({"id": x["id"], "name": x["name"], "number": x["number"], "status": x["status"], "reason": r["reason"], "by": r["by"]})
    return out


def the_case(iid):
    inv = store.get_investigation(iid)
    if not inv:
        raise HTTPException(404, "investigation not found")
    return inv


def need_open(iid):
    """For a case named in the request body; one in the path is checked in access.guard()."""
    inv = the_case(iid)
    if inv["status"] == "closed":
        raise HTTPException(409, "this case is closed: an admin has to reopen it first")
    return inv


def accounts():
    """[{name, role}] of everyone who can sign in."""
    return [{"name": n, "role": auth.role(n)} for n in auth.accounts_active()]


# ---------------- writing ----------------

def give_number(c, inv_id, code, opened):
    """Call inside a write transaction: two cases opened at the same moment get different numbers."""
    day = dt.datetime.fromtimestamp(opened, TRT)
    n = c.execute("INSERT INTO case_counters VALUES(?,?,1) ON CONFLICT(code, year) DO UPDATE SET n = n + 1 RETURNING n", (code, day.year)).fetchone()[0]
    number = f"{day:%m%d}-{code}-{day.year}-{n:03d}"
    c.execute("UPDATE investigations SET number=? WHERE id=?", (number, inv_id))
    return number


class Record(BaseModel):
    name: str | None = None
    customer: str | None = None
    itsm: str | None = None
    severity: str | None = None
    classification: str | None = None
    owner: str | None = None
    reviewer: str | None = None
    phase: str | None = None
    restricted: bool | None = None
    people: list[str] | None = None


def checked(req, inv, user):
    """The fields that change. inv: the case so far, or {} for a new one."""
    f = {k: v.strip() if isinstance(v, str) else v for k, v in req.model_dump().items() if v is not None}
    if "people" in f:
        f["people"] = sorted({p.strip() for p in f["people"] if p.strip()})
    old = {**inv, "people": json.loads(inv.get("people") or "[]"), "restricted": bool(inv.get("restricted"))}
    f = {k: v for k, v in f.items() if v != (old.get(k) or type(v)())}
    if "name" in f and not 1 <= len(f["name"]) <= 200:
        raise HTTPException(400, "the case needs a name of at most 200 characters")
    for k, n in TEXTS.items():
        if len(f.get(k, "")) > n:
            raise HTTPException(400, f"{k}: at most {n} characters")
    for k, known in (("severity", SEVERITIES), ("phase", PHASES)):
        if f.get(k) and f[k] not in known:
            raise HTTPException(400, f"{k} must be one of {', '.join(known)}")
    if "customer" in f and f["customer"] not in {u["code"] for u in customers()}:
        raise HTTPException(400, "choose a customer from the list" + (" (an admin adds new ones)" if f["customer"] else ""))
    for name in [f.get("owner"), f.get("reviewer"), *set(f.get("people", [])) - set(old["people"])]:
        if name and not auth.role(name):
            raise HTTPException(400, f"{name[:100]} has no active account")

    if old["restricted"] and {"restricted", "people", "owner"} & set(f) and user != old["owner"]:
        raise HTTPException(403, f"only the owner ({old['owner']}) changes who may see this case")
    now = {**old, **f}
    if now["restricted"]:
        if not now.get("owner"):
            f["owner"] = now["owner"] = user
        if user != now["owner"] and user not in now["people"]:  # nobody shuts themselves out by accident; the owner can remove them
            f["people"] = sorted({*now["people"], user})
    return f


def write(iid, f, new_customer, opened):
    f = {k: json.dumps(v, ensure_ascii=False) if k == "people" else int(v) if k == "restricted" else v for k, v in f.items()}
    with store.db() as c:
        c.execute("BEGIN IMMEDIATE")
        try:
            c.execute(f"UPDATE investigations SET {','.join(k + '=?' for k in [*f, 'updated'])} WHERE id=?", (*f.values(), time.time(), iid))
            if new_customer and not c.execute("SELECT number FROM investigations WHERE id=?", (iid,)).fetchone()["number"]:
                give_number(c, iid, f["customer"], opened)
            c.execute("COMMIT")
        except BaseException:
            c.execute("ROLLBACK")
            raise


# ---------------- API: customers ----------------

class Customer(BaseModel):
    name: str
    code: str = ""
    tenant_id: str = ""


def _customer(req):
    name = req.name.strip()
    if not 2 <= len(name) <= 200:
        raise HTTPException(400, "the name needs 2 to 200 characters")
    if req.tenant_id and req.tenant_id not in hxstore.tenant_names():
        raise HTTPException(400, "no such HX tenant")
    return name, req.tenant_id or None


@router.get("/customers")
def list_customers():
    return {"customers": customers(), "tenants": [{"id": k, "name": v} for k, v in hxstore.tenant_names().items()]}


@router.post("/customers")
def add_customer(req: Customer, request: Request):
    user, code = need(request, "admin"), req.code.strip()
    name, tenant = _customer(req)
    if not CODE_RE.fullmatch(code):
        raise HTTPException(400, "the code has 2 to 12 letters A to Z or digits, for example ACME: it becomes part of every case number")
    with store.db() as c:
        if not c.execute("INSERT OR IGNORE INTO customers VALUES(?,?,?,?,?)", (code, name, tenant, time.time(), user)).rowcount:
            raise HTTPException(409, f"{code} is taken")
    hxstore.audit(user, "customer.add", tenant, code, detail={"name": name})
    return {"ok": True}


@router.patch("/customers/{code}")
def change_customer(code: str, req: Customer, request: Request):
    """Name and HX tenant. The code stays: it is in the case numbers."""
    user = need(request, "admin")
    name, tenant = _customer(req)
    with store.db() as c:
        if not c.execute("UPDATE customers SET name=?, tenant_id=? WHERE code=?", (name, tenant, code)).rowcount:
            raise HTTPException(404, "no such customer")
    hxstore.audit(user, "customer.change", tenant, code, detail={"name": name})
    return {"ok": True}


@router.delete("/customers/{code}")
def remove_customer(code: str, request: Request):
    user = need(request, "admin")
    with store.db() as c:
        c.execute("BEGIN IMMEDIATE")
        used = c.execute("SELECT 1 FROM case_counters WHERE code=? UNION ALL SELECT 1 FROM investigations WHERE customer=?", (code, code)).fetchone()
        gone = 0 if used else c.execute("DELETE FROM customers WHERE code=?", (code,)).rowcount
        c.execute("COMMIT")
    if used:
        raise HTTPException(409, "this customer has or had cases: it stays")
    if not gone:
        raise HTTPException(404, "no such customer")
    hxstore.audit(user, "customer.remove", None, code)
    return {"ok": True}


# ---------------- API: cases ----------------

@router.get("/case-options")
def options(request: Request):
    """What the forms offer."""
    from . import playbooks
    need(request, "analyst")
    return {"playbooks": playbooks.titles(), "customers": customers(), "people": accounts(), "severities": SEVERITIES, "approved": APPROVED, "phases": PHASES,
            "outcomes": OUTCOMES, "classes": CLASSES}


class NewCase(Record):
    playbook: str = ""
    related_to: str = ""     # the case it was opened from, and why
    reason: str = ""


@router.post("/investigations")
def open_case(req: NewCase, request: Request):
    """A case without evidence, so that it exists in the first minutes. Files are added later, or never."""
    from . import casetasks, playbooks
    user = need(request, "analyst")
    book = playbooks.get(req.playbook) if req.playbook else None
    if req.playbook and not (book and book["active"]):
        raise HTTPException(400, "choose a playbook from the list")
    if req.related_to:
        need_open(req.related_to)
    if book and book["restricted"] and req.restricted is None:  # the form sends its box, already ticked; whoever unticks it means it
        req.restricted = True
    f = checked(Record(**req.model_dump(include=set(Record.model_fields))), {}, user)
    if book:  # what the form left empty comes from the playbook
        f = {**{k: book[k] for k in ("severity", "classification") if book[k]}, **f}
    if not f.get("name") or not f.get("customer"):
        raise HTTPException(400, "a case needs a name and a customer")
    f.setdefault("owner", user)
    iid, opened = hxstore.new_id(), time.time()
    row = {**f, "restricted": int(f.get("restricted", False)), "people": json.dumps(f.get("people", []), ensure_ascii=False),
           "id": iid, "zip_name": "", "created": opened, "updated": opened, "status": "open", "notes": "", "created_by": user}
    with store.db() as c:  # one step: a restricted case is never visible to others, not even for a moment
        c.execute("BEGIN IMMEDIATE")
        try:
            c.execute(f"INSERT INTO investigations({','.join(row)}) VALUES({','.join('?' * len(row))})", tuple(row.values()))
            number = give_number(c, iid, f["customer"], opened)
            c.execute("COMMIT")
        except BaseException:
            c.execute("ROLLBACK")
            raise
    hxstore.audit(user, "case.open", None, f["name"], detail={"number": number, **f}, investigation=iid)
    if book:
        casetasks.attach(iid, req.playbook, user)
    if req.related_to:
        relate(req.related_to, Relation(other=iid, reason=req.reason), request)
    return {"id": iid, "number": number}


@router.get("/investigations/{iid}/record")
def record(iid: str):
    inv = the_case(iid)
    return {"id": iid, "name": inv["name"], "status": inv["status"], **public(inv), "related": related(iid)}


@router.patch("/investigations/{iid}/record")
def change(iid: str, req: Record, request: Request):
    user, inv = need(request, "analyst"), the_case(iid)
    f = checked(req, inv, user)
    if f:
        write(iid, f, "customer" in f, inv["created"])
        hxstore.audit(user, "case.change", None, f.get("name", inv["name"]), detail={"to": f, "from": {k: inv[k] for k in f}}, investigation=iid)
    return record(iid)


class Closing(BaseModel):
    outcome: str
    approver: str = ""


@router.post("/investigations/{iid}/close")
def close(iid: str, req: Closing, request: Request):
    user, inv, approver = need(request, "analyst"), need_open(iid), req.approver.strip()[:200]
    if req.outcome not in OUTCOMES:
        raise HTTPException(400, "choose an outcome")
    if inv["number"] and not inv["severity"]:
        raise HTTPException(400, "set the severity first: it decides whether closing needs an approval")
    if inv["severity"] in APPROVED and not approver:
        raise HTTPException(400, f"a {inv['severity']} case is closed with an approval: write the name of the person who gave it")
    if any(c["investigation"] == iid and c["status"] in ("queued", "running") for c in store.list_cases()):
        raise HTTPException(409, "evidence of this case is still being processed")
    store.update_investigation(iid, status="closed", outcome=req.outcome, approver=approver, closed=time.time(), closed_by=user)
    hxstore.audit(user, "case.close", None, inv["name"], detail={"number": inv["number"], "outcome": req.outcome, "approver": approver})
    return record(iid)


class Reason(BaseModel):
    reason: str


@router.post("/investigations/{iid}/reopen")
def reopen(iid: str, req: Reason, request: Request):
    user, inv, reason = need(request, "admin"), the_case(iid), req.reason.strip()[:1000]
    if inv["status"] != "closed":
        raise HTTPException(409, "this case is not closed")
    if not reason:
        raise HTTPException(400, "write why the case is opened again")
    store.update_investigation(iid, status="open", outcome="", approver="", closed=None, closed_by=None)
    hxstore.audit(user, "case.reopen", None, inv["name"], detail={"number": inv["number"], "reason": reason, **{
        k: inv[k] for k in ("outcome", "approver", "closed_by")}, "closed_trt": trt(inv["closed"])})
    return record(iid)


class Relation(BaseModel):
    other: str     # an id, or a case number
    reason: str = ""


@router.post("/investigations/{iid}/related")
def relate(iid: str, req: Relation, request: Request):
    user, inv, key = need(request, "analyst"), the_case(iid), req.other.strip()
    with store.db() as c:
        r = c.execute("SELECT id FROM investigations WHERE id=? OR number=?", (key, key.upper())).fetchone()
    other = store.get_investigation(r["id"]) if r else None
    if not other:
        raise HTTPException(404, "no case with this number")
    if other["id"] == iid:
        raise HTTPException(400, "this is the same case")
    a, b = sorted((iid, other["id"]))
    with store.db() as c:
        c.execute("INSERT OR REPLACE INTO case_relations VALUES(?,?,?,?,?)", (a, b, req.reason.strip()[:300], user, time.time()))
    hxstore.audit(user, "case.relate", None, inv["name"], detail={"other": other["id"], "number": other["number"], "reason": req.reason[:300]}, investigation=iid)
    return {"related": related(iid)}


@router.delete("/investigations/{iid}/related")
def unrelate(iid: str, other: str, request: Request):
    user, inv, x = need(request, "analyst"), the_case(iid), the_case(other)
    with store.db() as c:
        c.execute("DELETE FROM case_relations WHERE a=? AND b=?", tuple(sorted((iid, other))))
    hxstore.audit(user, "case.unrelate", None, inv["name"], detail={"other": other, "number": x["number"]})
    return {"related": related(iid)}


# ---------------- on the server ----------------

def allow(key, user):
    """Add a person to a restricted case whose owner cannot do it any more."""
    if not auth.role(user):
        return f"{user} has no active account."
    with store.db() as c:
        inv = c.execute("SELECT * FROM investigations WHERE id=? OR number=?", (key, key)).fetchone()
    if not inv:
        return "No such case."
    people = sorted({*json.loads(inv["people"] or "[]"), user})
    store.update_investigation(inv["id"], people=json.dumps(people, ensure_ascii=False))
    hxstore.audit("server", "case.allow", None, inv["name"], detail={"user": user}, investigation=inv["id"])
    return f"{user} can open {inv['number'] or inv['name']} now."


if __name__ == "__main__":
    if len(sys.argv) != 4 or sys.argv[1] != "allow":
        sys.exit("usage: python -m app.casefile allow <case number or id> <user>")
    print(allow(sys.argv[2], sys.argv[3]))
