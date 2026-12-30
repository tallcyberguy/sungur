"""/api/conclusions: what the analysts conclude in an investigation, each conclusion with the evidence rows behind it, and
the questions the investigation has to answer. Roles: viewer reads; analyst writes.

- A conclusion belongs to an investigation. Its hosts and times come from its rows, which can be on several hosts.
- A linked row is kept with its content hash, like a mark, so a new parse that renumbers rows does not lose it. Its text is
  kept too: what a conclusion was based on stays readable when the row or its collection is gone.
- Linking a row does not change its verdict.
- evidence.py says how strong the linked rows are. An analyst can set another value, with a reason.
"""
import re
import time
import uuid

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel

from . import evidence, hxstore, store, twins
from .hxapi import need

router = APIRouter(prefix="/api/conclusions")

SCHEMA = """
CREATE TABLE IF NOT EXISTS conclusions(id TEXT PRIMARY KEY, investigation TEXT, title TEXT, text TEXT, type TEXT, status TEXT,
  technique TEXT, question TEXT, created_by TEXT, created REAL, updated_by TEXT, updated REAL);
CREATE TABLE IF NOT EXISTS conclusion_rows(id INTEGER PRIMARY KEY, conclusion TEXT, case_id TEXT, host TEXT, node TEXT, label TEXT,
  row_id INTEGER, hash TEXT, db REAL, lost INTEGER DEFAULT 0, ts TEXT, summary TEXT, added_by TEXT, added REAL);
CREATE TABLE IF NOT EXISTS case_questions(id TEXT PRIMARY KEY, investigation TEXT, text TEXT, created_by TEXT, created REAL);
"""
TYPES = {"initial-access": "Initial access", "logon": "Logon", "execution": "Execution", "persistence": "Persistence",
         "privilege-escalation": "Privilege escalation", "defense-evasion": "Defence evasion", "credential-access": "Credential access",
         "discovery": "Discovery", "lateral-movement": "Lateral movement", "collection": "Collection", "command-and-control": "Command and control",
         "exfiltration": "Exfiltration", "impact": "Impact", "file-activity": "File created, changed or deleted", "other": "Other"}
STATUSES = ("open", "supported", "rejected")
TECHNIQUE = re.compile(r"T\d{4}(\.\d{3})?")
MAX_CONCLUSIONS, MAX_ROWS, MAX_QUESTIONS = 500, 200, 50


def init():
    with store.db() as c:
        c.executescript(SCHEMA)
        have = {r[1] for r in c.execute("PRAGMA table_info(conclusions)")}
        for col in ("strength_set", "strength_reason"):  # added with evidence strength
            if col not in have:
                c.execute(f"ALTER TABLE conclusions ADD COLUMN {col} TEXT DEFAULT ''")


def forget(iid):
    with store.db() as c:
        c.execute("DELETE FROM conclusion_rows WHERE conclusion IN (SELECT id FROM conclusions WHERE investigation=?)", (iid,))
        c.execute("DELETE FROM conclusions WHERE investigation=?", (iid,))
        c.execute("DELETE FROM case_questions WHERE investigation=?", (iid,))


def _investigation(iid):
    inv = store.get_investigation(iid)
    if not inv:
        raise HTTPException(404, "investigation not found")
    return inv


def _conclusion(iid, cid):
    with store.db() as c:
        r = c.execute("SELECT * FROM conclusions WHERE id=? AND investigation=?", (cid, iid)).fetchone()
    if not r:
        raise HTTPException(404, "conclusion not found")
    return dict(r)


def _current(iid, r):
    """The linked row with its state: ok, lost (not in the newest parse) or gone (its collection left this investigation)."""
    from . import main
    case = store.get_case(r["case_id"])
    if not case or case["investigation"] != iid:
        return {**r, "kind": r["node"], "state": "gone"}
    stamp = main.db_stamp(r["case_id"])
    cur = store.case_db(r["case_id"]) if stamp and stamp != r["db"] else None
    if cur is not None:  # parsed again since: find the row by its content
        t = cur.execute('SELECT "table" FROM nodes WHERE id = ?', (r["node"],)).fetchone()
        at = main.find_row(cur, t[0], r["row_id"], r["hash"]) if t and t[0] else None
        r = {**r, "row_id": r["row_id"] if at is None else at, "lost": int(at is None), "db": stamp}
        with store.db() as c:
            c.execute("UPDATE conclusion_rows SET row_id=?, lost=?, db=? WHERE id=?", (r["row_id"], r["lost"], stamp, r["id"]))
    return {**r, "host": case["host"] or r["host"], "kind": r["node"], "state": "lost" if r["lost"] else "ok"}


def _channels(rows):
    """A row of "All event records" is evidence of its own log: set its kind to the node of that channel."""
    from . import main
    from .pipeline import slug
    by = {}
    for r in rows:
        if r["state"] == "ok" and r["node"] == "windows_evtx_record":
            by.setdefault(r["case_id"], []).append(r)
    for case, rs in by.items():
        cur = store.case_db(case)
        if cur is None:
            continue
        table = main.node_meta(cur, "windows_evtx_record")[0]
        names = dict(cur.execute(f"SELECT row_id, channel FROM {main.qi(table)} WHERE row_id IN ({','.join('?' * len(rs))})",
                                 [r["row_id"] for r in rs]).fetchall())
        for r in rs:
            r["kind"] = f"evtx_{slug(names.get(r['row_id']) or '')}"


def load(iid):
    """(questions, conclusions with their rows in time order)"""
    with store.db() as c:
        questions = [dict(r) for r in c.execute("SELECT * FROM case_questions WHERE investigation=? ORDER BY created", (iid,))]
        out = [{**dict(r), "rows": []} for r in c.execute("SELECT * FROM conclusions WHERE investigation=? ORDER BY created", (iid,))]
        rows = [dict(r) for r in c.execute("SELECT * FROM conclusion_rows WHERE conclusion IN "
                                           "(SELECT id FROM conclusions WHERE investigation=?)", (iid,))]
    by = {x["id"]: x for x in out}
    rows = [_current(iid, r) for r in rows]
    _channels(rows)
    for r in rows:
        by[r["conclusion"]]["rows"].append(r)
    for x in out:
        x["rows"].sort(key=lambda r: (r["ts"] or "9", r["id"]))
        x["strength"] = evidence.strength(x["type"], [(r["host"], r["kind"]) for r in x["rows"] if r["state"] == "ok"])
    return questions, out


@router.get("/{iid}")
def listing(iid: str):
    inv = _investigation(iid)
    questions, items = load(iid)
    return {"name": inv["name"], "questions": questions, "conclusions": items, "types": TYPES, "statuses": STATUSES,
            "strengths": evidence.LEVELS}


@router.get("/row/{case}/{node}/{row_id}")
def for_row(case: str, node: str, row_id: int):
    """The conclusions of this row's investigation, for the row panel: which of them have the row already."""
    from . import main
    iid = main.need_case(case)["investigation"]
    return {"investigation": iid, "types": TYPES, "conclusions": [
        {"id": x["id"], "title": x["title"], "linked": any((r["case_id"], r["node"], r["row_id"]) == (case, node, row_id) and r["state"] == "ok"
                                                           for r in x["rows"])} for x in load(iid)[1]]}


@router.get("/{iid}/{cid}/next")
def look_next(iid: str, cid: str):
    """Artifacts that can show this type of event, on the hosts of the conclusion. Without rows: on all hosts."""
    _conclusion(iid, cid)
    inv = next(i for i in store.list_investigations() if i["id"] == iid)  # with its collections
    c = next(x for x in load(iid)[1] if x["id"] == cid)
    rows = [r for r in c["rows"] if r["state"] == "ok"]
    used = {r["case_id"] for r in rows}
    places = [(x["id"], name) for _, name, cases in twins.hosts(inv) if not used or used & {x["id"] for x in cases} for x in cases]
    return {"sources": evidence.look_next(c["type"], places, {(r["case_id"], r["kind"]) for r in rows})}


class RowReq(BaseModel):
    case: str
    node: str
    row: int


class Req(BaseModel):
    title: str | None = None
    text: str | None = None
    type: str | None = None
    status: str | None = None
    technique: str | None = None
    question: str | None = None
    strength_set: str | None = None      # empty: as worked out
    strength_reason: str | None = None
    row: RowReq | None = None      # when made from the row panel


def _checked(iid, req):
    """The fields that were sent, checked."""
    out = {k: v.strip() for k, v in req.model_dump(exclude={"row"}).items() if v is not None}
    if "title" in out and not 1 <= len(out["title"]) <= 200:
        raise HTTPException(400, "a title needs 1 to 200 characters")
    if len(out.get("text", "")) > 10_000:
        raise HTTPException(400, "the text is too long: at most 10,000 characters")
    if out.get("type", "other") not in TYPES:
        raise HTTPException(400, "unknown type")
    if out.get("status", "open") not in STATUSES:
        raise HTTPException(400, "unknown status")
    if out.get("strength_set") and out["strength_set"] not in evidence.LEVELS:
        raise HTTPException(400, "unknown strength")
    if len(out.get("strength_reason", "")) > 500:
        raise HTTPException(400, "the reason is too long: at most 500 characters")
    if out.get("technique"):
        out["technique"] = out["technique"].upper()
        if not TECHNIQUE.fullmatch(out["technique"]):
            raise HTTPException(400, "an ATT&CK technique looks like T1053 or T1053.005")
    if out.get("question"):
        with store.db() as c:
            if not c.execute("SELECT 1 FROM case_questions WHERE id=? AND investigation=?", (out["question"], iid)).fetchone():
                raise HTTPException(404, "question not found")
    return out


def _evidence(iid, req):
    """The linked row as it is stored. Refuses rows of another investigation."""
    from . import main
    cur, case = main.need_db(req.case), main.need_case(req.case)
    if case["investigation"] != iid:
        raise HTTPException(400, "this row belongs to another investigation")
    table, label = main.node_meta(cur, req.node)[:2]
    content = main.row_hash(cur, table, req.row) if table else None
    if content is None:
        raise HTTPException(404, "row not found")
    ts, summary = main.row_brief(cur, req.node, req.row)
    if not summary:  # an artifact without a time is not on the timeline
        res = cur.execute(f"SELECT * FROM {main.qi(table)} WHERE row_id = ?", (req.row,))
        summary = " · ".join(f"{d[0]}: {v}" for d, v in zip(res.description, res.fetchone()) if d[0] != "row_id" and v not in (None, ""))
    return dict(case_id=req.case, host=case["host"] or case["name"], node=req.node, label=label, row_id=req.row, hash=content,
                db=main.db_stamp(req.case), ts=ts, summary=summary[:500])


def _link(cid, row, user):
    with store.db() as c:
        if c.execute("SELECT 1 FROM conclusion_rows WHERE conclusion=? AND case_id=? AND node=? AND row_id=? AND lost=0",
                     (cid, row["case_id"], row["node"], row["row_id"])).fetchone():
            return
        if c.execute("SELECT count(*) FROM conclusion_rows WHERE conclusion=?", (cid,)).fetchone()[0] >= MAX_ROWS:
            raise HTTPException(400, f"a conclusion can have at most {MAX_ROWS} rows")
        c.execute("INSERT INTO conclusion_rows(conclusion,case_id,host,node,label,row_id,hash,db,ts,summary,added_by,added) "
                  "VALUES(:conclusion,:case_id,:host,:node,:label,:row_id,:hash,:db,:ts,:summary,:by,:at)",
                  {**row, "conclusion": cid, "by": user, "at": time.time()})


@router.post("/{iid}")
def create(iid: str, req: Req, request: Request):
    user, inv = need(request, "analyst"), _investigation(iid)
    if not req.title:
        raise HTTPException(400, "a title needs 1 to 200 characters")
    f = {"text": "", "type": "other", "status": "open", "technique": "", "question": "", **_checked(iid, req)}
    row = _evidence(iid, req.row) if req.row else None  # checked before anything is saved
    cid, now = uuid.uuid4().hex[:12], time.time()
    with store.db() as c:
        if c.execute("SELECT count(*) FROM conclusions WHERE investigation=?", (iid,)).fetchone()[0] >= MAX_CONCLUSIONS:
            raise HTTPException(400, f"at most {MAX_CONCLUSIONS} conclusions")
        c.execute("INSERT INTO conclusions(id,investigation,title,text,type,status,technique,question,created_by,created,updated_by,updated) "
                  "VALUES(?,?,?,?,?,?,?,?,?,?,?,?)", (cid, iid, f["title"], f["text"], f["type"], f["status"], f["technique"], f["question"],
                                                     user, now, user, now))
    if row:
        _link(cid, row, user)
    hxstore.audit(user, "conclusion.create", None, inv["name"], detail={"id": cid, "title": f["title"]})
    return {"id": cid}


class QuestionReq(BaseModel):
    text: str


@router.post("/{iid}/questions")
def ask(iid: str, req: QuestionReq, request: Request):
    user, inv = need(request, "analyst"), _investigation(iid)
    text, qid = req.text.strip(), uuid.uuid4().hex[:12]
    if not 1 <= len(text) <= 500:
        raise HTTPException(400, "a question needs 1 to 500 characters")
    with store.db() as c:
        if c.execute("SELECT count(*) FROM case_questions WHERE investigation=?", (iid,)).fetchone()[0] >= MAX_QUESTIONS:
            raise HTTPException(400, f"at most {MAX_QUESTIONS} questions")
        c.execute("INSERT INTO case_questions VALUES(?,?,?,?,?)", (qid, iid, text, user, time.time()))
    hxstore.audit(user, "conclusion.question", None, inv["name"], detail={"id": qid, "text": text})
    return {"id": qid}


@router.delete("/{iid}/questions/{qid}")
def drop_question(iid: str, qid: str, request: Request):
    """The conclusions that answered it stay, without a question."""
    user, inv = need(request, "analyst"), _investigation(iid)
    with store.db() as c:
        if not c.execute("DELETE FROM case_questions WHERE id=? AND investigation=?", (qid, iid)).rowcount:
            raise HTTPException(404, "question not found")
        c.execute("UPDATE conclusions SET question='' WHERE question=? AND investigation=?", (qid, iid))
    hxstore.audit(user, "conclusion.question.delete", None, inv["name"], detail={"id": qid})
    return {"ok": True}


@router.patch("/{iid}/{cid}")
def change(iid: str, cid: str, req: Req, request: Request):
    """Only the fields that are sent change, so two analysts can work on one conclusion."""
    user, inv, old = need(request, "analyst"), _investigation(iid), _conclusion(iid, cid)
    f = {k: v for k, v in _checked(iid, req).items() if v != old[k]}
    if "strength_set" in f or "strength_reason" in f:
        new = {**old, **f}
        if new["strength_set"] and not new["strength_reason"]:
            raise HTTPException(400, "give a reason for another strength")
        if not new["strength_set"]:
            f["strength_reason"] = ""
    if f:
        with store.db() as c:
            c.execute(f"UPDATE conclusions SET {', '.join(f'{k}=?' for k in f)}, updated_by=?, updated=? WHERE id=?",
                      (*f.values(), user, time.time(), cid))
        hxstore.audit(user, "conclusion.change", None, inv["name"],
                      detail={"id": cid, "title": old["title"], "from": {k: old[k][:300] for k in f}, "to": {k: v[:300] for k, v in f.items()}})
    return {"ok": True}


@router.delete("/{iid}/{cid}")
def remove(iid: str, cid: str, request: Request):
    user, inv, old = need(request, "analyst"), _investigation(iid), _conclusion(iid, cid)
    with store.db() as c:
        c.execute("DELETE FROM conclusion_rows WHERE conclusion=?", (cid,))
        c.execute("DELETE FROM conclusions WHERE id=?", (cid,))
    hxstore.audit(user, "conclusion.delete", None, inv["name"], detail={"id": cid, "title": old["title"], "text": old["text"][:1000]})
    return {"ok": True}


@router.post("/{iid}/{cid}/rows")
def link(iid: str, cid: str, req: RowReq, request: Request):
    user, inv, old = need(request, "analyst"), _investigation(iid), _conclusion(iid, cid)
    load(iid)  # brings the stored row numbers up to date first
    _link(cid, _evidence(iid, req), user)
    hxstore.audit(user, "conclusion.link", None, inv["name"], detail={"id": cid, "title": old["title"], **req.model_dump()})
    return {"ok": True}


@router.delete("/{iid}/{cid}/rows/{rid}")
def unlink(iid: str, cid: str, rid: int, request: Request):
    user, inv, old = need(request, "analyst"), _investigation(iid), _conclusion(iid, cid)
    with store.db() as c:
        if not c.execute("DELETE FROM conclusion_rows WHERE id=? AND conclusion=?", (rid, cid)).rowcount:
            raise HTTPException(404, "row not linked")
    hxstore.audit(user, "conclusion.unlink", None, inv["name"], detail={"id": cid, "title": old["title"], "row": rid})
    return {"ok": True}
