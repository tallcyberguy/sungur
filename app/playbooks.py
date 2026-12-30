"""Playbooks (case templates): /api/playbooks. Data in app.db, entered or imported by an admin, never part of the program.

A playbook has tasks, a checklist for the first hour, severity rules, decision points, queries, closing criteria and notes. Files
can be DFIR-IRIS case templates (JSON) or Sungur's own export. A case gets a copy (casetasks.py), so a later edit does not change
open cases. Every save is a new version; older versions stay readable.

Roles: viewer reads; admin imports, edits, switches off and deletes.
"""
import json
import re
import time
from typing import Annotated, Literal

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field, StringConstraints, ValidationError

from . import hxstore, store
from .casefile import PHASES, SEVERITIES
from .hxapi import need

router = APIRouter(prefix="/api/playbooks")
FORMAT = 1
KEY_RE = re.compile(r"[a-z0-9][a-z0-9_-]{0,39}", re.ASCII)
MAX_FILE = 1_000_000
YEAR = 366 * 24 * 60
# What a task can open in Sungur; the pages behind these are in static/casetasks.js
ACTIONS = ("", "evidence", "findings", "timeline", "search", "conclusions", "iocs", "report", "sweep", "hosts", "acquisitions")

SCHEMA = """
CREATE TABLE IF NOT EXISTS playbooks(key TEXT PRIMARY KEY, version INTEGER, doc TEXT, active INTEGER DEFAULT 1, updated REAL, updated_by TEXT);
CREATE TABLE IF NOT EXISTS playbook_versions(key TEXT, version INTEGER, doc TEXT, at REAL, by TEXT, PRIMARY KEY(key, version));
"""


def init():
    with store.db() as c:
        c.executescript(SCHEMA)


# ---------------- what a playbook looks like ----------------

def words(n, least=0): return Annotated[str, StringConstraints(strip_whitespace=True, min_length=least, max_length=n)]


Severity = Literal[SEVERITIES]
Due = dict[Severity, Annotated[int, Field(ge=1, le=YEAR)]]  # minutes after the case was opened, by severity


class Part(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Task(Part):
    title: words(300, 1)
    text: words(5000) = ""
    phase: Literal[("", *PHASES)] = ""
    action: Literal[ACTIONS] = ""
    due: Due = {}


class Check(Part):
    title: words(500, 1)
    due: Due = {}


class SeverityRule(Part):
    severity: Severity
    when: words(1000, 1)


class Decision(Part):
    """When this is the case, do that. raise_to and open let the case page offer the step as a button."""
    when: words(1000, 1)
    then: words(2000) = ""
    raise_to: Literal[("", *SEVERITIES)] = ""
    open: words(40) = ""         # key of the playbook for a related case


class Query(Part):
    title: words(300, 1)
    query: words(10_000, 1)


class Note(Part):
    folder: words(200) = ""
    title: words(300, 1)
    content: words(50_000) = ""


class Playbook(Part):
    key: words(40, 1)
    title: words(200, 1)
    description: words(3000) = ""
    summary: words(5000) = ""
    classification: words(100) = ""
    severity: Literal[("", *SEVERITIES)] = ""     # what a new case starts with
    restricted: bool = False                      # a new case starts as restricted (an insider case, for example)
    monitoring_days: Annotated[int, Field(ge=0, le=3650)] = 0
    tasks: Annotated[list[Task], Field(max_length=200)] = []
    checklist: Annotated[list[Check], Field(max_length=100)] = []
    severity_rules: Annotated[list[SeverityRule], Field(max_length=100)] = []
    decisions: Annotated[list[Decision], Field(max_length=100)] = []
    queries: Annotated[list[Query], Field(max_length=100)] = []
    closing: Annotated[list[words(1000, 1)], Field(max_length=100)] = []
    notes: Annotated[list[Note], Field(max_length=200)] = []


def checked(d):
    try:
        p = Playbook.model_validate(d)
    except ValidationError as e:
        x = e.errors()[0]
        raise ValueError(f"{'.'.join(str(i + 1) if isinstance(i, int) else i for i in x['loc']) or 'playbook'}: {x['msg']}")
    if not KEY_RE.fullmatch(p.key):
        raise ValueError("the key has 1 to 40 characters: a to z, digits, - and _")
    return p.model_dump()


# ---------------- import ----------------

TICK = re.compile(r"^\s*[-*] \[[ xX]\] +(.+?)\s*$", re.M)


def from_iris(d):
    """A DFIR-IRIS case template. IRIS tasks have no phase or due time: an admin adds them afterwards."""
    s = lambda x: x if isinstance(x, str) else ""  # noqa: E731
    rows = lambda x: [r for r in x if isinstance(r, dict)] if isinstance(x, list) else []  # noqa: E731
    out = {"key": s(d.get("name")).strip().lower(), "title": s(d.get("display_name")) or s(d.get("name")), "description": s(d.get("description")),
           "summary": s(d.get("summary")), "classification": s(d.get("classification")),
           "tasks": [{"title": s(t.get("title")), "text": s(t.get("description"))} for t in rows(d.get("tasks"))], "checklist": [], "notes": []}
    for folder in rows(d.get("note_directories")):
        for n in rows(folder.get("notes")):
            ticks = TICK.findall(s(n.get("content")))
            if ticks and not out["checklist"]:  # the first note with boxes to tick is the checklist; others stay notes
                out["checklist"] = [{"title": t} for t in ticks]
            else:
                out["notes"].append({"folder": s(folder.get("title")), "title": s(n.get("title")) or "Note", "content": s(n.get("content"))})
    return out


def read(raw):
    """Playbooks in an uploaded JSON text."""
    try:
        d = json.loads(raw)
    except (ValueError, RecursionError):
        raise ValueError("not a JSON file")
    out = []
    for x in d if isinstance(d, list) else [d]:
        if not isinstance(x, dict) or "tasks" not in x:
            raise ValueError("neither a DFIR-IRIS case template nor a Sungur playbook: no tasks in it")
        own = x.pop("sungur_playbook", None)
        if own not in (None, FORMAT):
            raise ValueError("this playbook comes from a newer Sungur")
        out.append(checked(x if own else from_iris(x)))
    if not out:
        raise ValueError("no playbook in it")
    return out


# ---------------- storage ----------------

def get(key, version=None):
    """The playbook with key, version and active, or None."""
    with store.db() as c:
        r = c.execute("SELECT p.active, v.* FROM playbooks p JOIN playbook_versions v ON v.key = p.key AND v.version = coalesce(?, p.version) "
                      "WHERE p.key=?", (version, key)).fetchone()
    return {"restricted": False, **json.loads(r["doc"]), "version": r["version"], "active": bool(r["active"])} if r else None


def titles():
    """[{key, title}] of those a case can use."""
    with store.db() as c:
        return [{"key": r["key"], "title": r["title"], "severity": r["severity"], "classification": r["classification"], "restricted": bool(r["restricted"])} for r in c.execute(
            "SELECT key, doc ->> 'title' AS title, doc ->> 'restricted' AS restricted, doc ->> 'severity' AS severity, doc ->> 'classification' AS classification "
            "FROM playbooks WHERE active=1 ORDER BY key")]


def save(doc, user, base=None):
    """Store a new version. base: the version it was edited from; None for a new playbook. ValueError: somebody was faster."""
    text_, now = json.dumps(doc, ensure_ascii=False), time.time()
    with store.db() as c:
        c.execute("BEGIN IMMEDIATE")
        try:
            r = c.execute("SELECT version FROM playbooks WHERE key=?", (doc["key"],)).fetchone()
            if (r["version"] if r else None) != base:
                raise ValueError("this playbook was changed in the meantime: open it again" if r and base else "a playbook with this key exists" if r else "no such playbook")
            # a deleted playbook leaves its versions behind (cases name them), so numbers go on from there
            n = (c.execute("SELECT max(version) FROM playbook_versions WHERE key=?", (doc["key"],)).fetchone()[0] or 0) + 1
            c.execute("INSERT INTO playbook_versions VALUES(?,?,?,?,?)", (doc["key"], n, text_, now, user))
            c.execute("INSERT INTO playbooks VALUES(?,?,?,1,?,?) ON CONFLICT(key) DO UPDATE SET version=excluded.version, doc=excluded.doc, "
                      "updated=excluded.updated, updated_by=excluded.updated_by", (doc["key"], n, text_, now, user))
            c.execute("COMMIT")
        except BaseException:
            c.execute("ROLLBACK")
            raise
    return n


# ---------------- API ----------------

@router.get("")
def listing():
    with store.db() as c:
        rows = c.execute("SELECT * FROM playbooks ORDER BY key").fetchall()
    out = []
    for r in rows:
        d = json.loads(r["doc"])
        out.append({**{k: d[k] for k in ("key", "title", "description", "classification", "severity")}, "tasks": len(d["tasks"]), "checklist": len(d["checklist"]),
                    "timed": sum(bool(t["due"]) for t in d["tasks"] + d["checklist"]), "version": r["version"], "active": bool(r["active"]), "restricted": d.get("restricted", False),
                    "updated": r["updated"], "updated_by": r["updated_by"]})
    return {"playbooks": out, "severities": SEVERITIES, "phases": PHASES, "actions": ACTIONS}


@router.get("/{key}")
def one(key: str, version: int | None = None):
    p = get(key, version)
    if not p:
        raise HTTPException(404, "no such playbook")
    with store.db() as c:
        p["history"] = [dict(r) for r in c.execute("SELECT version, at, by FROM playbook_versions WHERE key=? ORDER BY version DESC", (key,))]
    return p


@router.get("/{key}/export")
def export(key: str):
    p = get(key)
    if not p:
        raise HTTPException(404, "no such playbook")
    return {"sungur_playbook": FORMAT, **{k: p[k] for k in Playbook.model_fields}}


class ImportReq(BaseModel):
    text: str
    replace: bool = False


@router.post("/import")
def import_(req: ImportReq, request: Request):
    """One file. Playbooks that exist are only replaced on request, because a file from IRIS has no due times and rules."""
    user = need(request, "admin")
    if len(req.text) > MAX_FILE:
        raise HTTPException(400, "the file is larger than 1 MB")
    try:
        docs = read(req.text)
    except ValueError as e:
        raise HTTPException(400, str(e))
    if len({d["key"] for d in docs}) < len(docs):
        raise HTTPException(400, "the file has two playbooks with the same key")
    old = {d["key"]: get(d["key"]) for d in docs}
    there = [k for k, p in old.items() if p]
    if there and not req.replace:
        raise HTTPException(409, f"already in Sungur: {', '.join(there)}")
    for d in docs:
        try:
            n = save(d, user, (old[d["key"]] or {}).get("version"))
        except ValueError as e:
            raise HTTPException(409, str(e))
        hxstore.audit(user, "playbook.import", None, d["key"], detail={"version": n, "tasks": len(d["tasks"]), "checklist": len(d["checklist"])})
    return {"playbooks": [{"key": d["key"], "title": d["title"], "tasks": len(d["tasks"]), "checklist": len(d["checklist"])} for d in docs]}


class SaveReq(BaseModel):
    playbook: dict
    base: int | None = None


@router.put("")
def put(req: SaveReq, request: Request):
    user = need(request, "admin")
    try:
        d = checked(req.playbook)
    except ValueError as e:
        raise HTTPException(400, str(e))
    try:
        n = save(d, user, req.base)
    except ValueError as e:
        raise HTTPException(409, str(e))
    hxstore.audit(user, "playbook.save", None, d["key"], detail={"version": n, "tasks": len(d["tasks"]), "checklist": len(d["checklist"])})
    return {"key": d["key"], "version": n}


class Active(BaseModel):
    active: bool


@router.patch("/{key}")
def switch(key: str, req: Active, request: Request):
    user = need(request, "admin")
    with store.db() as c:
        if not c.execute("UPDATE playbooks SET active=? WHERE key=?", (int(req.active), key)).rowcount:
            raise HTTPException(404, "no such playbook")
    hxstore.audit(user, "playbook.on" if req.active else "playbook.off", None, key)
    return {"ok": True}


@router.delete("/{key}")
def delete(key: str, request: Request):
    """Cases that use it keep their copy."""
    user = need(request, "admin")
    with store.db() as c:
        if not c.execute("DELETE FROM playbooks WHERE key=?", (key,)).rowcount:
            raise HTTPException(404, "no such playbook")
    hxstore.audit(user, "playbook.delete", None, key)
    return {"ok": True}
